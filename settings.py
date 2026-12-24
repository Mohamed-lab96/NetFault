"""Trusted local policy. Requests cannot substitute a configuration."""
from pathlib import Path
import hashlib, ipaddress as ip, re
import yaml

BASE = Path(__file__).resolve().parent
MODULES = ('config','ping','trace','dns','arp','tcp','mtu','firewall','capture')
FILTERS = {'all':'arp or icmp or port 53 or tcp or udp port 67 or udp port 68',
           'arp':'arp','dns':'port 53','icmp':'icmp','tcp':'tcp'}
PRIVATE = tuple(ip.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))

class Lab:
    def __init__(self, path: Path = BASE/'config/network.yaml'):
        raw = path.read_bytes()
        self.digest = hashlib.sha256(raw).hexdigest()
        c = self.c = yaml.safe_load(raw)
        self.nic = c['interface']
        if not re.fullmatch('[a-zA-Z][a-zA-Z0-9_.-]{0,14}', self.nic) or self.nic in ('lo','any'):
            raise ValueError('Invalid lab interface')
        self.nets = [ip.IPv4Network(n) for n in c['networks']]
        for i,n in enumerate(self.nets):
            if not any(n.subnet_of(p) for p in PRIVATE) or any(n.overlaps(o) for o in self.nets[:i]):
                raise ValueError('Require disjoint private networks')
        self.devices = c['devices']
        self.ips, self.alias = {}, {}
        for name,d in self.devices.items():
            if 'ip' not in d:
                continue
            addr = d['ip']
            self.network(addr)
            if addr in self.ips or not 1 <= d.get('port',80) <= 65535:
                raise ValueError('Duplicate IP or invalid port')
            self.ips[addr] = d
            for k in (name,addr,d.get('host')):
                if not k:
                    continue
                if len(k)>253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',l) for l in k.split('.')) or k.lower() in self.alias:
                    raise ValueError('Invalid or duplicate alias')
                self.alias[k.lower()] = addr
        self.src = self.devices[c['source']]['ip']
        self.lan = self.network(self.src)
        for key in ('dns','gateway','control'):
            if c[key] not in self.ips:
                raise ValueError('Unknown '+key)
        if self.network(c['gateway']) != self.lan:
            raise ValueError('Off-link gateway')
        self.options({})
        if not 2 <= len(c['sizes']) <= 6 or c['sizes'] != sorted(set(c['sizes'])) or not all(type(x)==int and 8<=x<=8972 for x in c['sizes']):
            raise ValueError('Invalid DF payload sizes')

    def network(self, addr: str):
        a = ip.IPv4Address(addr)
        for n in self.nets:
            if a in n and a not in (n.network_address,n.broadcast_address):
                return n
        raise ValueError('Address outside lab')

    def target(self, value: str) -> str:
        if not isinstance(value,str) or value.lower().removesuffix('.') not in self.alias:
            raise ValueError('Choose a device, IPv4 address or hostname in the inventory')
        return self.alias[value.lower().removesuffix('.')]

    def options(self, data: dict) -> dict:
        count = int(data.get('count', self.c['count']))
        interval = float(data.get('interval', self.c['interval']))
        mods = data.get('modules',list(MODULES[:-1]))
        filt = data.get('filter','all')
        if not 2<=count<=30 or not .2<=interval<=2 or filt not in FILTERS:
            raise ValueError('Invalid probe settings')
        if not isinstance(mods,list) or not mods or any(m not in MODULES for m in mods):
            raise ValueError('Choose at least one valid module')
        return dict(count=count,interval=interval,modules=list(dict.fromkeys(['config']+mods)),filter=filt)
