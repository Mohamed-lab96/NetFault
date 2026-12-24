import json, logging, re, time, uuid
from pathlib import Path
from probe import execute, ping_stats, trace_stats, dns_stats, web, privileged, now
from packets import Capture
from rules import correlate
from settings import Lab

class Investigation:
    def __init__(self, lab:Lab, folder:Path, target:str, options:dict, progress=lambda s:None):
        self.lab,self.folder,self.progress=lab,folder,progress
        self.ip=lab.target(target)
        self.dev=lab.ips[self.ip]
        self.c=lab.c
        self.o=lab.options(options)
        self.e={}
        self.data=dict(id=uuid.uuid4().hex,started=now(),source=self.c['source'],target=target,
                       ip=self.ip,config_sha256=lab.digest,settings=self.o,evidence=self.e)

    def run(self,key,*args,timeout=5):
        self.progress(key)
        row=execute(list(args),timeout)
        self.e[key]=row
        return row

    def ipjson(self,key,*args):
        r=self.run(key,'ip','-j',*args)
        try:
            data=json.loads(r['stdout'])
            if isinstance(data,list):
                return data
        except ValueError:
            pass
        if r['state']=='pass':
            r['state']='inconclusive'
        return []

    def ping(self,key,addr,n,extra=()):
        interval=self.o['interval']
        r=self.run(key,'ping','-4','-n','-c',n,'-W','2','-i',interval,*extra,addr,
                   timeout=5+n*interval)
        r.update(ping_stats(r['stdout']))
        if r.get('loss',0)>0:
            r['state']='fail'

    def inspect(self):
        lab=self.lab
        self.ipjson('links','link')
        info=self.ipjson('addresses','-4','addr','show','dev',lab.nic)
        iface=info[0] if info else {}
        addrs=iface.get('addr_info',[])
        routes=self.ipjson('routes','-4','route')
        route=self.ipjson('selected','-4','route','get',self.ip)
        defaults=[x for x in routes if x.get('dst')=='default']
        src_ok=any(x.get('local')==lab.src for x in addrs)
        prefix_ok=any(x.get('local')==lab.src and x.get('prefixlen')==lab.lan.prefixlen for x in addrs)
        up='UP' in iface.get('flags',[]) and iface.get('operstate')!='DOWN'
        picked=route[0] if route else {}
        via=picked.get('gateway')
        remote=lab.network(self.ip)!=lab.lan
        bad_route=bool(remote and route and via!=self.c['gateway'])
        good=up and prefix_ok and bool(defaults) and not bad_route and bool(route)
        lease=self.run('lease','networkctl','status',lab.nic,'--no-pager')
        self.e['config']=dict(state=('pass' if good else 'fail') if info else 'unavailable',
            up=up,ip_ok=src_ok,prefix_ok=prefix_ok,expected=f'{lab.src}/{lab.lan.prefixlen}',
            default=defaults,via=via,remote=remote,bad_route=bad_route,dev=picked.get('dev'),
            expected_gateway=self.c['gateway'],interface=lab.nic,mtu=iface.get('mtu'),
            dynamic=any(a.get('dynamic') for a in addrs) or 'DHCP4' in lease['stdout'])
        return up and src_ok and self.ip!=lab.src

    def allowed(self,addr):
        if addr not in self.lab.ips or addr==self.lab.src:
            return False
        route=self.ipjson('route:'+addr,'-4','route','get',addr)
        if not route:
            return False
        r=route[0]
        return (r.get('dev')==self.lab.nic and r.get('prefsrc')==self.lab.src and
                r.get('gateway',self.c['gateway'])==self.c['gateway'])

    def dns(self):
        host=self.dev.get('host')
        if not host:
            self.e['dns']=dict(state='skipped',reason='No A record defined for this device')
            return
        r=self.run('resolver','resolvectl','dns',self.lab.nic)
        servers=re.findall(r'\b(?:\d+\.){3}\d+\b',r['stdout'])
        if not servers:
            cfg=self.run('resolv_conf','cat','/etc/resolv.conf')
            servers=re.findall(r'^nameserver\s+([\d.]+)',cfg['stdout'],re.M)
            servers=[s for s in servers if not s.startswith('127.')]
        actual=servers[0] if servers else None
        expected=self.c['dns']
        if self.allowed(expected):
            self.ping('dns_ping',expected,2)
        for key,server in [('dns',actual),('primary',expected),('control',self.c['control']),('dns_tcp',expected)]:
            if server not in (expected,self.c['control']) or not self.allowed(server):
                self.e[key]=dict(state='skipped',server=server,reason='Unknown, unapproved or unreachable resolver')
                continue
            args=['dig','+time=2','+tries=1','+noall','+comments','+answer','+stats']
            if key=='dns_tcp':
                args.append('+tcp')
            d=self.run(key,*args,'@'+server,host+'.','A')
            d.update(dns_stats(d['stdout']),server=server)
            if d['state']!='unavailable':
                d['state']='pass' if d['rcode']=='NOERROR' and set(d['answers'])=={self.ip} else 'fail'
        self.e['resolver_check']=dict(state=('pass' if actual==expected else 'fail') if actual else 'inconclusive',
                                      servers=servers,expected=expected)
        if actual==expected and set(servers)=={expected} and self.e['dns']['state']=='pass':
            ns=self.run('nslookup','nslookup','-timeout=2','-retry=1','-type=A',host+'.',expected)
            if ns['state']=='pass' and self.ip not in ns['stdout']:
                ns['state']='fail'

    def investigate(self,previous=None):
        mods=self.o['modules']
        lab=self.lab
        self.folder.mkdir(exist_ok=True,parents=True,mode=0o700)
        permitted=self.inspect()
        cap=None
        try:
            if 'capture' in mods and self.e['config']['up'] and self.e['config']['ip_ok']:
                self.progress('capture')
                cap=Capture(self.folder/(self.data['id']+'.pcap'),lab.nic,self.o['filter'],self.ip)
            before=self.ipjson('neighbors_before','-4','neigh','show','dev',lab.nic) if 'arp' in mods else []
            if 'firewall' in mods:
                self.run('sockets','ss','-lntu')
                self.run('nft',*privileged('nft','list','ruleset'))
            if permitted and self.allowed(self.c['gateway']):
                self.ping('gateway',self.c['gateway'],3)
            if permitted and 'dns' in mods:
                self.dns()
            if permitted and self.allowed(self.ip):
                if 'ping' in mods:
                    self.ping('ping',self.ip,self.o['count'])
                if 'trace' in mods:
                    t=self.run('trace','traceroute','-4','-n','-m','6','-q','1','-w','1',self.ip,timeout=10)
                    t.update(trace_stats(t['stdout']))
                    if t['state']=='pass' and t['last']!=self.ip:
                        t['state']='inconclusive'
                if 'tcp' in mods:
                    self.progress('tcp')
                    self.e['tcp']=web(self.ip,self.dev) if 'port' in self.dev else dict(state='skipped',reason='No HTTP service in inventory')
                if 'mtu' in mods:
                    for size in self.c['sizes']:
                        self.ping('df:'+str(size),self.ip,3,('-M','do','-s',str(size)))
                    self.run('tracepath','tracepath','-4','-n','-m','6',self.ip,timeout=10)
            else:
                self.e['guard']=dict(state='skipped',reason='Self target, unexpected source, next hop or interface, or no route')
            if 'arp' in mods:
                after=self.ipjson('neighbors_after','-4','neigh','show','dev',lab.nic)
                self.arp(before,after)
        finally:
            if cap:
                self.e['capture']=cap.stop()
        for key in ('ping','trace','tcp','dns','firewall','mtu','arp','capture'):
            alias={'firewall':'nft','mtu':'tracepath'}.get(key,key)
            if key in mods and alias not in self.e:
                self.e[alias]=dict(state='skipped',reason='Safety preflight blocked this operation')
        self.progress('correlation')
        p=self.e.get('ping',{})
        if previous:
            old=previous['evidence'].get('ping',{})
            if all(k in old and k in p for k in ('avg','loss')):
                self.data['comparison']=dict(previous=previous['id'],avg_change_ms=round(p['avg']-old['avg'],3),
                                             loss_change_points=round(p['loss']-old['loss'],2))
        self.data.update(finished=now(),findings=correlate(self.e,self.c))
        self.data['symptoms']=[k for k,v in self.e.items() if v['state'] in ('fail','timeout')]
        self.data['outcome']=self.data['findings'][0]['category']
        return self.data

    def arp(self,before,after):
        old={n['dst']:n.get('lladdr') for n in before}
        changed=[]; unresolved=[]
        for n in after:
            addr=n['dst']
            mac=n.get('lladdr')
            known=self.lab.ips.get(addr,{}).get('mac')
            if mac and any(x and x!=mac for x in [old.get(addr),known]):
                changed.append([addr,old.get(addr),mac,known])
            if set(n.get('state',[])) & {'INCOMPLETE','FAILED'}:
                unresolved.append(addr)
        ok=self.e['neighbors_after']['state']=='pass'
        self.e['arp']=dict(state=('fail' if unresolved or changed else 'pass') if ok else 'unavailable',
                           unresolved=unresolved,changed=changed)
