"""Bounded capture on one validated interface, followed by offline decoding."""
import hashlib, os, signal, shutil, subprocess, time
from collections import Counter, defaultdict
from pathlib import Path
from probe import execute, now, privileged
from settings import FILTERS

def analyze(path: Path, target: str) -> dict:
    import scapy.all as sc
    counts, claims, refs = Counter(), defaultdict(Counter), defaultdict(list)
    packets=0
    with sc.PcapReader(str(path)) as reader:
        for i,p in enumerate(reader,1):
            if i>800:
                break
            packets=i
            def note(label):
                counts[label]+=1
                if len(refs[label])<12:
                    refs[label].append(i)
            if sc.ARP in p:
                a=p[sc.ARP]
                note('arp_request' if a.op==1 else 'arp_reply')
                if a.op in (1,2) and a.psrc!='0.0.0.0':
                    claims[a.psrc][a.hwsrc.lower()]+=1
                    note('claim '+a.psrc+' '+a.hwsrc.lower())
            if sc.IP not in p:
                continue
            ip=p[sc.IP]
            if ip.frag or ip.flags.MF:
                note('fragment')
            if ip.proto==1 and sc.ICMP in p:
                note('icmp')
                ic=p[sc.ICMP]
                if ic.type==3 and getattr(ic.payload,'dst',None)==target:
                    if ic.code==4:
                        note('frag_needed')
                    if ic.code in (9,10,13):
                        note('prohibited')
                    if ic.code in (0,1):
                        note('unreachable')
            if sc.DNS in p:
                note('dns_answer' if p[sc.DNS].qr else 'dns_query')
            if ip.proto==6 and sc.TCP in p:
                note('tcp')
                if target in (ip.src,ip.dst):
                    t=p[sc.TCP]
                    if t.flags.R:
                        note('reset')
                    if t.flags.S:
                        note('syn_ack' if t.flags.A else 'syn')
            if sc.DHCP in p:
                note('dhcp')
    return dict(frames=packets,counts=dict(counts),claims={k:dict(v) for k,v in claims.items()},
                references=dict(refs),sha256=hashlib.sha256(path.read_bytes()).hexdigest())

class Capture:
    def __init__(self, path: Path, nic: str, preset: str, target: str):
        self.path,self.target=path,target
        self.row=dict(state='unavailable',at=now(),interface=nic,filter=FILTERS[preset])
        self.process=None
        if os.name!='posix' or not shutil.which('tcpdump'):
            self.row['error']='Linux tcpdump unavailable'
            return
        import pwd
        user=pwd.getpwuid(os.getuid()).pw_name
        args=privileged('timeout','-s','INT','-k','3','100','tcpdump','-U','-Z',user,'-i',nic,
                        '-s','1536','-c','800','-nn','-w','-',FILTERS[preset])
        self.row['command']=args
        try:
            with path.open('xb') as f:
                self.process=subprocess.Popen(args,stdout=f,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL,
                                             start_new_session=True,env={**os.environ,'LC_ALL':'C'})
            for _ in range(40):
                if self.process.poll() is not None or path.stat().st_size>=24:
                    break
                time.sleep(.05)
        except OSError as e:
            self.row['error']=str(e)

    def stop(self):
        p=self.process
        if not p:
            return self.row
        try:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
            try:
                err=p.communicate(timeout=6)[1]
            except subprocess.TimeoutExpired:
                p.terminate()
                err=p.communicate(timeout=105)[1]
            self.row.update(stderr=err.decode(errors='replace')[-2000:],code=p.returncode)
            if self.path.stat().st_size>=24:
                self.row.update(file=self.path.name)
                self.row.update(analyze(self.path,self.target))
                self.row['state']='pass' if self.row['frames'] else 'inconclusive'
                self.row['tshark']=execute(['tshark','-n','-r',self.path,'-q','-z','io,phs'],12)
            else:
                self.path.unlink(missing_ok=True)
        except Exception as e:
            self.row['error']=str(e)
        return self.row
