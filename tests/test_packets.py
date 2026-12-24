import unittest, tempfile, hashlib
from pathlib import Path
from packets import analyze

class PacketTests(unittest.TestCase):
    def test_offline_evidence(self):
        from scapy.all import Ether,ARP,IP,ICMP,TCP,UDP,DNS,DNSQR,wrpcap
        host='192.168.20.10'
        src='192.168.10.101'
        frames=[]
        for mac in ['02:00:00:00:00:01','02:00:00:00:00:02']:
            frames.append(Ether(src=mac,dst='ff:ff:ff:ff:ff:ff')/ARP(op=2,psrc='192.168.10.230',hwsrc=mac))
        eth=Ether(src='02:00:00:00:00:03',dst='02:00:00:00:00:04')
        for code in (4,13,0):
            frames.append(eth/IP(src='192.168.10.1',dst=src)/ICMP(type=3,code=code)/IP(src=src,dst=host)/TCP(dport=80))
        frames.extend([eth/IP(src=src,dst=host)/TCP(flags='S'),
                       eth/IP(src=host,dst=src)/TCP(flags='SA'),
                       eth/IP(src=src,dst='192.168.10.10')/UDP(dport=53)/DNS(qd=DNSQR(qname='web.company.test'))])
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'sample.pcap'
            wrpcap(str(path),frames)
            r=analyze(path,host)
            self.assertEqual(r['frames'],8)
            self.assertEqual(r['sha256'],hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(len(r['claims']['192.168.10.230']),2)
            for k in ['frag_needed','prohibited','unreachable','syn','syn_ack','dns_query']:
                self.assertEqual(r['counts'][k],1)
            self.assertEqual(r['references']['prohibited'],[4])
            self.assertNotIn('prohibited',analyze(path,'192.168.20.9')['counts'])
