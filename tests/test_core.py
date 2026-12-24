import unittest, re, tempfile, time, sys
from pathlib import Path
from unittest.mock import patch
from app import History, create_app
from probe import execute,ping_stats,dns_stats,trace_stats
from engine import Investigation
from rules import correlate
from settings import Lab

class Tests(unittest.TestCase):
    def setUp(self):
        self.lab=Lab()
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.h=History(Path(temp.name))

    def test_inventory(self):
        for name in ('WEB1','web.company.test.','192.168.20.10'):
            self.assertEqual(self.lab.target(name),'192.168.20.10')
        for name in ('192.168.20.12','127.0.0.1','::1','web1;id','example.org',''):
            with self.assertRaises(ValueError): self.lab.target(name)
        for o in [dict(count=0),dict(interval='nan'),dict(modules=['exec']),dict(filter='port 22')]:
            with self.assertRaises(ValueError): self.lab.options(o)

    def test_parse(self):
        p=ping_stats('4 packets transmitted, 3 received, 25% packet loss\nrtt min/avg/max/mdev = 1/3/7/2 ms')
        self.assertEqual((p['loss'],p['avg'],p['mdev']),(25,3,2))
        self.assertEqual(dns_stats('status: NOERROR,\nh. 60 IN A 192.168.20.10')['answers'],['192.168.20.10'])
        self.assertEqual(trace_stats(' 1  10.0.0.1 2 ms\n 2 *')['last'],'10.0.0.1')

    def test_errors(self):
        self.assertEqual(execute(['netfault_missing_tool'])['state'],'unavailable')
        self.assertEqual(execute([sys.executable,'-c','import time;time.sleep(2)'],.1)['state'],'timeout')

    def test_hypotheses(self):
        fail=dict(state='fail')
        ok=dict(state='pass')
        for name,e in [
          ('DNS configuration',dict(resolver_check=fail)),
          ('Default gateway',dict(config=dict(**fail,up=True,ip_ok=True,prefix_ok=True,default=[],via=None,expected_gateway='x'))),
          ('Duplicate IP',dict(capture=dict(counts={},claims={'x':{'a':1,'b':1}}))),
          ('Firewall policy',dict(tcp=fail,capture=dict(counts=dict(prohibited=1)))),
          ('Routing',dict(gateway=ok,ping=dict(**fail,loss=100),trace=dict(stdout='!N'))),
          ('Packet loss',dict(ping=dict(loss=25,sent=4))),
          ('Path MTU',{'df:512':ok,'df:1472':dict(**fail,loss=100)}),
          ('DNS service',dict(primary=fail,control=ok)),
          ('DNS record',dict(primary=dict(**fail,rcode='NXDOMAIN'))),
          ('TCP reachability',dict(tcp=dict(**fail,reason='timeout'))),
          ('Incomplete',{}),('Healthy',dict(ping=ok))]:
            with self.subTest(name=name):
                self.assertEqual(correlate(e,self.lab.c)[0]['category'],name)

    def test_guard(self):
        job=Investigation(self.lab,self.h.dir,'WEB1',{})
        with patch.object(job,'ipjson',return_value=[dict(dev='other',prefsrc=self.lab.src)]):
            self.assertFalse(job.allowed(job.ip))

    def test_web_history(self):
        app=create_app(self.lab,self.h)
        app.testing=True
        client=app.test_client()
        self.assertEqual(client.get('/',headers={'Host':'invalid.test'}).status_code,400)
        self.assertEqual(client.post('/run').status_code,403)
        token=re.search('name="token" value="(.*?)"',client.get('/run').text)[1]
        post=dict(token=token,modules='ping',target='WEB1')
        with patch('engine.execute',return_value=dict(state='unavailable',stdout='</pre><script>')):
            resp=client.post('/run',data=post)
            self.assertEqual(resp.status_code,303)
            for _ in range(100):
                if self.h.recent():break
                time.sleep(.03)
        self.assertEqual(len(self.h.recent()),1)
        url=resp.location
        for path in ['/', '/run','/network','/captures','/history',url,url+'/html',url+'/json']:
            self.assertEqual(client.get(path).status_code,200,path)
        self.assertNotIn('<script>',client.get(url+'/html').text)
        self.assertEqual(client.get(url+'/json').json['outcome'],'Incomplete')
        self.assertEqual(client.get(url+'/pcap').status_code,404)
        self.assertEqual(client.post('/run',data={**post,'target':'unknown'}).status_code,400)
