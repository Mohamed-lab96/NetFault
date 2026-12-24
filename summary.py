"""Print a compact, shareable subset of the most recent run."""
from app import History,Path,json
def latest():
    h=History(Path.home()/'.local/state/netfault')
    r=json.loads(h.sql('SELECT body FROM runs ORDER BY rowid DESC LIMIT 1')[0][0])
    e=r['evidence']
    def value(k,f='state'): return e.get(k,{}).get(f)
    counts=value('capture','counts') or {}
    print(json.dumps(dict(id=r['id'],started=r['started'],outcome=r['outcome'],confidence=r['findings'][0]['confidence'],
        loss=value('ping','loss'),mean=value('ping','avg'),dns=value('primary'),resolver=value('resolver_check'),
        control=value('control'),http=value('tcp','status'),reason=value('tcp','reason'),df=value('df:1472','loss'),
        hop=value('trace','last'),frames=value('capture','frames'),sha256=value('capture','sha256'),
        signals={k:v for k,v in counts.items() if not k.startswith('claim ')},
        conflicts=[ip for ip,macs in (value('capture','claims') or {}).items() if len(macs)>1],
        issues={k:v['state'] for k,v in e.items() if v['state']!='pass'})))
if __name__=='__main__':latest()
