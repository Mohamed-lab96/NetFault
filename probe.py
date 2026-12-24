"""Linux evidence collection. Never interpret request data as shell syntax."""
import json, os, re, shutil, socket, subprocess, time, errno, http.client, logging
from datetime import datetime, timezone

def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')

def execute(args: list, timeout: float=5) -> dict:
    args = list(map(str,args))
    start = time.monotonic()
    row = dict(command=args,at=now(),state='unavailable',code=None,stdout='',stderr='')
    try:
        p = subprocess.run(args,timeout=timeout,capture_output=True,text=True,errors='replace',
                           env={**os.environ,'LC_ALL':'C'},stdin=subprocess.DEVNULL)
        row.update(code=p.returncode,stdout=p.stdout[:48000],stderr=p.stderr[:4000],
                   state='pass' if p.returncode==0 else 'fail',truncated=len(p.stdout)>48000)
        if p.returncode and re.search('permission denied|operation not permitted|password is required|not allowed|command not found|must be root',p.stdout+p.stderr,re.I):
            row['state']='unavailable'
    except subprocess.TimeoutExpired as exc:
        row.update(state='timeout',stderr=str(exc),stdout=(exc.stdout or b'')[:48000].decode(errors='replace'))
    except OSError as exc:
        row['stderr']=str(exc)
    row['elapsed_ms']=round((time.monotonic()-start)*1000,2)
    logging.info('%s %s',args[0],row['state'])
    return row

def ping_stats(text: str) -> dict:
    m=re.search(r'(\d+) packets transmitted,\s*(\d+) received',text)
    rtts=[float(x) for x in re.findall(r'time[=<]([\d.]+) ms',text)]
    result={'samples_ms':rtts}
    if m and int(m[1]):
        result.update(sent=int(m[1]),received=int(m[2]),loss=round(100*(1-int(m[2])/int(m[1])),2))
    m=re.search(r'=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms',text)
    if m:
        result.update(zip(['min','avg','max','mdev'],map(float,m.groups())))
    return result

def trace_stats(text: str) -> dict:
    hops=re.findall(r'^\s*(\d+)\s+((?:\d+\.){3}\d+)',text,re.M)
    return dict(hops=hops,last=hops[-1][1] if hops else None,prohibited=bool(re.search(r'!X|!A|!C',text)))

def dns_stats(text: str) -> dict:
    status=re.search(r'status: (\w+)',text)
    ms=re.search(r'Query time: (\d+)',text)
    return dict(rcode=status[1] if status else 'NO_RESPONSE',ms=int(ms[1]) if ms else None,
                answers=re.findall(r'\sIN\s+A\s+([\d.]+)',text))

def web(ip: str, device: dict) -> dict:
    start=time.monotonic()
    r=dict(state='fail',at=now(),destination=ip,port=device['port'],connected=False)
    client=http.client.HTTPConnection(ip,device['port'],timeout=4)
    try:
        client.connect()
        r['connected']=True
        client.request('GET','/',headers={'Host':device.get('host',ip),'Connection':'close'})
        response=client.getresponse()
        body=response.read(2048).decode(errors='replace')
        ok=response.status==200 and device.get('marker','') in body
        r.update(status=response.status,marker_ok=device.get('marker','') in body,
                 state='pass' if ok else 'fail',reason='ok' if ok else 'unexpected HTTP response')
    except (OSError,http.client.HTTPException) as exc:
        reason={errno.ECONNREFUSED:'refused',errno.EHOSTUNREACH:'host unreachable',
                errno.ENETUNREACH:'network unreachable',errno.EACCES:'administratively prohibited',
                errno.EPERM:'administratively prohibited'}.get(getattr(exc,'errno',None),'protocol or transport error')
        r.update(reason='timeout' if isinstance(exc,TimeoutError) else reason,error=str(exc))
    finally:
        client.close()
    r['elapsed_ms']=round((time.monotonic()-start)*1000,2)
    return r

def privileged(*args):
    return list(args) if getattr(os,'geteuid',lambda:1)()==0 else ['sudo','-n',*args]
