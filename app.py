"""Local workstation interface and command line."""
import argparse, json, logging, os, secrets, sqlite3, threading
from contextlib import closing
from pathlib import Path
from flask import Flask, abort, request, render_template, send_file, redirect, Response
from engine import Investigation
from settings import Lab, MODULES, FILTERS

class History:
    def __init__(self,path):
        self.dir=Path(path)
        self.dir.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.sql('CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,ip TEXT,body TEXT)')
    def sql(self,query,*args):
        with closing(sqlite3.connect(self.dir/'history.db',timeout=10)) as db,db:
            return db.execute(query,args).fetchall()
    def get(self,ident):
        rows=self.sql('SELECT body FROM runs WHERE id=?',ident)
        return json.loads(rows[0][0]) if rows else None
    def recent(self):
        return [json.loads(x[0]) for x in self.sql('SELECT body FROM runs ORDER BY rowid DESC')]
    def run(self,job):
        rows=self.sql('SELECT body FROM runs WHERE ip=? ORDER BY rowid DESC LIMIT 1',job.ip)
        result=job.investigate(json.loads(rows[0][0]) if rows else None)
        self.sql('INSERT INTO runs VALUES(?,?,?)',result['id'],job.ip,json.dumps(result))
        logging.info('%s %s %s',result['id'],job.ip,result['outcome'])
        return result

def create_app(lab,hist):
    app=Flask(__name__,static_folder=None)
    app.config.update(TRUSTED_HOSTS=['localhost','127.0.0.1'],MAX_CONTENT_LENGTH=8192)
    token=secrets.token_hex(24)
    lock=threading.Lock()
    stage={'id':None,'step':'Idle'}
    @app.after_request
    def secure(res):
        res.headers.update({'Cache-Control':'no-store','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff',
                            'Content-Security-Policy':"default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"})
        return res
    @app.get('/')
    @app.get('/<page>')
    def page(page='overview'):
        if page not in ('overview','run','history','captures','network'): abort(404)
        runs=hist.recent() if page in ('overview','history','captures') else []
        return render_template('page.html',page=page,runs=runs,lab=lab,mods=MODULES,filters=FILTERS,
                               token=token,folder=hist.dir,stage=stage.copy())
    @app.post('/run')
    def start():
        if request.form.get('token')!=token: abort(403)
        opts=request.form.to_dict()
        opts['modules']=request.form.getlist('modules')
        try:
            job=Investigation(lab,hist.dir,opts.get('target'),opts,lambda step:stage.update(step=step))
        except (ValueError,OverflowError) as ex: abort(400,str(ex))
        if not lock.acquire(False): abort(409,'Investigation in progress')
        ident=job.data['id']
        stage.update(id=ident,step='Starting')
        def work():
            try:
                hist.run(job)
                stage.update(step='Complete')
            except Exception:
                logging.exception('Investigation failed')
                stage.update(step='Error')
            finally: lock.release()
        threading.Thread(target=work).start()
        return redirect('/results/'+ident,303)
    @app.get('/results/<ident>')
    @app.get('/results/<ident>/<fmt>')
    def results(ident,fmt=None):
        r=hist.get(ident)
        if not r:
            if ident==stage['id'] and not fmt:
                return render_template('page.html',page='progress',stage=stage.copy())
            abort(404)
        if fmt=='pcap':
            if r['evidence'].get('capture',{}).get('file')!=ident+'.pcap':abort(404)
            path=hist.dir/(ident+'.pcap')
            if not path.is_file():abort(404)
            return send_file(path,as_attachment=True)
        if fmt not in (None,'json','html'):abort(404)
        if not fmt:return render_template('page.html',page='results',r=r)
        data=json.dumps(r,indent=2) if fmt=='json' else render_template('page.html',page='results',r=r,offline=True)
        return Response(data,mimetype='application/json' if fmt=='json' else 'text/html',
                        headers={'Content-Disposition':f'attachment; filename="{ident}.{fmt}"'})
    return app

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(required=True,dest='mode')
    d=sub.add_parser('diagnose')
    d.add_argument('target')
    d.add_argument('--modules',default=','.join(MODULES[:-1]))
    d.add_argument('--capture',action='store_true')
    d.add_argument('--filter',default='all',choices=FILTERS)
    d.add_argument('--count',type=int,default=argparse.SUPPRESS)
    d.add_argument('--interval',type=float,default=argparse.SUPPRESS)
    sub.add_parser('serve')
    sub.add_parser('history')
    x=sub.add_parser('export')
    x.add_argument('id')
    x.add_argument('format',choices=['json','html'])
    a=parser.parse_args()
    h=History(Path.home()/'.local/state/netfault')
    logging.basicConfig(filename=h.dir/'events.log',level=logging.INFO,format='%(asctime)s %(message)s')
    lab=Lab()
    if a.mode=='serve':
        create_app(lab,h).run(host='127.0.0.1',port=5050,debug=False)
    elif a.mode=='diagnose':
        a.modules=a.modules.split(',')+(['capture'] if a.capture else [])
        try: job=Investigation(lab,h.dir,a.target,vars(a))
        except ValueError as ex: parser.error(str(ex))
        r=h.run(job)
        print(r['id'],r['outcome'])
        for f in r['findings']:print(f['confidence'],f['reason'],f['action'])
    elif a.mode=='history':
        for r in h.recent():print(r['id'],r['started'],r['target'],r['outcome'])
    else:
        r=h.get(a.id)
        if not r:parser.error('Unknown investigation')
        with create_app(lab,h).app_context():
            print(json.dumps(r,indent=2) if a.format=='json' else render_template('page.html',page='results',r=r,offline=True))
