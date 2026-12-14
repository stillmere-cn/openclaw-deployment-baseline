"""本机演示：MCP 标准输入输出代理、人工审批页与合成工具。"""
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import datetime, hashlib, hmac, html, json, os, secrets, sys, threading, time, urllib.request

def encode(x):
    return json.dumps(x,ensure_ascii=False,separators=(',',':'),sort_keys=True,allow_nan=False).encode()

def put(path,content):
    tmp=path.with_suffix('.tmp')
    tmp.write_bytes(content)
    os.replace(tmp,path)

class Ledger:
    def __init__(self,directory):
        directory.mkdir(exist_ok=True,parents=True)
        self.path=directory/'audit.jsonl'
        self.head=directory/'head'
        self.key=directory/'integrity.key'
        if not any(p.exists() for p in [self.key,self.head,self.path]):
            self.key.write_bytes(secrets.token_bytes(32))
            self.path.touch()
            self.seal(0,'0'*64)
        self.verify()

    def sign(self,payload):
        return hmac.new(self.key.read_bytes(),encode(payload),'sha256').hexdigest()

    def seal(self,count,last):
        put(self.head,self.sign([count,last]).encode())

    def verify(self):
        last='0'*64
        count=0
        with self.path.open('rb') as records:
            for count,raw in enumerate(records,1):
                obj=json.loads(raw)
                if raw!=encode(obj)+b'\n':
                    raise ValueError('审计行格式变动')
                digest=obj.pop('hash')
                if (obj['prev']!=last or obj['seq']!=count or
                        not hmac.compare_digest(digest,self.sign(obj))):
                    raise ValueError(f'审计第 {count} 行不一致')
                last=digest
        if not hmac.compare_digest(self.sign([count,last]),self.head.read_text()):
            raise ValueError('审计尾部校验失败')
        return count,last

    def append(self,record):
        count,last=self.verify()
        row=dict(record,seq=count+1,prev=last,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
        row['hash']=self.sign(row)
        with self.path.open('ab') as log:
            log.write(encode(row)+b'\n')
            log.flush()
            os.fsync(log.fileno())
        self.seal(count+1,row['hash'])

TOOLS={'read_status':'读取样例状态','send_email':'模拟发信','change_config':'模拟改配置',
       'delete_item':'模拟删除','transfer':'模拟转账','run_command':'模拟执行命令'}
SAMPLES=['订单样本01','演示附件02','演示配置03']
SPEC=[{'name':key,'description':desc,'inputSchema':{'type':'object','required':['target'],
       'properties':{'target':{'type':'string','enum':SAMPLES}},'additionalProperties':False}}
      for key,desc in TOOLS.items()]

class Gateway:
    def __init__(self,root,ttl=300):
        self.lock=threading.RLock()
        self.ledger=Ledger(root)
        self.pending={}
        self.actions=[]
        self.ttl=ttl
        self.admin=secrets.token_urlsafe(20)
        self.csrf=secrets.token_urlsafe(24)
        self.client=secrets.token_urlsafe(32)

    def record(self,rid,tool,args,stage):
        self.ledger.append(dict(request=rid,tool=tool if tool in TOOLS else 'unknown',
                                args_digest=hashlib.sha256(encode(args)).hexdigest(),stage=stage))

    def call(self,tool,args):
        with self.lock:
            self.expire()
            rid=secrets.token_hex(8)
            if (not isinstance(tool,str) or tool not in TOOLS or not isinstance(args,dict)
                    or set(args)!= {'target'} or args.get('target') not in SAMPLES):
                self.record(rid,'unknown',{},'拒绝无效调用')
                return {'status':'已拒绝'}
            target=args['target']
            if tool=='read_status':
                self.record(rid,tool,args,'只读完成')
                return {'status':'只读完成','target':target,'writes':len(self.actions)}
            self.record(rid,tool,args,'待审批')
            self.pending[rid]=(tool,target,time.monotonic()+self.ttl)
            return {'status':'待审批','id':rid,'message':'等待人工处理，批准后由代理执行一次。'}

    def expire(self):
        with self.lock:
            for rid,(name,target,end) in list(self.pending.items()):
                if time.monotonic()>=end:
                    self.record(rid,name,{'target':target},'已过期')
                    del self.pending[rid]

    def decide(self,rid,approve):
        with self.lock:
            self.expire()
            if rid not in self.pending:
                return False
            name,target,_=self.pending[rid]
            self.record(rid,name,{'target':target},'人工批准' if approve else '人工拒绝')
            del self.pending[rid]
            if approve:
                self.record(rid,name,{'target':target},'合成工具执行')
                self.actions.append((rid,name,target))
            return True

    def page(self):
        with self.lock:
            self.expire()
            n,_=self.ledger.verify()
            items=''
            for rid,(name,target,_) in self.pending.items():
                items+=f'<article><h3>{TOOLS[name]} · {html.escape(target)}</h3><p>请求 {rid}</p><button onclick="act(\'{rid}\',true)">批准一次</button> <button class="deny" onclick="act(\'{rid}\',false)">拒绝</button></article>'
            history=''.join(f'<p>{TOOLS[t]} · {s} · {i}</p>' for i,t,s in reversed(self.actions))
            return """<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>工具审批台</title><style>body{font:16px/1.6 "Microsoft YaHei",sans-serif;background:#f3f6f4;color:#193c35;margin:5vh auto;width:min(740px,90%)}article{padding:22px;background:white;border:1px solid #ceddd8;border-radius:16px;margin-bottom:12px}button{background:#156050;color:white;border:none;padding:11px 24px;border-radius:10px;font:inherit;cursor:pointer}.deny{background:#f2e3dd;color:#75412c}p{color:#43665f}h3{margin:0}</style>"""+f"""<h1>工具审批台</h1><p>本机模拟 · 待审批 {len(self.pending)} 条 · 审计 {n} 行，校验通过</p>
            {items or '<article>暂无待办</article>'}<h2>本次已执行</h2>{history or '暂无写入'}
            <script>async function act(id,approve){{await fetch('/decide',{{method:'POST',headers:{{'X-Review':'{self.csrf}'}},body:JSON.stringify({{id,approve}})}});location.reload()}}
            setTimeout(()=>location.reload(),12000)</script>"""

def handler(g):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def okay_host(self):
            return self.headers.get('Host')=='127.0.0.1:'+str(self.server.server_port)
        def send(self,status,data,kind='application/json'):
            body=data.encode() if isinstance(data,str) else encode(data)
            self.send_response(status)
            self.send_header('Content-Type',kind+'; charset=utf-8')
            self.send_header('X-Frame-Options','DENY')
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def is_admin(self):
            import base64
            return hmac.compare_digest(self.headers.get('Authorization',''),
                'Basic '+base64.b64encode(('review:'+g.admin).encode()).decode())
        def do_GET(self):
            if not self.okay_host() or self.path!='/':
                return self.send(404,{})
            if not self.is_admin():
                self.send_response(401)
                self.send_header('WWW-Authenticate','Basic realm="Review"')
                self.end_headers()
                return
            try:
                self.send(200,g.page(),'text/html')
            except (ValueError,KeyError,OSError,TypeError):
                self.send(503,{'error':'日志校验异常，暂停审批'})
        def do_POST(self):
            if not self.okay_host():
                return self.send(403,{})
            try:
                size=int(self.headers.get('Content-Length','0'))
                if not 0<size<=4096:
                    return self.send(400,{})
                data=json.loads(self.rfile.read(size))
                if not isinstance(data,dict):
                    return self.send(400,{})
                if self.path=='/tool' and hmac.compare_digest(self.headers.get('X-Client',''),g.client):
                    return self.send(200,g.call(data.get('name'),data.get('arguments')))
                if self.path=='/decide' and self.is_admin() and hmac.compare_digest(self.headers.get('X-Review',''),g.csrf):
                    if set(data)!={'id','approve'} or type(data['approve']) is not bool:
                        return self.send(400,{})
                    ok=g.decide(data['id'],data['approve'])
                    return self.send(200 if ok else 409,{'ok':ok})
                self.send(403,{})
            except (ValueError,KeyError,OSError,TypeError):
                self.send(503,{'error':'无法验证请求或日志，操作停止'})
    return Handler

def rpc(req,port,key):
    method=req.get('method')
    if method=='initialize':
        return {'protocolVersion':'2025-06-18','capabilities':{'tools':{}},'serverInfo':{'name':'stillmere-local','version':'1.0'}}
    if method=='tools/list':
        return {'tools':SPEC}
    if method=='tools/call':
        q=urllib.request.Request(f'http://127.0.0.1:{port}/tool',encode(req['params']),headers={'X-Client':key})
        with urllib.request.urlopen(q,timeout=5) as r:
            result=json.load(r)
        return {'isError':result['status']=='已拒绝','content':[{'type':'text','text':encode(result).decode()}]}
    raise KeyError('方法未支持')

if __name__=='__main__':
    os.umask(0o077)
    root=Path(os.environ.get('SM_DEMO_STATE',str(Path.home()/'.stillmere-demo-review')))
    mode=sys.argv[1] if len(sys.argv)>1 else 'server'
    if mode=='verify':
        if not (root/'audit.jsonl').exists():
            raise SystemExit('缺少审计记录')
        print('审计核验通过，行数',Ledger(root).verify()[0])
    elif mode=='server':
        g=Gateway(root)
        service=ThreadingHTTPServer(('127.0.0.1',18766),handler(g))
        put(root/'client',g.client.encode())
        print('本机审批 http://127.0.0.1:18766/ 用户 review，本次口令',g.admin,flush=True)
        service.serve_forever()
    elif mode=='stdio':
        for line in sys.stdin:
            req={}
            try:
                req=json.loads(line)
                if 'id' not in req:
                    continue
                reply={'result':rpc(req,18766,(root/'client').read_text())}
            except Exception:
                reply={'error':{'code':-32603,'message':'本机代理拒绝请求或尚未启动'}}
            print(encode({'jsonrpc':'2.0','id':req.get('id'),**reply}).decode(),flush=True)
