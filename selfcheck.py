#!/usr/bin/env python3
"""本机 OpenClaw 演示环境的只读策略核对。只读取指定实例，报告不包含原始配置。"""
import argparse
import datetime
import html
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ITEMS = json.loads((ROOT/'checklist.yaml').read_text(encoding='utf-8'))
NAMES = {'before':'sm-eval-base-auth','after':'sm-eval-safe-agent-1'}

def local(*args):
    return subprocess.check_output(['docker','--host','unix:///var/run/docker.sock',*args],
                                   text=True,stderr=subprocess.DEVNULL,timeout=15)

def container(name):
    return json.loads(local('inspect','--type=container',name))[0]

def literal(value):
    return isinstance(value,str) and bool(value.strip()) and not value.startswith('$')

def inline_secret(obj):
    if isinstance(obj,list):
        return any(inline_secret(v) for v in obj)
    if not isinstance(obj,dict):
        return False
    return any((re.search(r'(?:token|password|api[_-]?key|secret|private[_-]?key)$',k,re.I)
                and literal(v)) or inline_secret(v) for k,v in obj.items())

def strong(value):
    return (isinstance(value,str) and len(value)>=24 and len(set(value))>=9 and
            not re.search('changeme|default|example|your.token|password|replace.me',value,re.I))

def collect(profile,name=None,proxy_name=None):
    name=name or NAMES[profile]
    proxy_name=proxy_name or ('sm-eval-safe-proxy-1' if profile=='after' else None)
    obj=container(name)
    h=obj['HostConfig']
    env=dict(s.split('=',1) for s in obj['Config']['Env'] if '=' in s)
    networks=list(obj['NetworkSettings']['Networks'])
    internal=bool(networks) and all(local('network','inspect',n,'--format','{{.Internal}}').strip()=='true' for n in networks)
    mounts=obj['Mounts']
    # 只读取本演示网关的配置和本进程网络命名空间内的管理端口，不发网络请求。
    script=r"""
const fs=require('fs');
const path='/home/node/.openclaw/openclaw.json';
const cfg=fs.existsSync(path)?JSON.parse(fs.readFileSync(path,'utf8')):{};
const port=(cfg.gateway?.port??18789).toString(16).toUpperCase();
const listeners=[];
for(const proc of ['/proc/net/tcp','/proc/net/tcp6']){
 if(!fs.existsSync(proc)) continue;
 for(const s of fs.readFileSync(proc,'utf8').trim().split('\n').slice(1)){
  const a=s.trim().split(/\s+/);
  if(a[3]==='0A'&&a[1].endsWith(':'+port))listeners.push(a[1].split(':')[0]);
 }
}
const file='/run/secrets/access';
const stat=fs.existsSync(file)?fs.statSync(file):null;
const value=stat?fs.readFileSync(file,'utf8').trim():'';
const valid=!!(stat&&(stat.mode&0o077)===0&&value.length>=24&&new Set(value).size>=9&&!/default|changeme|example|password|replace.me/i.test(value));
const log=cfg.logging?.file;
console.log(JSON.stringify({uid:process.getuid(),cfg,listeners,valid,logged:!!(log&&fs.existsSync(log)&&fs.statSync(log).size)}))
"""
    data=json.loads(local('exec',name,'node','-e',script))
    cfg=data['cfg']
    auth=cfg.get('gateway',{}).get('auth',{})
    token=auth.get('token') or auth.get('password') or env.get('OPENCLAW_GATEWAY_TOKEN')
    provider=cfg.get('secrets',{}).get('providers',{}).get('access',{})
    file_ref=(token=={'source':'file','provider':'access','id':'value'} and
              provider.get('path')=='/run/secrets/access' and provider.get('source')=='file')
    proxy_ok=False
    if proxy_name:
        proxy=container(proxy_name)
        domains=local('exec',proxy_name,'cat','/app/allowlist.txt').splitlines()
        domains=[s.strip() for s in domains if s.strip() and not s.lstrip().startswith('#')]
        proxy_ok=(proxy['State']['Running'] and bool(domains)
                  and all(re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+',d) for d in domains)
                  and set(networks)<=set(proxy['NetworkSettings']['Networks'])
                  and all(env.get(k)=='http://proxy:3128' for k in ('HTTP_PROXY','HTTPS_PROXY'))
                  and env.get('NO_PROXY')=='127.0.0.1,localhost,::1'
                  and any(m['Destination']=='/app/allowlist.txt' and not m['RW'] for m in proxy['Mounts']))
    loop={'0100007F','00000000000000000000000001000000'}
    ls=data['listeners']
    log=h.get('LogConfig',{})
    tools=cfg.get('tools',{}).get('allow',[])
    is_local=bool(ls) and set(ls)<=loop
    state=obj['State']
    level=cfg.get('logging',{}).get('level','info')
    return {
      'N1':is_local,'N2':not h.get('PublishAllPorts') and all(
       p.get('HostIp') in ('127.0.0.1','::1') for values in (h.get('PortBindings') or {}).values() for p in (values or [])),
      'N3':state['Running'] and state.get('Health',{}).get('Status')=='healthy',
      'A1':bool(token) and auth.get('mode','token') in ('token','password'),
      'A2':data['valid'] if file_ref else strong(token),
      'K1':not inline_secret(cfg),'K2':not inline_secret(env),
      'K3':file_ref and any(m['Destination']=='/run/secrets/access' and not m['RW'] for m in mounts),
      'P1':isinstance(tools,list) and bool(tools) and all(isinstance(t,str) and t and '*' not in t for t in tools),
      'I1':data['uid']!=0,'I2':h['ReadonlyRootfs'],'I3':not h['Privileged'],
      'I4':'ALL' in (h['CapDrop'] or []) and not h.get('CapAdd') and any(
        x.startswith('no-new-privileges') and not x.endswith('false') for x in h['SecurityOpt'] or []),
      'I5':not any(p.endswith(('docker.sock','containerd.sock','podman.sock')) or p.rstrip('/') in ('','/run','/var/run')
                  for m in mounts for p in [m['Destination'],m['Source']]),
      'I6':all((h.get(k) or 0)>0 for k in ('NanoCpus','Memory','PidsLimit')),
      'E1':internal,'E2':proxy_ok and internal,
      'L1':level not in ('silent','off','none') and log.get('Type')!='none' and bool(ls),
      'L2':data['logged'] and any(m['Destination']=='/var/log/agent' and m['RW'] for m in mounts)
        and bool(log.get('Config',{}).get('max-size')) and int(log.get('Config',{}).get('max-file',0))>0,
      'U1':bool(re.fullmatch(r'sha256:[0-9a-f]{64}',obj.get('Image','')))
    }

NOTES={
    'before':'对照组：OpenClaw 2026.12.10 官方镜像，按常见做法启动。官方镜像在未配置鉴权时会拒绝启动，这是好的默认；对照组按常见做法补一个随机令牌后启动，其余保持默认。未接模型，未映射宿主端口。',
    'after':'加固组：同一官方镜像，使用本目录 hardened 模板启动。未接模型，未映射宿主端口。',
}
TITLES={'before':'01_常见部署（未加固）','after':'02_加固后'}

def render(flags,title,directory,notes=''):
    auto=[r for r in ITEMS if r['mode']=='本机检查']
    assert set(flags)=={r['id'] for r in auto}
    good=sum(flags.values())
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    summary=f'自动项 {good}/{len(auto)} 通过 · {len(auto)-good} 项未达标 · 人工复核 {len(ITEMS)-len(auto)} 项'
    md=[f'# {title}',stamp,summary,notes,'','|编号|领域|核对内容|结果|修复或维持措施|','|---|---|---|---|---|']
    rows=[]
    for item in sorted(ITEMS,key=lambda r: (2 if r['id'] not in flags else int(flags[r['id']]))):
        k=item['id']
        status='人工复核' if k not in flags else ('通过' if flags[k] else '不通过')
        css={'通过':'yes','不通过':'no','人工复核':'manual'}[status]
        row=[k,item['group'],item['check'],status,item['fix']]
        md.append('|'+'|'.join(row)+'|')
        rows.append(f'<tr class="{css}">'+''.join('<td>'+html.escape(str(x))+'</td>' for x in row)+'</tr>')
    page="""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{margin:0;background:#f4f6f5;color:#203634;font:16px/1.6 "Microsoft YaHei",sans-serif}main{margin:auto;max-width:1160px;padding:34px}header{background:#123b37;color:#fff;padding:28px 32px;border-radius:14px}header small{color:#b8dacd;letter-spacing:1px}h1{font-size:34px;margin:8px 0}strong{font-size:21px;color:#c2e8d9}p{font-size:14px;margin:20px 0}table{width:100%;border-collapse:collapse;background:white}th,td{text-align:left;padding:12px;border-bottom:1px solid #dde6e2;font-size:14px}th{background:#dceae5}td:first-child{font:14px Consolas}td:nth-child(4){white-space:nowrap;font-weight:bold;color:#716b57}.no td:nth-child(4){color:#a33c26}.yes td:nth-child(4){color:#126552}tr{break-inside:avoid}td:nth-child(2){width:130px}td:nth-child(3){width:245px}@media(max-width:720px){main{padding:12px}header{padding:16px}h1{font-size:22px}table{min-width:750px}div{overflow:auto}}</style>"""
    page+=f'<title>{title}</title><main><header><small>静影沉璧　/　部署基线　 ·　{stamp}</small><h1>{title}</h1><strong>{summary}</strong></header><p>{notes}</p><div><table><tr><th>编号</th><th>领域</th><th>核对内容</th><th>结果</th><th>修复或维持措施</th></tr>'+''.join(rows)+'</table></div></main></html>'
    directory.mkdir(exist_ok=True,parents=True)
    (directory/(title+'.html')).write_text(page,encoding='utf-8')
    (directory/(title+'.md')).write_text('\n\n'.join(md[:4])+'\n'+'\n'.join(md[4:])+'\n',encoding='utf-8')
    print(title,summary)
    return good==len(auto)

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('profile',choices=NAMES)
    parser.add_argument('--out',type=Path,default=ROOT/'reports')
    parser.add_argument('--container',help='要检查的智能体容器名，默认使用演示实例')
    parser.add_argument('--proxy',help='出站代理容器名，用于核对出站名单')
    args=parser.parse_args()
    try:
        flags=collect(args.profile,args.container,args.proxy)
    except Exception as error:
        raise SystemExit('无法取到指定演示实例的完整证据。请检查本机 Docker 与运行状态。'+type(error).__name__)
    raise SystemExit(0 if render(flags,TITLES[args.profile],args.out,NOTES[args.profile]) else 1)
