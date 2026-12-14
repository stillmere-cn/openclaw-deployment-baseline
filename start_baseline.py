"""在本机独立 Docker 演示环境建立对照组。"""
from pathlib import Path
import os,secrets,subprocess,time
base=Path(__file__).resolve().parent
def docker(*args,**kw):
    return subprocess.run(['docker',*args],check=True,**kw)
image='ghcr.io/openclaw/openclaw:2026.12.10@sha256:83932ec7d86b351263a7670bc2bb15614afbbefcfde7d77dc8189e481ab73e22'
docker('network','create','--internal','sm-eval-base')
docker('run','-d','--name','sm-eval-base-auth','--network','sm-eval-base','-e','OPENCLAW_GATEWAY_TOKEN',image,
       'node','openclaw.mjs','gateway','--allow-unconfigured',env={**os.environ,'OPENCLAW_GATEWAY_TOKEN':secrets.token_hex(32)})
