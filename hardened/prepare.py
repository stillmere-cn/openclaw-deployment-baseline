"""在独立 Linux 工作目录中运行。拒绝复用软链接，重复执行保留已有密钥。"""
from pathlib import Path
import os,secrets
base=Path(__file__).resolve().parent/'.local'
os.umask(0o077)
if base.is_symlink():
    raise RuntimeError('请使用独立目录')
base.mkdir(exist_ok=True)
key=base/'access'
for name in ['state','logs']:
    folder=base/name
    if folder.is_symlink():
        raise RuntimeError('目录不能为软链接')
    folder.mkdir(exist_ok=True)
    if os.getuid()==0:
        os.chown(folder,1000,1000)
    if folder.stat().st_uid!=1000:
        raise RuntimeError('请在隔离 Linux 实例内以 UID 1000 或管理员执行准备')
if not key.exists():
    with key.open('x') as f:
        f.write(secrets.token_hex(32))
if key.is_symlink() or not key.is_file():
    raise RuntimeError('访问令牌文件须为普通文件')
if os.getuid()==0:
    os.chown(key,1000,1000)
key.chmod(0o400)
print('本机独立状态、日志及文件凭证已就绪')

config=base/'state/openclaw.json'
if not config.exists():
    with config.open('x') as output:
        output.write((base.parent/'openclaw.json').read_text())
    if os.getuid()==0:
        os.chown(config,1000,1000)
    config.chmod(0o600)
