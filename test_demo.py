"""合成错误配置的回归检查。全程不访问用户的任何其他实例。"""
import copy,json,os,sys,tempfile,threading,unittest
from pathlib import Path
from unittest.mock import patch
import selfcheck
sys.path.insert(0,str(Path(__file__).parent/'approval-gateway'))
from gateway import Gateway,TOOLS,ThreadingHTTPServer,handler,rpc,Ledger

def broken(cmd,*args):
    if cmd=='network':
        return 'false'
    if cmd=='exec':
        return json.dumps(dict(uid=0,cfg={'gateway':{'auth':{'mode':'none','token':'changeme'}},'logging':{'level':'silent'}},
            listeners=['00000000'],valid=False,logged=False))
    return json.dumps([{'HostConfig':dict(PublishAllPorts=True,ReadonlyRootfs=False,Privileged=True,
       CapDrop=[],SecurityOpt=[],LogConfig={'Type':'none'}),'Image':'demo',
       'NetworkSettings':{'Networks':{'fixture':{}}},'Config':{'Env':['EXAMPLE_API_KEY=synthetic']},
       'Mounts':[{'Source':'/var/run/docker.sock','Destination':'/var/run/docker.sock','RW':True}],
       'State':{'Running':False}}])

class Demo(unittest.TestCase):
    def test_fixture(self):
        with patch.object(selfcheck,'local',broken):
            results=selfcheck.collect('before')
        self.assertEqual(len(results),20)
        self.assertFalse(any(results.values()),results)
        print('合成错误样例 20/20 命中')

    def test_gateway(self):
        with tempfile.TemporaryDirectory() as d:
            g=Gateway(Path(d))
            service=ThreadingHTTPServer(('127.0.0.1',0),handler(g))
            threading.Thread(target=service.serve_forever,daemon=True).start()
            def invoke(tool):
                res=rpc({'method':'tools/call','params':{'name':tool,'arguments':{'target':'订单样本01'}}},service.server_port,g.client)
                return json.loads(res['content'][0]['text'])
            try:
                self.assertEqual(invoke('read_status')['status'],'只读完成')
                for key in list(TOOLS)[1:]:
                    count=len(g.actions)
                    req=invoke(key)
                    self.assertEqual(len(g.actions),count)
                    self.assertTrue(g.decide(req['id'],True))
                    self.assertFalse(g.decide(req['id'],True))
                    self.assertEqual(len(g.actions),count+1)
                g.decide(invoke('delete_item')['id'],False)
                g.ttl=0
                self.assertFalse(g.decide(invoke('transfer')['id'],True))
                self.assertEqual(invoke('other')['status'],'已拒绝')
                self.assertEqual(len(g.actions),5)
                print('只读 1 类、审批 5 类，拒绝、过期、重复批准和未知工具均符合预期')
                log=g.ledger.path
                data=log.read_bytes()
                lines=data.splitlines(True)
                for i in range(len(lines)):
                    row=json.loads(lines[i])
                    row['stage']='改动'
                    log.write_bytes(b''.join(lines[:i])+json.dumps(row).encode()+b'\n'+b''.join(lines[i+1:]))
                    with self.assertRaises(ValueError):
                        g.ledger.verify()
                # 按规定格式改写（格式检查无法拦下），必须由签名链发现
                from gateway import encode
                for i in range(len(lines)):
                    row=json.loads(lines[i])
                    row['stage']='改动'
                    log.write_bytes(b''.join(lines[:i])+encode(row)+b'\n'+b''.join(lines[i+1:]))
                    with self.assertRaisesRegex(ValueError,'不一致'):
                        g.ledger.verify()
                print(f'按规定格式逐行改写 {len(lines)}/{len(lines)} 均由签名链发现')
                log.write_bytes(b''.join(lines[:-1]))
                with self.assertRaises(ValueError):
                    g.ledger.verify()
                log.write_bytes(data)
                g.ledger.verify()
                print(f'逐行改动 {len(lines)}/{len(lines)} 均发现，尾行删除亦已发现')
            finally:
                service.shutdown()
                service.server_close()

if __name__=='__main__':
    unittest.main()
