"""显式 HTTPS 出口。只允许指定主机的 443，拒绝其他协议和非公网解析结果。"""
import ipaddress
import selectors
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ALLOWED = {line.strip().lower() for line in Path('/app/allowlist.txt').read_text().splitlines()
           if line.strip() and not line.lstrip().startswith('#')}

class Proxy(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        host, _, port = self.path.lower().rpartition(':')
        if port != '443' or host not in ALLOWED:
            self.send_error(403)
            return
        try:
            addresses = socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)
            if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
                self.send_error(403)
                return
            upstream = socket.create_connection((addresses[0][4][0],443),timeout=6)
        except OSError:
            self.send_error(502)
            return
        with upstream, selectors.DefaultSelector() as poll:
            self.send_response(200,'Connection Established')
            self.end_headers()
            poll.register(self.connection,selectors.EVENT_READ,upstream)
            poll.register(upstream,selectors.EVENT_READ,self.connection)
            while True:
                active = poll.select(30)
                if not active:
                    return
                for key,_ in active:
                    block = key.fileobj.recv(65536)
                    if not block:
                        return
                    key.data.sendall(block)

if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0',3128),Proxy).serve_forever()
