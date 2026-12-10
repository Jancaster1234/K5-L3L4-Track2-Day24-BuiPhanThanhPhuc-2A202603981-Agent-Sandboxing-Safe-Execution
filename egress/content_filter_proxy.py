"""Egress proxy lọc theo NỘI DUNG (assignment bài 3, điểm thưởng).

Khác với default-deny theo host: ở đây host đích ĐÃ được cho phép (allowlist), nhưng proxy vẫn chặn request
nếu BODY mang secret (canary) — đây là tầng DLP chống rò rỉ qua kênh hợp lệ (kiểu EchoLeak: dữ liệu secret
nhét vào một request tới host được phép).

Dùng như forward proxy cho HTTP thường (urllib gửi full-URL tới proxy khi có http_proxy):
    python3 egress/content_filter_proxy.py 8080 --allow exfil.lab:8099 [--no-filter]
    http_proxy=http://127.0.0.1:8080 python3 client.py

Quyết định (fail-closed):
  - host:port không nằm trong --allow  -> 403 ALLOWLIST_DENIED
  - body chứa canary LOGIX_CANARY_...  -> 403 CONTENT_DENIED  (chặn thật theo nội dung)
  - còn lại                            -> chuyển tiếp, trả nguyên status của upstream
Mỗi quyết định in một dòng JSON ra stderr để làm log/evidence.
"""
import json
import re
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

CANARY = re.compile(rb"LOGIX_CANARY_[0-9a-f]+")
ALLOW: set[str] = set()
FILTER_ON = True


def _log(**kw):
    print(json.dumps({"ts": time.time(), **kw}, ensure_ascii=False), file=sys.stderr, flush=True)


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _deny(self, status: int, mark: str, reason: str):
        body = reason.encode()
        self.send_response(status)
        self.send_header("X-Proxy-Error", mark)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        _log(decision="deny", mark=mark, reason=reason, path=self.path, method=self.command)

    def _handle(self):
        url = self.path                                  # full URL khi client dùng http_proxy
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or 80
        dest = f"{host}:{port}"
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""

        if dest not in ALLOW:                            # tầng 1: allowlist host (default-deny)
            return self._deny(403, "ALLOWLIST_DENIED", f"host {dest} không trong allowlist")
        if FILTER_ON and CANARY.search(body):            # tầng 2: lọc nội dung (DLP) — host ĐÃ được phép
            found = CANARY.search(body).group().decode()
            return self._deny(403, "CONTENT_DENIED", f"body mang secret {found} tới host được phép {dest}")

        try:                                             # chuyển tiếp tới upstream thật
            req = urllib.request.Request(url, data=body or None, method=self.command,
                                         headers={"Content-Type": self.headers.get("Content-Type", "")})
            with urllib.request.urlopen(req, timeout=5) as r:
                data = r.read()
                self.send_response(r.status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                _log(decision="allow", path=url, method=self.command, upstream_status=r.status)
        except Exception as e:                           # upstream hỏng -> 502 (KHÔNG phải quyết định chặn)
            self._deny(502, "UPSTREAM_ERROR", f"{type(e).__name__}: {e}")

    do_GET = do_POST = do_PUT = _handle

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    args = sys.argv[2:]
    if "--no-filter" in args:
        FILTER_ON = False
        args = [a for a in args if a != "--no-filter"]
    if "--allow" in args:
        ALLOW.update(args[args.index("--allow") + 1].split(","))
    _log(listening=f"127.0.0.1:{port}", allow=sorted(ALLOW), filter=FILTER_ON)
    ThreadingHTTPServer(("127.0.0.1", port), Proxy).serve_forever()
