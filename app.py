"""净程：本机进程监控和垃圾清理。只监听 127.0.0.1。"""

from __future__ import annotations

import hmac
import json
import os
import re
import sys
import threading
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(ROOT, "static")
LOCK = os.path.join(ROOT, ".netcheng.port")
TOKEN = os.urandom(24).hex()
ID_RE = re.compile(r"^[a-z0-9-]{1,48}$")

from cleaner import Engine
from processes import Monitor, kill_pids

ENGINE = Engine()
MONITOR = Monitor()
HTTPD: ThreadingHTTPServer | None = None


def _send(handler: BaseHTTPRequestHandler, code: int, payload, content_type: str) -> None:
    data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    handler.wfile.write(data)


def _json(handler: BaseHTTPRequestHandler, code: int, payload: dict) -> None:
    _send(handler, code, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        path = self.path or ""
        if "/api/processes" in path or "/api/health" in path or path.startswith("/favicon"):
            return
        super().log_message(fmt, *args)

    def _authorized(self) -> bool:
        got = self.headers.get("X-App-Token", "")
        return hmac.compare_digest(got, TOKEN)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            raise ValueError("请求太大")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("请求格式不对")
        return data

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in {"/", "/index.html"}:
            self._page()
            return
        if path == "/favicon.ico":
            self._file(os.path.join(STATIC, "favicon.svg"), "image/svg+xml")
            return
        if path == "/api/health":
            _json(self, 200, {"ok": True, "app": "netcheng"})
            return
        if path.startswith("/assets/"):
            self._asset(path[len("/assets/"):])
            return
        if not path.startswith("/api/"):
            _json(self, 404, {"error": "没有这个页面"})
            return
        if not self._authorized():
            _json(self, 403, {"error": "拒绝访问"})
            return
        if path == "/api/processes":
            _json(self, 200, MONITOR.snapshot())
            return
        if path == "/api/scan":
            _json(self, 200, ENGINE.view_scan())
            return
        if path == "/api/clean":
            _json(self, 200, ENGINE.view_clean())
            return
        _json(self, 404, {"error": "没有这个功能"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError):
            _json(self, 400, {"error": "请求格式不对"})
            return
        if not self._authorized():
            _json(self, 403, {"error": "拒绝访问"})
            return
        if path == "/api/processes/kill":
            self._kill(body)
            return
        if path == "/api/scan":
            result = ENGINE.begin_scan()
            code = 409 if result.get("state") == "blocked" else 200
            _json(self, code, result)
            return
        if path == "/api/clean":
            self._clean(body)
            return
        if path == "/api/shutdown":
            _json(self, 200, {"ok": True})
            threading.Thread(target=_shutdown, daemon=True).start()
            return
        _json(self, 404, {"error": "没有这个功能"})

    def _kill(self, body: dict) -> None:
        pids = body.get("pids")
        if not isinstance(pids, list) or len(pids) > 30:
            _json(self, 400, {"error": "一次最多结束 30 个进程"})
            return
        clean: list[int] = []
        for pid in pids:
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                _json(self, 400, {"error": "进程编号不正确"})
                return
            clean.append(pid)
        _json(self, 200, kill_pids(clean))

    def _clean(self, body: dict) -> None:
        ids = body.get("ids")
        if not isinstance(ids, list) or len(ids) > 80 or not all(isinstance(item, str) and ID_RE.fullmatch(item) for item in ids):
            _json(self, 400, {"error": "清理项目不正确"})
            return
        result = ENGINE.begin_clean(ids)
        code = 409 if result.get("state") == "blocked" else 200
        _json(self, code, result)

    def _page(self) -> None:
        file_path = os.path.join(STATIC, "index.html")
        try:
            html = open(file_path, encoding="utf-8").read().replace("__TOKEN__", TOKEN)
        except OSError:
            _json(self, 500, {"error": "页面缺失"})
            return
        _send(self, 200, html, "text/html; charset=utf-8")

    def _asset(self, rel: str) -> None:
        if not rel or os.path.basename(rel).lower() == "index.html" or ".." in rel.replace("\\", "/"):
            _json(self, 404, {"error": "没有这个文件"})
            return
        full = os.path.abspath(os.path.join(STATIC, rel))
        root = os.path.abspath(STATIC)
        if not os.path.normcase(full).startswith(os.path.normcase(root + os.sep)) or not os.path.isfile(full):
            _json(self, 404, {"error": "没有这个文件"})
            return
        kind = "application/octet-stream"
        if full.endswith(".css"):
            kind = "text/css; charset=utf-8"
        elif full.endswith(".js"):
            kind = "application/javascript; charset=utf-8"
        elif full.endswith(".svg"):
            kind = "image/svg+xml"
        self._file(full, kind)

    def _file(self, path: str, content_type: str) -> None:
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError:
            _json(self, 404, {"error": "没有这个文件"})
            return
        _send(self, 200, data, content_type)


def _shutdown() -> None:
    if HTTPD is not None:
        HTTPD.shutdown()


def _probe(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=0.4) as response:
            data = json.loads(response.read().decode("utf-8"))
            return data.get("app") == "netcheng"
    except (OSError, ValueError):
        return False


def _find_existing() -> int | None:
    ports: list[int] = []
    try:
        ports.append(int(open(LOCK, encoding="utf-8").read().strip()))
    except (OSError, ValueError):
        pass
    ports.extend(range(8731, 8741))
    seen: set[int] = set()
    for port in ports:
        if port in seen:
            continue
        seen.add(port)
        if _probe(port):
            return port
    return None


def _remove_lock(port: int) -> None:
    try:
        current = int(open(LOCK, encoding="utf-8").read().strip())
    except (OSError, ValueError):
        return
    if current == port:
        try:
            os.remove(LOCK)
        except OSError:
            pass


def main() -> None:
    global HTTPD
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        pass
    if "--check" in sys.argv:
        from cleaner import run_self_check as check_cleaner
        from processes import run_self_check as check_processes
        check_processes()
        check_cleaner()
        print("SELF CHECK OK")
        return
    if sys.platform != "win32":
        raise SystemExit("净程目前只支持 Windows")
    existing = _find_existing()
    if existing:
        url = f"http://127.0.0.1:{existing}"
        print(f"净程已经在运行：{url}")
        if "--no-browser" not in sys.argv:
            webbrowser.open(url)
        return
    MONITOR.start()
    httpd = None
    port = 0
    last_error: OSError | None = None
    for candidate in range(8731, 8741):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", candidate), Handler)
            port = candidate
            break
        except OSError as exc:
            last_error = exc
    if httpd is None:
        raise SystemExit(f"没有可用端口：{last_error}")
    httpd.daemon_threads = True
    HTTPD = httpd
    with open(LOCK, "w", encoding="utf-8") as handle:
        handle.write(str(port))
    url = f"http://127.0.0.1:{port}"
    print(f"净程已启动：{url}")
    print("关闭这个窗口，或在页面左下角退出，净程就会停止。")
    if "--no-browser" not in sys.argv:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n净程已退出")
    finally:
        _remove_lock(port)
        httpd.server_close()


if __name__ == "__main__":
    main()
