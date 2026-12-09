# -*- coding: utf-8 -*-
"""kisa-audit 웹 서버 (표준 라이브러리만 사용).

  python server/app.py [--host 127.0.0.1] [--port 8765]

API
  GET    /api/rules                      항목 기준표
  GET    /api/scans                      점검 목록
  POST   /api/scans?label=web01          본문: collect.py 번들 JSON → 판정·저장
  GET    /api/scans/<id>                 결과
  DELETE /api/scans/<id>
  GET    /api/scans/<id>/report.md       마크다운 보고서
  POST   /api/images                     {"ref","platform","label"} 컨테이너 이미지를 받아 점검 (docker 불필요)
  POST   /api/scans/<id>/manual          {"code","status","note"} 수동 판정 기록
  GET    /api/diff?old=<id>&new=<id>     두 점검 비교
  GET    /collect.py                     수집기 내려받기 (대상 서버에서 실행)

기본은 127.0.0.1 에만 열린다. 인증이 없으니 외부에 열지 말 것.
"""
import argparse
import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "engine"))

from kisa_engine import load_rules, store  # noqa: E402
from kisa_engine.report import to_markdown  # noqa: E402

WEB = os.path.join(ROOT, "web")
COLLECTOR = os.path.join(ROOT, "collector", "collect.py")
MAX_BODY = 32 * 1024 * 1024
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".py": "text/x-python; charset=utf-8"}


class Handler(BaseHTTPRequestHandler):
    server_version = "kisa-audit"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.command, fmt % args))

    # ---------- responses ----------
    def send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if not isinstance(body, bytes):
            body = (json.dumps(body, ensure_ascii=False) if ctype.startswith("application/json") else body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def fail(self, code, msg):
        self.send(code, {"error": msg})

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            raise ValueError("본문이 없거나 너무 큽니다")
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def local_host(self):
        """Host 헤더가 루프백 이름인지 (--allow-remote 면 검사 안 함)."""
        if self.server.allow_remote:
            return True
        host = self.headers.get("Host", "")
        name = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"
        return name in ("127.0.0.1", "localhost", "[::1]")

    def same_origin(self):
        """브라우저발 교차 출처 쓰기 요청 차단 (CSRF·DNS rebinding 완화)."""
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        if origin and urlparse(origin).netloc != host:
            return False
        return host.split(":")[0] in ("127.0.0.1", "localhost", "[::1]") or self.server.allow_remote

    # ---------- routing ----------
    def route(self, method):
        u = urlparse(self.path)
        parts = [p for p in u.path.split("/") if p]
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        # DNS rebinding 방어: 외부 이름(evil.example → 127.0.0.1)으로 들어온 요청은 읽기도 거부
        if not self.local_host():
            return self.fail(403, "허용되지 않은 Host")
        if method != "GET" and not self.same_origin():
            return self.fail(403, "교차 출처 요청 거부")
        try:
            if parts[:1] != ["api"]:
                return self.static(u.path) if method == "GET" else self.fail(405, "method")
            api = parts[1:]
            if api == ["rules"] and method == "GET":
                return self.send(200, load_rules())
            if api == ["scans"]:
                if method == "GET":
                    return self.send(200, store.list_scans())
                if method == "POST":
                    bundle = self.body_json()
                    if not isinstance(bundle, dict) or "files" not in bundle:
                        return self.fail(400, "collect.py 번들 형식이 아닙니다")
                    return self.send(201, store.save_bundle(bundle, q.get("label")))
            if api == ["images"] and method == "POST":
                b = self.body_json()
                ref = (b.get("ref") or "").strip()
                if not ref:
                    return self.fail(400, "ref(이미지 이름)가 필요합니다")
                cmd = [sys.executable, COLLECTOR, "--image", ref, "--platform", b.get("platform") or "linux/amd64"]
                p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1800)
                if p.returncode != 0:
                    return self.fail(502, "이미지 수집 실패: " + p.stderr.decode("utf-8", "replace").strip()[-400:])
                bundle = json.loads(p.stdout.decode("utf-8"))
                return self.send(201, store.save_bundle(bundle, b.get("label") or ref))
            if len(api) >= 2 and api[0] == "scans":
                sid = api[1]
                if len(api) == 2 and method == "GET":
                    return self.send(200, store.get(sid))
                if len(api) == 2 and method == "DELETE":
                    store.delete(sid)
                    return self.send(200, {"deleted": sid})
                if api[2:] == ["report.md"] and method == "GET":
                    return self.send(200, to_markdown(store.get(sid)), "text/markdown; charset=utf-8",
                                     {"Content-Disposition": 'attachment; filename="%s.md"' % sid})
                if api[2:] == ["manual"] and method == "POST":
                    b = self.body_json()
                    return self.send(200, store.record_manual(sid, b.get("code"), b.get("status"),
                                                              b.get("note") or "", b.get("by") or "web"))
            if api == ["diff"] and method == "GET":
                return self.send(200, store.diff(q.get("old", ""), q.get("new", "")))
            return self.fail(404, "not found")
        except FileNotFoundError:
            return self.fail(404, "점검 결과 없음")
        except ValueError as e:
            return self.fail(400, str(e))

    def static(self, path):
        if path == "/collect.py":
            target = COLLECTOR
        else:
            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            target = os.path.realpath(os.path.join(WEB, rel))
            if not target.startswith(os.path.realpath(WEB) + os.sep):
                return self.fail(404, "not found")
        if not os.path.isfile(target):
            return self.fail(404, "not found")
        with open(target, "rb") as f:
            data = f.read()
        self.send(200, data, TYPES.get(os.path.splitext(target)[1], "application/octet-stream"))

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_DELETE(self):
        self.route("DELETE")


def main(argv=None):
    p = argparse.ArgumentParser(description="kisa-audit 웹 대시보드")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--allow-remote", action="store_true",
                   help="127.0.0.1 이 아닌 주소로 열 때 필요 (인증이 없으니 신뢰 구간에서만)")
    args = p.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_remote:
        p.error("외부 주소로 열려면 --allow-remote 를 함께 주세요 (인증 없음)")
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.allow_remote = args.allow_remote
    print("kisa-audit: http://%s:%d  (데이터: %s)" % (args.host, args.port, store.data_dir()))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
