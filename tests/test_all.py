# -*- coding: utf-8 -*-
"""픽스처 두 벌로 수집기·엔진·저장소·MCP·웹 서버를 끝까지 돌려 보는 테스트.

  python tests/make_fixtures.py   # 픽스처가 없을 때
  python -m unittest discover tests
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "engine"))
sys.path.insert(0, os.path.join(ROOT, "collector"))

from collect import Collector  # noqa: E402
from kisa_engine import evaluate, store  # noqa: E402

FIX = os.path.join(HERE, "fixtures")

# 픽스처별 기대값 (자동 항목)
EXPECT_VULN_FAIL = {"U-01", "U-02", "U-03", "U-05", "U-06", "U-10", "U-11", "U-12", "U-13", "U-14", "U-16",
                    "U-18", "U-19", "U-20", "U-21", "U-22", "U-27", "U-30", "U-31", "U-32", "U-35", "U-50",
                    "U-52", "U-55", "U-57", "U-60", "U-63", "U-65", "U-67"}


def bundle(name):
    return Collector(os.path.join(FIX, name)).collect()


def by_code(report):
    return {r["code"]: r for r in report["results"]}


class EngineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.isdir(os.path.join(FIX, "rootfs-vuln")):
            subprocess.check_call([sys.executable, os.path.join(HERE, "make_fixtures.py")])
        cls.vuln = evaluate(bundle("rootfs-vuln"))
        cls.hard = evaluate(bundle("rootfs-hard"))

    def test_all_67_items(self):
        self.assertEqual(len(self.vuln["results"]), 67)

    def test_vuln_fixture_fails_expected(self):
        fails = {c for c, r in by_code(self.vuln).items() if r["status"] == "fail"}
        self.assertEqual(fails, EXPECT_VULN_FAIL)

    def test_hard_fixture_has_no_fail(self):
        fails = {c: r["summary"] for c, r in by_code(self.hard).items() if r["status"] in ("fail", "error")}
        self.assertEqual(fails, {})

    def test_sshd_match_block_ignored_and_include_followed(self):
        r = by_code(self.hard)["U-01"]
        self.assertEqual(r["status"], "pass")
        self.assertTrue(any("50-hardening.conf" in e for e in r["evidence"]))

    def test_path_dot_at_end_is_ok(self):
        self.assertEqual(by_code(self.hard)["U-14"]["status"], "pass")

    def test_duplicate_uid_owner_shows_root(self):
        # root 와 daemon2 가 UID 0 을 같이 쓸 때 소유자는 root 로 보여야 한다
        for code in ("U-16", "U-18"):
            self.assertNotIn("daemon2", by_code(self.vuln)[code]["summary"])
            self.assertTrue(any("소유자=root" in e for e in by_code(self.vuln)[code]["evidence"]))

    def test_secrets_not_in_bundle(self):
        b = json.dumps(bundle("rootfs-vuln"))
        self.assertNotIn("$1$abc$", b)          # shadow 해시
        self.assertNotIn("abc123", b)           # SNMP community
        self.assertNotIn("/etc/shadow\": {\"exists\": true, \"content", b)

    def test_manual_items_are_honest(self):
        r = by_code(self.vuln)
        self.assertEqual(r["U-64"]["status"], "manual")
        self.assertEqual(r["U-08"]["status"], "manual")  # root 그룹에 alice: 필요 여부는 사람 판단


class StoreMcpWebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="kisa-test-")
        os.environ["KISA_AUDIT_DATA"] = cls.tmp

    def mcp(self, *msgs):
        env = dict(os.environ, KISA_AUDIT_DATA=self.tmp)
        data = "".join(json.dumps(m) + "\n" for m in msgs).encode("utf-8")
        out = subprocess.run([sys.executable, os.path.join(ROOT, "mcp", "server.py")], input=data,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=60)
        return [json.loads(l) for l in out.stdout.decode("utf-8").splitlines()]

    def call(self, name, **args):
        replies = self.mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": name, "arguments": args}})
        res = replies[0]["result"]
        text = res["content"][0]["text"]
        if res["isError"]:
            raise AssertionError(text)
        try:
            return json.loads(text)
        except ValueError:
            return text

    def test_mcp_flow(self):
        init = self.mcp({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "t", "version": "0"}}},
                        {"jsonrpc": "2.0", "method": "notifications/initialized"},
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(init), 2)
        self.assertEqual(init[0]["result"]["serverInfo"]["name"], "kisa-audit")
        self.assertEqual(len(init[1]["result"]["tools"]), 11)

        before = self.call("kisa_collect", target="local", root=os.path.join(FIX, "rootfs-vuln"), label="web01")
        self.assertEqual(before["counts"]["fail"], len(EXPECT_VULN_FAIL))
        after = self.call("kisa_collect", target="local", root=os.path.join(FIX, "rootfs-hard"), label="web01")

        files = self.call("kisa_read_collected", scan_id=after["scan_id"])
        self.assertIn("/etc/ssh/sshd_config", files["files"])
        rt = self.call("kisa_read_collected", scan_id=after["scan_id"], path="runtime")
        self.assertIn("chronyd", rt["runtime"]["processes"])

        rec = self.call("kisa_record_judgment", scan_id=after["scan_id"], code="U-39", status="pass",
                        note="runtime 에 nfsd·rpcbind 없음, 2049/111 리스닝 없음 → NFS 미사용")
        self.assertEqual(rec["counts"]["pass"], after["counts"]["pass"] + 1)
        with self.assertRaises(AssertionError):
            self.call("kisa_record_judgment", scan_id=after["scan_id"], code="U-39", status="pass", note="ok")

        d = self.call("kisa_diff", old_scan_id=before["scan_id"], new_scan_id=after["scan_id"])
        self.assertTrue(sum(c["fixed"] for c in d["changes"]) >= 28)

        md = self.call("kisa_report", scan_id=after["scan_id"])
        self.assertIn("U-39", md)
        self.assertIn("NFS 미사용", json.dumps(self.call("kisa_get_results", scan_id=after["scan_id"], codes=["U-39"]),
                                            ensure_ascii=False))

    def test_mcp_rejects_ssh_option_injection(self):
        with self.assertRaises(AssertionError) as cm:
            self.call("kisa_collect", target="-oProxyCommand=calc")
        self.assertIn("형식", str(cm.exception))

    def test_scan_id_path_traversal_rejected(self):
        with self.assertRaises(ValueError):
            store.get("../../etc/passwd")

    def test_web_api(self):
        sys.path.insert(0, os.path.join(ROOT, "server"))
        import app
        from http.server import ThreadingHTTPServer
        srv = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        srv.allow_remote = False
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        try:
            body = json.dumps(bundle("rootfs-vuln")).encode("utf-8")
            req = urllib.request.Request(base + "/api/scans?label=webtest", data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
            scan = json.load(urllib.request.urlopen(req))
            self.assertEqual(scan["counts"]["fail"], len(EXPECT_VULN_FAIL))
            listed = json.load(urllib.request.urlopen(base + "/api/scans"))
            self.assertTrue(any(s["id"] == scan["id"] for s in listed))
            md = urllib.request.urlopen(base + "/api/scans/%s/report.md" % scan["id"]).read().decode("utf-8")
            self.assertIn("U-01", md)
            self.assertIn(b"kisa-audit", urllib.request.urlopen(base + "/").read())
            self.assertIn(b"Collector", urllib.request.urlopen(base + "/collect.py").read())
            # 교차 출처 쓰기 차단
            bad = urllib.request.Request(base + "/api/scans", data=body, method="POST",
                                         headers={"Content-Type": "application/json", "Origin": "http://evil.example"})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(bad)
            self.assertEqual(cm.exception.code, 403)
            # 정적 파일 경로 이탈 차단
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(base + "/..%2F..%2Fengine%2Fkisa_engine%2Fstore.py")
            # DNS rebinding: Host 가 localhost 가 아니면 읽기(GET)도 거부 (위협 모델 I-2)
            rebind = urllib.request.Request(base + "/api/scans", headers={"Host": "evil.example:%d" % srv.server_address[1]})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(rebind)
            self.assertEqual(cm.exception.code, 403)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
