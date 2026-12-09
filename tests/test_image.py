# -*- coding: utf-8 -*-
"""컨테이너 이미지 점검 테스트 (네트워크 없음): 합성 docker save·OCI·docker export tar 로 검증."""
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "engine"))
sys.path.insert(0, os.path.join(ROOT, "collector"))

import collect  # noqa: E402
import image  # noqa: E402
import registry  # noqa: E402
from kisa_engine import evaluate  # noqa: E402

TMP = tempfile.mkdtemp(prefix="kisa-img-test-")


def layer(entries):
    """entries: (name, kind, data|linkname, mode, uid) → gzip tar bytes"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, kind, data, mode, uid in entries:
            ti = tarfile.TarInfo(name)
            ti.mode, ti.uid, ti.gid = mode, uid, 0
            ti.uname = "root" if uid == 0 else ""
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                tf.addfile(ti)
            elif kind == "hard":
                ti.type, ti.linkname = tarfile.LNKTYPE, data
                tf.addfile(ti)
            else:
                data = data.encode() if isinstance(data, str) else data
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


PASSWD = "root:x:0:0:root:/root:/bin/sh\nsshd:x:74:74::/var/empty:/sbin/nologin\napp:x:1000:1000::/home/app:/bin/sh\n"
L1 = layer([
    ("etc", "dir", None, 0o755, 0),
    ("etc/passwd", "file", PASSWD, 0o644, 0),
    ("etc/shadow", "file", "root:*:19000::::::\nsshd:!:19000::::::\napp:!:19000::::::\n", 0o640, 0),
    ("etc/group", "file", "root:x:0:\napp:x:1000:\n", 0o644, 0),
    ("etc/hosts", "file", "127.0.0.1 localhost\n", 0o644, 0),
    ("etc/old.conf", "file", "x", 0o644, 0),
    ("etc/cron.d/a", "file", "* * * * * root x", 0o644, 0),
    ("usr/lib/os-release", "file", 'NAME="Testix"\nPRETTY_NAME="Testix 1.0"\nID=testix\n', 0o644, 0),
    ("etc/os-release", "sym", "../usr/lib/os-release", 0o777, 0),
    ("usr/bin/passwd", "file", "ELF", 0o4755, 0),
    ("opt/data/shared.txt", "file", "x", 0o666, 0),
    ("var/log/app.log", "file", "", 0o666, 1000),
    ("home/app", "dir", None, 0o755, 1000),
    ("../escape.txt", "file", "pwn", 0o644, 0),
    ("etc/evil", "sym", "/../../../../windows/win.ini", 0o777, 0),
])
L2 = layer([
    ("etc/.wh.old.conf", "file", "", 0o644, 0),
    ("etc/cron.d/.wh..wh..opq", "file", "", 0o644, 0),
    ("etc/cron.d/b", "file", "x", 0o644, 0),
    ("etc/ssh/sshd_config", "file", "PermitRootLogin yes\n", 0o600, 0),
    ("etc/hard", "hard", "etc/passwd", 0o644, 0),
])
CONFIG = {"os": "linux", "architecture": "amd64", "created": "2023-01-01T00:00:00Z",
          "config": {"User": "", "Env": ["PATH=/usr/bin", "DB_PASSWORD=hunter2-secret"],
                     "ExposedPorts": {"22/tcp": {}, "8080/tcp": {}},
                     "Entrypoint": ["/usr/sbin/sshd", "-D"]}}


def docker_save(path):
    cfg = json.dumps(CONFIG).encode()
    with tarfile.open(path, "w") as tf:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        add("cfg.json", cfg)
        add("l1/layer.tar", L1)
        add("l2/layer.tar", L2)
        add("manifest.json", json.dumps([{"Config": "cfg.json", "RepoTags": ["test/app:1.0"],
                                          "Layers": ["l1/layer.tar", "l2/layer.tar"]}]).encode())


def oci_archive(path):
    def blob(data):
        return "sha256:" + hashlib.sha256(data).hexdigest(), data
    cfg = blob(json.dumps(CONFIG).encode())
    l1, l2 = blob(L1), blob(L2)
    man = blob(json.dumps({"schemaVersion": 2, "config": {"digest": cfg[0]},
                           "layers": [{"digest": l1[0]}, {"digest": l2[0]}]}).encode())
    idx = {"schemaVersion": 2, "manifests": [{"digest": man[0], "annotations": {"org.opencontainers.image.ref.name": "1.0"}}]}
    with tarfile.open(path, "w") as tf:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        add("index.json", json.dumps(idx).encode())
        for d, data in (cfg, l1, l2, man):
            add("blobs/sha256/" + d.split(":")[1], data)


def by(r):
    return {x["code"]: x for x in r["results"] + r.get("image_checks", [])}


class ImageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tar = os.path.join(TMP, "save.tar")
        docker_save(cls.tar)
        cls.keep = os.path.join(TMP, "root")
        cls.bundle = collect.collect_image(tar_path=cls.tar, keep_root=cls.keep)
        cls.report = evaluate(cls.bundle)

    def test_layers_whiteouts_links(self):
        self.assertFalse(os.path.exists(os.path.join(self.keep, "etc", "old.conf")))           # whiteout
        self.assertFalse(os.path.exists(os.path.join(self.keep, "etc", "cron.d", "a")))         # opaque
        self.assertTrue(os.path.exists(os.path.join(self.keep, "etc", "cron.d", "b")))
        self.assertEqual(self.bundle["host"]["os"], "Testix 1.0")                               # symlink 해석
        with open(os.path.join(self.keep, "etc", "hard")) as f:                                 # hardlink 복사
            self.assertIn("root:x:0:0", f.read())
        self.assertFalse(os.path.exists(os.path.join(TMP, "escape.txt")))                       # 경로 이탈 차단
        self.assertFalse(os.path.islink(os.path.join(self.keep, "etc", "os-release")))          # 링크를 디스크에 만들지 않음
        self.assertFalse(os.path.exists(os.path.join(self.keep, "etc", "evil")))

    def test_owner_mode_from_tar_headers(self):
        sh = self.bundle["files"]["/etc/shadow"]
        self.assertEqual((sh["mode"], sh["uid"]), ("0640", 0))
        self.assertEqual(by(self.report)["U-18"]["status"], "fail")

    def test_kisa_items_in_image_mode(self):
        r = by(self.report)
        self.assertEqual(r["U-01"]["status"], "fail")            # sshd 가 Entrypoint + PermitRootLogin yes
        self.assertEqual(r["U-65"]["status"], "na")              # 호스트 시계
        self.assertEqual(r["U-23"]["status"], "manual")
        self.assertTrue(any("/usr/bin/passwd" in e for e in r["U-23"]["evidence"]))
        self.assertTrue(any("/opt/data/shared.txt" in e for e in r["U-25"]["evidence"]))
        self.assertEqual(r["U-67"]["status"], "fail")            # app.log 0666, uid 1000
        self.assertEqual(r["U-34"]["status"], "pass")            # 단일 프로세스(sshd) → finger 미실행

    def test_image_checks(self):
        r = by(self.report)
        self.assertEqual(r["IMG-01"]["status"], "fail")          # root 실행
        self.assertEqual(r["IMG-02"]["status"], "manual")
        self.assertEqual(r["IMG-03"]["status"], "manual")        # 22/tcp
        self.assertEqual(r["IMG-05"]["status"], "manual")        # 2023 년 생성

    def test_no_secret_values_in_bundle(self):
        dump = json.dumps(self.bundle)
        self.assertNotIn("hunter2", dump)
        self.assertIn("DB_PASSWORD", dump)

    def test_work_dir_removed_by_default(self):
        before = set(os.listdir(tempfile.gettempdir()))
        collect.collect_image(tar_path=self.tar)
        leftover = [d for d in set(os.listdir(tempfile.gettempdir())) - before if d.startswith("kisa-image-")]
        self.assertEqual(leftover, [])

    def test_oci_archive_same_result(self):
        p = os.path.join(TMP, "oci.tar")
        oci_archive(p)
        r = by(evaluate(collect.collect_image(tar_path=p)))
        self.assertEqual(r["U-18"]["status"], "fail")
        self.assertEqual(r["IMG-01"]["status"], "fail")

    def test_docker_export_rootfs(self):
        p = os.path.join(TMP, "export.tar")
        with open(p, "wb") as f:
            import gzip
            f.write(gzip.decompress(L1))
        b = collect.collect_image(tar_path=p)
        r = by(evaluate(b))
        self.assertEqual(r["IMG-01"]["status"], "na")
        self.assertIn("docker export", b["image"]["note"])

    def test_entrypoint_privilege_drop(self):
        # 공식 redis 방식: root 로 시작해 docker-entrypoint.sh 가 gosu 로 권한을 낮춤 → 취약 대신 수동 확인
        script = ('#!/bin/sh\nset -e\n# gosu redis 는 주석이라 무시\n'
                  'if [ "$1" = "redis-server" -a "$(id -u)" = "0" ]; then\n'
                  '  exec gosu redis "$0" "$@"\nfi\nexec "$@"\n')
        lay = layer([("etc", "dir", None, 0o755, 0), ("etc/passwd", "file", PASSWD, 0o644, 0),
                     ("usr/local/bin/docker-entrypoint.sh", "file", script, 0o755, 0),
                     ("usr/local/bin/redis-server", "file", "ELF runuser gosu", 0o755, 0)])
        cfg = {"os": "linux", "created": "2026-12-01T00:00:00Z",
               "config": {"User": "", "Entrypoint": ["docker-entrypoint.sh"], "Cmd": ["redis-server"]}}
        path = os.path.join(TMP, "redis.tar")
        with tarfile.open(path, "w") as tf:
            for name, data in (("cfg.json", json.dumps(cfg).encode()), ("l/layer.tar", lay),
                               ("manifest.json", json.dumps([{"Config": "cfg.json", "Layers": ["l/layer.tar"]}]).encode())):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        b = collect.collect_image(tar_path=path)
        drops = b["image"]["privilege_drop"]
        self.assertEqual([(d["script"], d["line"]) for d in drops], [("/usr/local/bin/docker-entrypoint.sh", 5)])
        self.assertNotIn("set -e", json.dumps(b, ensure_ascii=False))   # 스크립트 전체는 번들에 남기지 않음
        r = by(evaluate(b))
        self.assertEqual(r["IMG-01"]["status"], "manual")
        self.assertTrue(any("gosu redis" in e for e in r["IMG-01"]["evidence"]))
        # 원래 합성 이미지(sshd 직접 실행)는 그대로 취약
        self.assertEqual(self.bundle["image"]["privilege_drop"], [])

    def test_registry_token_not_sent_to_other_host_on_redirect(self):
        # 레이어 다운로드가 CDN 으로 리다이렉트될 때 레지스트리 토큰이 따라가면 안 됨 (위협 모델 I-3)
        h = registry._StripAuthOnRedirect()
        req = urllib.request.Request("https://registry.example/v2/a/blobs/sha256:x",
                                     headers={"Authorization": "Bearer SECRET"})
        other = h.redirect_request(req, None, 307, "", {}, "https://cdn.other.example/blob")
        self.assertIsNone(other.get_header("Authorization"))
        same = h.redirect_request(req, None, 307, "", {}, "https://registry.example/v2/a/blobs/2")
        self.assertEqual(same.get_header("Authorization"), "Bearer SECRET")

    def test_parse_ref(self):
        self.assertEqual(registry.parse_ref("nginx"), ("registry-1.docker.io", "library/nginx", "latest"))
        self.assertEqual(registry.parse_ref("bitnami/redis:7.2"), ("registry-1.docker.io", "bitnami/redis", "7.2"))
        self.assertEqual(registry.parse_ref("ghcr.io/org/app:1.0"), ("ghcr.io", "org/app", "1.0"))
        self.assertEqual(registry.parse_ref("localhost:5000/app@sha256:abc"), ("localhost:5000", "app", "sha256:abc"))
        for bad in ("-oProxy", "a b", "../x", ""):
            with self.assertRaises(image.ImageError):
                registry.parse_ref(bad)

    def test_mcp_collect_image(self):
        env = dict(os.environ, KISA_AUDIT_DATA=os.path.join(TMP, "data"))
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "kisa_collect_image", "arguments": {"tar_path": self.tar}}}
        p = subprocess.run([sys.executable, os.path.join(ROOT, "mcp", "server.py")],
                           input=(json.dumps(msg) + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env, timeout=120)
        res = json.loads(p.stdout.decode("utf-8"))["result"]
        self.assertFalse(res["isError"], res["content"][0]["text"])
        out = json.loads(res["content"][0]["text"])
        self.assertEqual(out["image"]["ref"], "test/app:1.0")
        self.assertTrue(any(x["code"] == "IMG-01" for x in out["image_checks"]))


if __name__ == "__main__":
    unittest.main()
