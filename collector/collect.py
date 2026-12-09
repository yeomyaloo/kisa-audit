# -*- coding: utf-8 -*-
"""KISA 2026 Unix 점검용 읽기 전용 수집기.

대상 서버에서 root 로 실행해 설정 파일 내용, 파일 권한, 계정·서비스 상태를 JSON 번들로 만든다.
판정은 하지 않는다(엔진의 몫). Python 3.6 이상, 표준 라이브러리만 사용.

비밀값은 번들에 넣지 않는다:
  - /etc/shadow: 계정별 해시 알고리즘·잠금 상태만 기록 (해시 자체는 버림)
  - snmpd.conf: community 문자열은 길이·문자 종류·기본값 여부로만 기록

사용:
  sudo python3 collect.py > bundle.json
  ssh host 'sudo python3 -' < collect.py > bundle.json
  python3 collect.py --root tests/fixtures/rootfs-vuln   # 테스트용: 폴더를 / 로 보고 읽음
"""
from __future__ import print_function

import argparse
import glob
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time

SCHEMA = 1

# 내용을 수집하는 파일 (판정에 설정값이 필요한 것)
CONTENT_FILES = [
    "/etc/passwd", "/etc/group", "/etc/login.defs", "/etc/securetty",
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf",
    "/etc/pam.d/su", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth",
    "/etc/pam.d/common-auth", "/etc/pam.d/common-password", "/etc/pam.d/login",
    "/etc/security/pwquality.conf", "/etc/security/pwquality.conf.d/*.conf",
    "/etc/security/faillock.conf",
    "/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/environment", "/etc/profile.d/*.sh",
    "/root/.profile", "/root/.bashrc", "/root/.bash_profile",
    "/etc/vsftpd/vsftpd.conf", "/etc/vsftpd.conf",
    "/etc/vsftpd/ftpusers", "/etc/ftpusers", "/etc/vsftpd/user_list", "/etc/vsftpd.user_list",
    "/etc/named.conf", "/etc/bind/named.conf", "/etc/bind/named.conf.options",
    "/etc/chrony.conf", "/etc/chrony/chrony.conf", "/etc/ntp.conf", "/etc/systemd/timesyncd.conf",
    "/etc/chrony/conf.d/*.conf", "/etc/chrony/sources.d/*.sources", "/etc/chrony.d/*.conf",
    "/etc/xinetd.d/*", "/etc/inetd.conf",
]

# 소유자·권한만 수집하는 파일
STAT_FILES = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/hosts", "/etc/services",
    "/etc/xinetd.conf", "/etc/inetd.conf", "/etc/rsyslog.conf", "/etc/syslog.conf",
    "/etc/sudoers", "/etc/hosts.equiv", "/etc/snmp/snmpd.conf",
    "/usr/bin/su", "/bin/su",
]

MAX_CONTENT = 256 * 1024
SNMP_DEFAULTS = ("public", "private")


class Collector(object):
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.live = self.root == os.path.abspath(os.sep)
        self.errors = []
        self.meta = {}
        meta_path = os.path.join(self.root, ".kisa-meta.json")
        if not self.live and os.path.exists(meta_path):
            # 테스트 픽스처: Windows 등에서 표현할 수 없는 소유자·권한을 여기서 지정
            with open(meta_path, encoding="utf-8") as f:
                self.meta = json.load(f)
        self.image = None
        image_path = os.path.join(self.root, ".kisa-image.json")
        if not self.live and os.path.exists(image_path):
            with open(image_path, encoding="utf-8") as f:
                self.image = json.load(f)

    # ---------- path helpers ----------
    def real(self, path):
        return os.path.join(self.root, path.lstrip("/")) if not self.live else path

    def expand(self, pattern):
        if any(ch in pattern for ch in "*?["):
            hits = glob.glob(self.real(pattern))
            base = self.root if not self.live else ""
            return sorted("/" + os.path.relpath(h, self.root).replace(os.sep, "/")
                          if base else h for h in hits)
        return [pattern]

    def stat(self, path):
        """{exists, type, mode('0644'), uid, gid}. 픽스처는 .kisa-meta.json 값이 우선."""
        real = self.real(path)
        info = {"exists": os.path.lexists(real)}
        if not info["exists"]:
            # 이미지 모드: 내용은 안 풀고 tar 헤더 메타데이터만 남긴 파일·디렉터리도 존재로 본다
            if path in self.meta:
                info.update(self.meta[path], exists=True)
            return info
        try:
            st = os.lstat(real)
            info.update({
                "type": "dir" if stat.S_ISDIR(st.st_mode) else
                        "link" if stat.S_ISLNK(st.st_mode) else
                        "file" if stat.S_ISREG(st.st_mode) else "other",
                "mode": "%04o" % stat.S_IMODE(st.st_mode),
                "uid": st.st_uid, "gid": st.st_gid,
            })
        except OSError as e:
            self.errors.append("stat %s: %s" % (path, e))
        override = self.meta.get(path)
        if override:
            info.update(override)
        return info

    def read(self, path):
        real = self.real(path)
        try:
            with open(real, "rb") as f:
                data = f.read(MAX_CONTENT + 1)
        except (IOError, OSError) as e:
            if os.path.exists(real):
                self.errors.append("read %s: %s" % (path, e))
            return None
        text = data[:MAX_CONTENT].decode("utf-8", "replace")
        return text

    # ---------- collectors ----------
    def files(self):
        out = {}
        for pattern in CONTENT_FILES:
            for path in self.expand(pattern):
                if os.path.isdir(self.real(path)):
                    continue
                content = self.read(path)
                if content is None:
                    continue
                entry = self.stat(path)
                entry["content"] = content
                out[path] = entry
        for path in STAT_FILES:
            if path not in out:
                entry = self.stat(path)
                if entry["exists"]:
                    out[path] = entry
        return out

    def passwd(self):
        text = self.read("/etc/passwd") or ""
        users = []
        for line in text.splitlines():
            parts = line.split(":")
            if len(parts) < 7 or line.startswith("#"):
                continue
            try:
                uid, gid = int(parts[2]), int(parts[3])
            except ValueError:
                continue
            users.append({"name": parts[0], "pw": parts[1] if parts[1] in ("x", "*", "!", "") else "<inline-hash>",
                          "uid": uid, "gid": gid, "home": parts[5], "shell": parts[6]})
        return users

    def shadow(self):
        text = self.read("/etc/shadow")
        if text is None:
            return None
        out = []
        for line in text.splitlines():
            parts = line.split(":")
            if len(parts) < 2 or not parts[0]:
                continue
            h = parts[1]
            if h in ("", ):
                state, algo = "empty", None
            elif h.startswith("!") or h.startswith("*"):
                state, algo = "locked", None
                inner = h.lstrip("!*")
                if inner.startswith("$"):
                    algo = inner.split("$")[1]
            elif h.startswith("$"):
                state, algo = "hash", h.split("$")[1]
            else:
                state, algo = "hash", "des" if len(h) == 13 else "unknown"
            out.append({"name": parts[0], "state": state, "algo": algo})
        return out

    def homes(self, users):
        out = []
        for u in users:
            if not u["home"] or u["home"] == "/":
                continue
            st = self.stat(u["home"])
            rh = self.stat(u["home"].rstrip("/") + "/.rhosts")
            if rh.get("exists"):
                content = self.read(u["home"].rstrip("/") + "/.rhosts") or ""
                rh["has_plus"] = _has_plus(content)
            out.append({"user": u["name"], "home": u["home"], "stat": st, "rhosts": rh})
        return out

    def hosts_equiv(self):
        st = self.stat("/etc/hosts.equiv")
        if st.get("exists"):
            st["has_plus"] = _has_plus(self.read("/etc/hosts.equiv") or "")
        return st

    def snmp(self):
        """community 문자열을 속성으로만 기록한다 (값 자체는 수집하지 않음)."""
        text = self.read("/etc/snmp/snmpd.conf")
        if text is None:
            return None
        comms, v3_users = [], 0
        for n, line in enumerate(text.splitlines(), 1):
            s = line.split("#", 1)[0].strip()
            if not s:
                continue
            tok = s.split()
            key = tok[0].lower()
            value = None
            if key in ("rocommunity", "rwcommunity", "rocommunity6", "rwcommunity6") and len(tok) > 1:
                value = tok[1]
            elif key == "com2sec" and len(tok) > 3:
                value = tok[3]
            elif key in ("createuser", "rouser", "rwuser"):
                v3_users += 1
            if value is not None:
                comms.append({"line": n, "directive": key, "length": len(value),
                              "alpha": bool(re.search(r"[A-Za-z]", value)),
                              "digit": bool(re.search(r"\d", value)),
                              "special": bool(re.search(r"[^A-Za-z0-9]", value)),
                              "default": value.lower() in SNMP_DEFAULTS})
        return {"communities": comms, "v3_directives": v3_users}

    def logs(self):
        out = []
        if self.image is not None:          # 이미지 모드: 로그 내용은 풀지 않으므로 메타데이터로 본다
            for p, m in sorted(self.meta.items()):
                if p.startswith("/var/log/") and m.get("type") == "file" and p.count("/") <= 4:
                    out.append(dict(m, path=p, exists=True))
            return out
        base = self.real("/var/log")
        if not os.path.isdir(base):
            return out
        for dirpath, dirnames, filenames in os.walk(base):
            depth = os.path.relpath(dirpath, base).count(os.sep)
            if depth >= 1:
                dirnames[:] = []
            for fn in filenames:
                rel = "/" + os.path.relpath(os.path.join(dirpath, fn), self.root if not self.live else "/").replace(os.sep, "/")
                if fn == ".keep":
                    continue
                st = self.stat(rel)
                if st.get("type") == "file":
                    out.append(dict(st, path=rel))
        return out

    def runtime(self):
        """프로세스·리스닝 포트·systemd 유닛. 픽스처는 .kisa-runtime.json 사용."""
        if not self.live:
            path = os.path.join(self.root, ".kisa-runtime.json")
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    return json.load(f)
            return {"processes": [], "listening": [], "units": {}}
        return {"processes": _processes(), "listening": _listening(), "units": _units(self.errors)}

    def host(self):
        osr = self.read("/etc/os-release") or ""
        info = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', osr, re.M))
        if self.image is not None:
            name = self.image.get("ref") or "image"
        else:
            name = (self.read("/etc/hostname") or "").strip() or (socket.gethostname() if self.live else "fixture")
        return {"hostname": name, "os": info.get("PRETTY_NAME") or info.get("NAME", "unknown"),
                "os_id": info.get("ID"), "os_version": info.get("VERSION_ID"),
                "kernel": os.uname().release if (self.live and hasattr(os, "uname")) else None}

    def collect(self):
        users = self.passwd()
        bundle = {
            "schema": SCHEMA,
            "collector": "kisa-audit/collect.py",
            "collected_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "mode": "live" if self.live else "root:" + os.path.basename(self.root),
            "is_root": (os.geteuid() == 0) if hasattr(os, "geteuid") else None,
            "host": self.host(),
            "files": self.files(),
            "users": users,
            "shadow": self.shadow(),
            "homes": self.homes(users),
            "hosts_equiv": self.hosts_equiv(),
            "snmp": self.snmp(),
            "logs": self.logs(),
            "runtime": self.runtime(),
        }
        if self.image is not None:
            bundle["mode"] = "image:" + (self.image.get("ref") or "unknown")
            bundle["mode_kind"] = "image"
            bundle["image"] = self.image
            bundle["special_files"] = self.special_files()
        bundle["errors"] = self.errors
        return bundle

    def special_files(self):
        """이미지 모드: SUID·SGID 파일과 world-writable 파일 (U-23·U-25 수동 확인 근거)."""
        suid, ww = [], []
        for p, m in sorted(self.meta.items()):
            if m.get("type") != "file":
                continue
            try:
                mode = int(m.get("mode", "0"), 8)
            except ValueError:
                continue
            if mode & 0o6000:
                suid.append({"path": p, "mode": m["mode"], "uid": m.get("uid")})
            if mode & 0o002:
                ww.append({"path": p, "mode": m["mode"], "uid": m.get("uid")})
        return {"suid_sgid": suid[:300], "world_writable": ww[:300],
                "suid_sgid_total": len(suid), "world_writable_total": len(ww)}


def _has_plus(text):
    for line in text.splitlines():
        s = line.split("#", 1)[0].strip()
        if s == "+" or s.startswith("+ ") or s.startswith("+\t") or " +" in s or s.startswith("+@"):
            return True
    return False


def _processes():
    names = set()
    for d in glob.glob("/proc/[0-9]*"):
        try:
            with open(d + "/comm") as f:
                names.add(f.read().strip())
            with open(d + "/cmdline", "rb") as f:
                first = f.read().split(b"\0")[0].decode("utf-8", "replace")
                if first:
                    names.add(os.path.basename(first))
        except (IOError, OSError):
            continue
    return sorted(n for n in names if n)


def _listening():
    out = set()
    for proto, path, state in (("tcp", "/proc/net/tcp", "0A"), ("tcp", "/proc/net/tcp6", "0A"),
                               ("udp", "/proc/net/udp", "07"), ("udp", "/proc/net/udp6", "07")):
        try:
            with open(path) as f:
                next(f)
                for line in f:
                    parts = line.split()
                    if len(parts) > 3 and parts[3] == state:
                        out.add((proto, int(parts[1].rsplit(":", 1)[1], 16)))
        except (IOError, OSError, StopIteration):
            continue
    return [{"proto": p, "port": n} for p, n in sorted(out)]


def _units(errors):
    units = {}
    try:
        out = subprocess.check_output(
            ["systemctl", "list-unit-files", "--type=service,socket", "--no-legend", "--no-pager"],
            stderr=subprocess.STDOUT, timeout=20).decode("utf-8", "replace")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                units[parts[0]] = parts[1]
        out = subprocess.check_output(
            ["systemctl", "list-units", "--type=service,socket", "--state=active", "--no-legend", "--no-pager"],
            stderr=subprocess.STDOUT, timeout=20).decode("utf-8", "replace")
        for line in out.splitlines():
            parts = line.replace("●", " ").split()
            if parts:
                units[parts[0]] = (units.get(parts[0], "") + "+active").lstrip("+")
    except Exception as e:  # systemd 가 없는 시스템
        errors.append("systemctl: %s" % e)
    return units


def collect_image(ref=None, tar_path=None, platform="linux/amd64", keep_root=None, progress=None):
    """컨테이너 이미지를 부분 루트로 풀어 수집하고 번들을 돌려준다. 풀어 둔 폴더는 기본적으로 지운다
    (/etc/shadow 등 원본이 남지 않게)."""
    import shutil
    import tempfile
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import image as image_mod
    work = keep_root or tempfile.mkdtemp(prefix="kisa-image-")
    try:
        if tar_path:
            image_mod.build_from_archive(tar_path, work)
        else:
            import registry
            registry.pull(ref, work, platform, progress)
        return Collector(work).collect()
    finally:
        if not keep_root:
            shutil.rmtree(work, ignore_errors=True)


def main(argv=None):
    p = argparse.ArgumentParser(description="KISA 2026 Unix 점검용 읽기 전용 수집기")
    p.add_argument("--root", default="/", help="이 폴더를 / 로 보고 읽는다 (테스트·오프라인 분석용)")
    p.add_argument("--out", help="저장할 파일 (기본: 표준출력)")
    g = p.add_argument_group("컨테이너 이미지 (실행하지 않고 점검)")
    g.add_argument("--image", help="레지스트리에서 받을 이미지 (예: nginx:1.25, ghcr.io/org/app:1.0). docker 불필요")
    g.add_argument("--image-tar", help="docker save / OCI archive / docker export 로 만든 tar 파일")
    g.add_argument("--platform", default="linux/amd64", help="멀티 플랫폼 이미지에서 고를 플랫폼")
    g.add_argument("--keep-root", help="풀어 둔 부분 루트를 지우지 않고 이 폴더에 남김 (디버깅용)")
    args = p.parse_args(argv)
    if args.image or args.image_tar:
        bundle = collect_image(args.image, args.image_tar, args.platform, args.keep_root,
                               progress=lambda m: sys.stderr.write(m + "\n"))
    else:
        bundle = Collector(args.root).collect()
    text = json.dumps(bundle, ensure_ascii=False, indent=1)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    if bundle["is_root"] is False and bundle["mode"] == "live":
        sys.stderr.write("경고: root 가 아니라 /etc/shadow 등 일부 항목을 읽지 못했을 수 있습니다.\n")


if __name__ == "__main__":
    main()
