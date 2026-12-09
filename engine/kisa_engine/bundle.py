# -*- coding: utf-8 -*-
"""수집 번들을 읽기 쉽게 감싸는 도우미."""
import re

NOLOGIN_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false",
                  "/sbin/false", "/dev/null"}
# 쉘 자리에 특정 명령이 들어가는 계정 (로그인 쉘이 아님)
SPECIAL_ACCOUNTS = {"sync", "shutdown", "halt"}


class Bundle(object):
    def __init__(self, data):
        self.data = data
        self.files = data.get("files") or {}
        self.users = data.get("users") or []
        self.runtime = data.get("runtime") or {}
        self._uid_name = {}
        for u in self.users:  # UID 가 겹치면 먼저 나온 계정(보통 root) 이름을 쓴다
            self._uid_name.setdefault(u["uid"], u["name"])
        self._gid_name = {}
        for line in self.lines("/etc/group"):
            parts = line.split(":")
            if len(parts) >= 3:
                try:
                    self._gid_name[int(parts[2])] = parts[0]
                except ValueError:
                    pass

    # ---------- files ----------
    def file(self, path):
        return self.files.get(path)

    def exists(self, path):
        f = self.files.get(path)
        return bool(f and f.get("exists", True))

    def content(self, path):
        f = self.files.get(path)
        return f.get("content") if f else None

    def lines(self, path):
        """주석·빈 줄을 뺀 (줄번호 없이) 줄 목록."""
        return [l for _, l in self.numbered(path)]

    def numbered(self, path):
        text = self.content(path)
        if text is None:
            return []
        out = []
        for n, raw in enumerate(text.splitlines(), 1):
            s = raw.split("#", 1)[0].strip()
            if s:
                out.append((n, s))
        return out

    def glob(self, prefix, suffix=""):
        return sorted(p for p in self.files if p.startswith(prefix) and p.endswith(suffix))

    def owner(self, f):
        if f is None or "uid" not in f:
            return None
        return f.get("owner") or self._uid_name.get(f["uid"], str(f["uid"]))

    def group(self, f):
        if f is None or "gid" not in f:
            return None
        return f.get("group") or self._gid_name.get(f["gid"], str(f["gid"]))

    # ---------- runtime ----------
    def process(self, *names):
        procs = set(self.runtime.get("processes") or [])
        return sorted(n for n in names if n in procs)

    def listening(self, port, proto="tcp"):
        return any(l.get("port") == port and l.get("proto") == proto
                   for l in self.runtime.get("listening") or [])

    def unit_state(self, name):
        return (self.runtime.get("units") or {}).get(name)

    def unit_on(self, *names):
        """enabled 이거나 active 인 유닛 이름들."""
        out = []
        for n in names:
            st = self.unit_state(n) or ""
            if "enabled" in st or "active" in st.split("+"):
                out.append("%s(%s)" % (n, st))
        return out

    def unit_active(self, *names):
        """지금 실행 중(active)인 유닛만. '켜져 있어야 하는' 항목에 쓴다 (enabled 지만 멈춘 서비스는 제외)."""
        return ["%s(active)" % n for n in names if "active" in (self.unit_state(n) or "").split("+")]

    def xinetd_enabled(self, service):
        path = "/etc/xinetd.d/" + service
        lines = self.lines(path)
        if not lines:
            return False
        for l in lines:
            m = re.match(r"disable\s*=\s*(\w+)", l)
            if m:
                return m.group(1).lower() != "yes"
        return True  # disable 줄이 없으면 xinetd 기본은 활성

    def login_users(self):
        """로그인 가능한 쉘을 가진 계정."""
        return [u for u in self.users if u.get("shell") and u.get("shell") not in NOLOGIN_SHELLS
                and u["name"] not in SPECIAL_ACCOUNTS]

    def normal_users(self):
        return [u for u in self.login_users() if u["uid"] >= 1000 and u["name"] != "nobody"]


def mode_of(f):
    try:
        return int(f.get("mode"), 8)
    except (TypeError, ValueError, AttributeError):
        return None


def mode_within(f, limit):
    """권한이 limit 이하인가 = limit 에 없는 비트가 하나도 없는가 (특수비트 포함)."""
    m = mode_of(f)
    return None if m is None else (m & ~limit & 0o7777) == 0


def kv(lines, key, sep=None):
    """'key value' 또는 'key=value' 형식에서 마지막 값 (대소문자 무시)."""
    val = None
    for l in lines:
        if sep is None:
            m = re.match(r"(?i)%s\s*[=\s]\s*(\S+)" % re.escape(key), l)
        else:
            m = re.match(r"(?i)%s\s*%s\s*(\S+)" % (re.escape(key), re.escape(sep)), l)
        if m:
            val = m.group(1)
    return val
