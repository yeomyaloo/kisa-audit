# -*- coding: utf-8 -*-
"""KISA 2026판 Unix 항목별 자동 판정.

판단 기준은 rules/unix.json(원문 개요 표)을 따른다. 기준이 '관리자 판단'을 요구하거나
번들만으로 확정할 수 없으면 억지로 양호/취약을 내지 않고 manual 로 돌려준다.
"""
import re

from .bundle import NOLOGIN_SHELLS, mode_of, mode_within, kv
from .result import ok, bad, manual, na, error

CHECKS = {}


def check(code):
    def deco(fn):
        CHECKS[code] = fn
        return fn
    return deco


def _perm_line(b, path, f):
    return "%s  소유자=%s 권한=%s" % (path, b.owner(f), f.get("mode"))


def _perm(b, paths, owners, limit, missing):
    """소유자·권한 공통 판정. paths 중 존재하는 것을 모두 본다."""
    found, problems, evidence = False, [], []
    for p in paths:
        f = b.file(p)
        if not f or not f.get("exists", True):
            continue
        found = True
        evidence.append(_perm_line(b, p, f))
        own, within = b.owner(f), mode_within(f, limit)
        if own not in owners:
            problems.append("%s 소유자가 %s" % (p, own))
        if within is False:
            problems.append("%s 권한 %s 가 %03o 초과" % (p, f.get("mode"), limit))
        if within is None:
            problems.append("%s 권한 정보 없음" % p)
    if not found:
        return missing
    if problems:
        return bad("; ".join(problems), evidence)
    return ok("소유자 %s, 권한 %03o 이하" % ("/".join(owners), limit), evidence)


# ---------------------------------------------------------------- 서비스 감지
def _ssh_on(b):
    return bool(b.process("sshd") or b.listening(22) or b.unit_on("sshd.service", "ssh.service")
                or b.exists("/etc/ssh/sshd_config"))


def _telnet_on(b):
    hits = []
    if b.listening(23):
        hits.append("tcp/23 리스닝")
    hits += b.unit_on("telnet.socket", "telnet.service")
    hits += b.process("in.telnetd", "telnetd")
    if b.xinetd_enabled("telnet"):
        hits.append("xinetd telnet 활성")
    return hits


def _ftp_on(b):
    hits = []
    if b.listening(21):
        hits.append("tcp/21 리스닝")
    hits += b.process("vsftpd", "proftpd", "pure-ftpd", "in.ftpd", "ftpd")
    hits += b.unit_on("vsftpd.service", "proftpd.service", "pure-ftpd.service")
    return hits


def _sshd_effective(b):
    """sshd_config 를 Include 를 펼쳐 Match 블록 전까지 (출처, 줄번호, 줄) 로 돌려준다."""
    out = []

    def walk(path, depth=0):
        for n, line in b.numbered(path):
            low = line.lower()
            if low.startswith("match "):
                return False
            if low.startswith("include ") and depth < 3:
                pattern = line.split(None, 1)[1]
                prefix = pattern.split("*")[0]
                if not prefix.startswith("/"):
                    prefix = "/etc/ssh/" + prefix
                for inc in b.glob(prefix, ".conf" if pattern.endswith(".conf") else ""):
                    if walk(inc, depth + 1) is False:
                        return False
                continue
            out.append((path, n, line))
        return True

    walk("/etc/ssh/sshd_config")
    return out


def _first(entries, key):
    for src, n, line in entries:
        parts = line.split(None, 1)
        if parts and parts[0].lower() == key.lower():
            return src, n, parts[1].strip() if len(parts) > 1 else ""
    return None


# ---------------------------------------------------------------- 1. 계정 관리
@check("U-01")
def u01(b):
    ev, problems = [], []
    ssh, telnet = _ssh_on(b), _telnet_on(b)
    if ssh:
        hit = _first(_sshd_effective(b), "PermitRootLogin")
        if hit is None:
            problems.append("SSH PermitRootLogin 미설정 (OpenSSH 기본값 prohibit-password 는 키 기반 root 직접 접속을 허용)")
            ev.append("/etc/ssh/sshd_config: PermitRootLogin 없음")
        else:
            src, n, val = hit
            ev.append("%s:%d  PermitRootLogin %s" % (src, n, val))
            if val.lower() != "no":
                problems.append("SSH PermitRootLogin %s (root 직접 접속 허용)" % val)
    if telnet:
        ev.append("Telnet 사용: " + ", ".join(telnet))
        pts = [l for l in b.lines("/etc/securetty") if l.startswith("pts")]
        pam = any("pam_securetty" in l for l in b.lines("/etc/pam.d/login"))
        if pts or not pam:
            problems.append("Telnet root 접속 미차단 (securetty pts 항목 %d개, pam_securetty %s)"
                            % (len(pts), "있음" if pam else "없음"))
    if not ssh and not telnet:
        return ok("원격터미널 서비스(SSH·Telnet)를 사용하지 않음")
    if problems:
        return bad("; ".join(problems), ev)
    return ok("원격터미널에서 root 직접 접속 차단됨", ev)


def _pam_args(b, paths, module):
    """PAM 파일에서 module 줄의 key=value 인자 (뒤에 나온 값 우선)."""
    args, lines = {}, []
    for p in paths:
        for n, line in b.numbered(p):
            if module in line:
                lines.append("%s:%d  %s" % (p, n, line))
                for tok in line.split():
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        args[k] = v
                    else:
                        args.setdefault(tok, True)
    return args, lines


def _int(v, default=None):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


PAM_PASSWORD = ["/etc/pam.d/system-auth", "/etc/pam.d/password-auth", "/etc/pam.d/common-password"]
PAM_AUTH = ["/etc/pam.d/system-auth", "/etc/pam.d/password-auth", "/etc/pam.d/common-auth"]


@check("U-02")
def u02(b):
    ev, problems = [], []
    q = {}
    for p in ["/etc/security/pwquality.conf"] + b.glob("/etc/security/pwquality.conf.d/", ".conf"):
        for n, line in b.numbered(p):
            m = re.match(r"(\w+)\s*=\s*(-?\d+)", line)
            if m:
                q[m.group(1)] = int(m.group(2))
                ev.append("%s:%d  %s" % (p, n, line))
    for mod in ("pam_pwquality.so", "pam_cracklib.so"):
        args, lines = _pam_args(b, PAM_PASSWORD, mod)
        ev += lines
        for k in ("minlen", "minclass", "dcredit", "ucredit", "lcredit", "ocredit"):
            if k in args and _int(args[k]) is not None:
                q[k] = _int(args[k])
    minlen, minclass = q.get("minlen"), q.get("minclass", 0)
    cred = lambda k: q.get(k, 0) <= -1
    classes_ok = minclass >= 3 or (cred("dcredit") and cred("ocredit") and (cred("ucredit") or cred("lcredit")))
    if minlen is None or minlen < 8:
        problems.append("최소 길이 8자 미만 또는 미설정 (minlen=%s)" % minlen)
    if not classes_ok:
        problems.append("영문·숫자·특수문자 조합 요구 미설정 (minclass=%s)" % q.get("minclass"))
    defs = b.lines("/etc/login.defs")
    max_days, min_days = _int(kv(defs, "PASS_MAX_DAYS")), _int(kv(defs, "PASS_MIN_DAYS"))
    ev.append("/etc/login.defs  PASS_MAX_DAYS=%s PASS_MIN_DAYS=%s" % (max_days, min_days))
    if max_days is None or max_days > 90:
        problems.append("최대 사용 기간 90일 초과 또는 미설정 (PASS_MAX_DAYS=%s)" % max_days)
    if min_days is None or min_days < 1:
        problems.append("최소 사용 기간 1일 미만 (PASS_MIN_DAYS=%s)" % min_days)
    remember = None
    for mod in ("pam_pwhistory.so", "pam_unix.so"):
        args, lines = _pam_args(b, PAM_PASSWORD, mod)
        if "remember" in args:
            remember = max(remember or 0, _int(args["remember"], 0))
            ev += [l for l in lines if "remember" in l]
    if remember is None or remember < 4:
        problems.append("최근 비밀번호 기억 4회 미만 또는 미설정 (remember=%s)" % remember)
    if problems:
        return bad("; ".join(problems), ev)
    return ok("길이·조합·사용 기간·재사용 제한 모두 설정됨", ev)


@check("U-03")
def u03(b):
    ev = []
    deny = None
    args, lines = _pam_args(b, PAM_AUTH, "pam_faillock.so")
    ev += lines
    if lines:
        conf = b.lines("/etc/security/faillock.conf")
        d = args.get("deny") if "deny" in args else kv(conf, "deny")
        deny = _int(d, 3) if d is not None else 3  # pam_faillock 기본 deny=3
        if d is None:
            ev.append("deny 미지정 → pam_faillock 기본값 3")
    for mod in ("pam_tally2.so", "pam_tally.so"):
        a, l = _pam_args(b, PAM_AUTH, mod)
        ev += l
        if l and "deny" in a:
            deny = _int(a["deny"])
    if deny is None:
        return bad("계정 잠금 모듈(pam_faillock/pam_tally2) 설정 없음", ev)
    if 0 < deny <= 10:
        return ok("계정 잠금 임계값 %d회" % deny, ev)
    return bad("계정 잠금 임계값 %s (10회 이하 아님)" % deny, ev)


@check("U-04")
def u04(b):
    inline = [u["name"] for u in b.users if u.get("pw") == "<inline-hash>"]
    shadow = b.exists("/etc/shadow")
    ev = ["/etc/shadow %s" % ("존재" if shadow else "없음")]
    if inline:
        return bad("/etc/passwd 에 비밀번호 해시가 직접 저장된 계정: " + ", ".join(inline), ev)
    if not shadow:
        return bad("쉐도우 비밀번호 파일(/etc/shadow) 없음", ev)
    return ok("쉐도우 비밀번호 사용 (/etc/passwd 두 번째 필드가 x)", ev)


@check("U-05")
def u05(b):
    dup = [u["name"] for u in b.users if u["uid"] == 0 and u["name"] != "root"]
    if dup:
        return bad("UID 0 인 root 외 계정: " + ", ".join(dup))
    return ok("UID 0 계정은 root 뿐")


@check("U-06")
def u06(b):
    normal = b.normal_users()
    wheel = [(n, l) for n, l in b.numbered("/etc/pam.d/su") if "pam_wheel.so" in l and l.startswith("auth")]
    ev = ["/etc/pam.d/su:%d  %s" % w for w in wheel]
    for p in ("/usr/bin/su", "/bin/su"):
        f = b.file(p)
        if f:
            ev.append("%s  소유자=%s 그룹=%s 권한=%s" % (p, b.owner(f), b.group(f), f.get("mode")))
            m = mode_of(f)
            if m is not None and not (m & 0o001) and b.group(f) not in ("root", None):
                return ok("su 실행 파일을 %s 그룹만 실행 가능 (others 실행 권한 없음)" % b.group(f), ev)
    if wheel:
        return ok("pam_wheel.so 로 su 사용을 wheel 그룹으로 제한", ev)
    if not normal:
        return ok("일반 사용자 계정이 없어 su 제한 불필요 (원문 예외 조건)", ev)
    return bad("su 를 모든 사용자가 사용 가능 (pam_wheel 미설정, 일반 사용자 %d명)" % len(normal), ev)


@check("U-08")
def u08(b):
    for n, line in b.numbered("/etc/group"):
        parts = line.split(":")
        if len(parts) >= 4 and parts[2] == "0":
            members = [m for m in parts[3].split(",") if m and m != "root"]
            ev = ["/etc/group:%d  %s" % (n, line)]
            if not members:
                return ok("관리자 그룹(root)에 root 외 계정 없음", ev)
            return manual("관리자 그룹에 등록된 계정이 필요한지 확인 필요: " + ", ".join(members), ev)
    return error("/etc/group 에서 GID 0 그룹을 찾지 못함")


@check("U-10")
def u10(b):
    seen = {}
    for u in b.users:
        seen.setdefault(u["uid"], []).append(u["name"])
    dup = ["UID %d: %s" % (k, ", ".join(v)) for k, v in seen.items() if len(v) > 1]
    if dup:
        return bad("동일 UID 계정 존재 — " + "; ".join(dup))
    return ok("중복 UID 없음")


# 원문 점검 사례에서 로그인 불필요 계정으로 예시하는 시스템 계정들
SYSTEM_ACCOUNTS = {"daemon", "bin", "sys", "adm", "listen", "nobody", "nobody4", "noaccess", "diag",
                   "operator", "games", "gopher", "lp", "uucp", "nuucp", "mail", "news"}
SPECIAL_SHELL_OK = {"sync", "shutdown", "halt"}


@check("U-11")
def u11(b):
    known, other = [], []
    for u in b.users:
        if u["name"] == "root" or u["name"] in SPECIAL_SHELL_OK or u.get("shell") in NOLOGIN_SHELLS:
            continue
        if u["name"] in SYSTEM_ACCOUNTS:
            known.append("%s(%s)" % (u["name"], u["shell"]))
        elif 0 < u["uid"] < 1000:
            other.append("%s(%s)" % (u["name"], u["shell"]))
    if known:
        return bad("로그인이 필요 없는 시스템 계정에 쉘 부여: " + ", ".join(known),
                   ["기타 UID<1000 쉘 보유 계정(확인 필요): " + ", ".join(other)] if other else [])
    if other:
        return manual("UID 1000 미만 계정에 로그인 쉘 부여 — 실제 로그인이 필요한지 확인: " + ", ".join(other))
    return ok("로그인 불필요 계정에 nologin/false 쉘 부여됨")


SHELL_FILES = ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"]


def _shell_files(b):
    return SHELL_FILES + b.glob("/etc/profile.d/", ".sh")


@check("U-12")
def u12(b):
    vals, ev = [], []
    for p in _shell_files(b):
        for n, line in b.numbered(p):
            m = re.search(r"\bTMOUT\s*=\s*(\d+)", line)
            if m:
                vals.append(int(m.group(1)))
                ev.append("%s:%d  %s" % (p, n, line))
    good = [v for v in vals if 0 < v <= 600]
    if good:
        return ok("TMOUT=%d초" % min(good), ev)
    if vals:
        return bad("TMOUT 이 600초 이하가 아님 (%s)" % ", ".join(map(str, vals)), ev)
    return bad("세션 타임아웃(TMOUT) 미설정", ev)


STRONG_ALGO = {"5": "SHA-256", "6": "SHA-512", "y": "yescrypt", "gy": "gost-yescrypt", "7": "scrypt"}
WEAK_ALGO = {"1": "MD5", "des": "DES", "unknown": "알 수 없음"}


@check("U-13")
def u13(b):
    shadow = b.data.get("shadow")
    method = kv(b.lines("/etc/login.defs"), "ENCRYPT_METHOD")
    ev = ["/etc/login.defs  ENCRYPT_METHOD=%s" % method]
    if method and method.upper() in ("MD5", "DES"):
        return bad("신규 비밀번호 해시 방식이 %s" % method, ev)
    if shadow is None:
        return error("/etc/shadow 를 읽지 못함 (수집기를 root 로 실행 필요)", ev)
    weak, other, strong = [], [], set()
    for s in shadow:
        if s["state"] != "hash":
            continue
        a = s["algo"]
        if a in STRONG_ALGO:
            strong.add(STRONG_ALGO[a])
        elif a in WEAK_ALGO:
            weak.append("%s(%s)" % (s["name"], WEAK_ALGO[a]))
        else:
            other.append("%s($%s$)" % (s["name"], a))
    if weak:
        return bad("취약한 해시를 쓰는 계정: " + ", ".join(weak), ev)
    if other:
        return manual("SHA-2 계열이 아닌 해시(예: bcrypt) 사용 — 기관 기준으로 판단 필요: " + ", ".join(other), ev)
    if strong:
        return ok("비밀번호 해시 %s 사용" % ", ".join(sorted(strong)), ev)
    if method:
        return ok("비밀번호가 설정된 계정 없음, 신규 해시 방식 %s" % method, ev)
    return manual("비밀번호가 설정된 계정이 없고 ENCRYPT_METHOD 도 없음 — 배포판 기본값 확인 필요", ev)


# ---------------------------------------------------------------- 2. 파일 및 디렉토리 관리
ROOT_ENV = ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/environment",
            "/root/.profile", "/root/.bashrc", "/root/.bash_profile"]


@check("U-14")
def u14(b):
    problems, ev = [], []
    for p in ROOT_ENV + b.glob("/etc/profile.d/", ".sh"):
        for n, line in b.numbered(p):
            m = re.search(r"\bPATH\s*=\s*(\S+)", line)
            if not m:
                continue
            value = m.group(1).strip("\"'")
            entries = value.split(":")
            ev.append("%s:%d  %s" % (p, n, line))
            for i, e in enumerate(entries[:-1]):
                if e in (".", ""):
                    problems.append("%s:%d PATH 의 %d번째 항목이 '%s'" % (p, n, i + 1, e or "(빈 값=현재 디렉터리)"))
    if problems:
        return bad("; ".join(problems), ev)
    return ok("PATH 맨 앞·중간에 '.' 없음", ev)


@check("U-16")
def u16(b):
    return _perm(b, ["/etc/passwd"], ("root",), 0o644, error("/etc/passwd 정보 없음"))


@check("U-18")
def u18(b):
    return _perm(b, ["/etc/shadow"], ("root",), 0o400, error("/etc/shadow 정보 없음"))


@check("U-19")
def u19(b):
    return _perm(b, ["/etc/hosts"], ("root",), 0o644, error("/etc/hosts 정보 없음"))


@check("U-20")
def u20(b):
    return _perm(b, ["/etc/inetd.conf", "/etc/xinetd.conf"], ("root",), 0o600,
                 na("/etc/inetd.conf, /etc/xinetd.conf 파일 없음 (inetd 계열 미사용)"))


@check("U-21")
def u21(b):
    return _perm(b, ["/etc/rsyslog.conf", "/etc/syslog.conf"], ("root", "bin", "sys"), 0o640,
                 na("/etc/rsyslog.conf, /etc/syslog.conf 파일 없음"))


@check("U-22")
def u22(b):
    return _perm(b, ["/etc/services"], ("root", "bin", "sys"), 0o644, error("/etc/services 정보 없음"))


def _r_services(b):
    hits = []
    for port in (512, 513, 514):
        if b.listening(port):
            hits.append("tcp/%d 리스닝" % port)
    hits += b.unit_on("rsh.socket", "rlogin.socket", "rexec.socket")
    hits += b.process("in.rshd", "in.rlogind", "in.rexecd", "rshd", "rlogind", "rexecd")
    hits += ["xinetd %s 활성" % s for s in ("rsh", "rlogin", "rexec") if b.xinetd_enabled(s)]
    return hits


@check("U-27")
def u27(b):
    used = _r_services(b)
    problems, ev = [], []
    targets = [("/etc/hosts.equiv", b.data.get("hosts_equiv") or {}, ("root",))]
    for h in b.data.get("homes") or []:
        targets.append((h["home"].rstrip("/") + "/.rhosts", h.get("rhosts") or {}, ("root", h["user"])))
    for path, f, owners in targets:
        if not f.get("exists"):
            continue
        ev.append(_perm_line(b, path, f) + ("  '+' 설정 있음" if f.get("has_plus") else ""))
        if b.owner(f) not in owners:
            problems.append("%s 소유자 %s" % (path, b.owner(f)))
        if mode_within(f, 0o600) is False:
            problems.append("%s 권한 %s (600 초과)" % (path, f.get("mode")))
        if f.get("has_plus"):
            problems.append("%s 에 '+' 설정" % path)
    if used:
        ev.insert(0, "r 서비스 사용: " + ", ".join(used))
        if problems:
            return bad("; ".join(problems), ev)
        return ok("r 서비스를 사용하지만 신뢰 파일 설정이 기준을 충족", ev)
    if problems:
        return ok("r 서비스 미사용 (다만 신뢰 파일 정리 권장: %s)" % "; ".join(problems), ev)
    return ok("r 서비스 미사용, 문제 있는 신뢰 파일 없음", ev)


@check("U-30")
def u30(b):
    found, problems, ev = [], [], []
    for p in _shell_files(b):
        for n, line in b.numbered(p):
            m = re.search(r"\bumask\s+(0?[0-7]{3})\b", line)
            if m:
                found.append(int(m.group(1), 8))
                ev.append("%s:%d  %s" % (p, n, line))
                if int(m.group(1), 8) & 0o022 != 0o022:
                    problems.append("%s:%d umask %s" % (p, n, m.group(1)))
    defs = kv(b.lines("/etc/login.defs"), "UMASK")
    if defs:
        ev.append("/etc/login.defs  UMASK %s" % defs)
        found.append(int(defs, 8))
        if int(defs, 8) & 0o022 != 0o022:
            problems.append("/etc/login.defs UMASK %s" % defs)
    if problems:
        return bad("UMASK 022 미만 설정: " + "; ".join(problems) +
                   " (조건부 설정이라도 해당 조건의 사용자에게 적용됨)", ev)
    if not found:
        return bad("UMASK 설정을 찾지 못함", ev)
    return ok("UMASK 022 이상", ev)


@check("U-31")
def u31(b):
    uid = {u["name"]: u["uid"] for u in b.users}
    normal = {u["name"] for u in b.normal_users()}
    problems, ev = [], []
    for h in b.data.get("homes") or []:
        st = h.get("stat") or {}
        if h["user"] not in normal or not st.get("exists"):
            continue
        ev.append("%s (%s)  소유자=%s 권한=%s" % (h["home"], h["user"], b.owner(st), st.get("mode")))
        if st.get("uid") != uid.get(h["user"]):
            problems.append("%s 소유자가 %s 아님(%s)" % (h["home"], h["user"], b.owner(st)))
        m = mode_of(st)
        if m is not None and m & 0o002:
            problems.append("%s 타 사용자 쓰기 권한(%s)" % (h["home"], st.get("mode")))
    if not ev:
        return na("홈 디렉토리가 있는 일반 사용자 계정 없음")
    if problems:
        return bad("; ".join(problems), ev)
    return ok("일반 사용자 홈 디렉토리 소유자·권한 적절", ev)


@check("U-32")
def u32(b):
    login = {u["name"] for u in b.login_users()}
    missing = [("%s(%s)" % (h["user"], h["home"])) for h in b.data.get("homes") or []
               if h["user"] in login and not (h.get("stat") or {}).get("exists")]
    if missing:
        return bad("홈 디렉토리가 존재하지 않는 로그인 가능 계정: " + ", ".join(missing),
                   ["nologin 계정은 제외하고 판단"])
    return ok("로그인 가능 계정의 홈 디렉토리가 모두 존재", ["nologin 계정은 제외하고 판단"])


# ---------------------------------------------------------------- 3. 서비스 관리
VSFTPD = ["/etc/vsftpd/vsftpd.conf", "/etc/vsftpd.conf"]


@check("U-35")
def u35(b):
    ftp = _ftp_on(b)
    share = b.process("smbd", "nfsd")
    if not ftp:
        if share:
            return manual("FTP 미사용. Samba/NFS 실행 중(%s) — 익명(guest) 접근 설정 확인 필요" % ", ".join(share))
        return ok("공유 서비스(FTP·Samba·NFS) 미사용")
    ev = ["FTP 사용: " + ", ".join(ftp)]
    conf = next((p for p in VSFTPD if b.exists(p)), None)
    if conf is None:
        return manual("vsftpd 외 FTP 서버 — 익명 접근 설정을 직접 확인", ev)
    val = kv(b.lines(conf), "anonymous_enable", "=")
    ev.append("%s  anonymous_enable=%s" % (conf, val))
    if val is None:
        return bad("anonymous_enable 미설정 (vsftpd 기본값 YES 로 익명 허용)", ev)
    if val.upper() == "YES":
        return bad("vsftpd 익명 접속 허용 (anonymous_enable=YES)", ev)
    return ok("vsftpd 익명 접속 차단", ev)


NAMED = ["/etc/named.conf", "/etc/bind/named.conf", "/etc/bind/named.conf.options"]


@check("U-50")
def u50(b):
    on = b.process("named", "named-pkcs11") + b.unit_on("named.service", "bind9.service", "named-chroot.service")
    if b.listening(53):
        on.append("tcp/53 리스닝")
    if not on:
        return ok("DNS 서비스 미사용")
    ev = ["DNS 사용: " + ", ".join(on)]
    found = []
    for p in NAMED:
        text = b.content(p) or ""
        for m in re.finditer(r"allow-transfer\s*\{([^}]*)\}", text):
            found.append((p, m.group(1).strip()))
            ev.append("%s  allow-transfer { %s }" % (p, m.group(1).strip()))
    if not found:
        return bad("allow-transfer 미설정 (BIND 버전에 따라 모든 대상에 Zone Transfer 허용)", ev)
    anyone = [p for p, v in found if re.search(r"\bany\b", v)]
    if anyone:
        return bad("allow-transfer 가 any 로 설정 (%s)" % ", ".join(anyone), ev)
    return ok("Zone Transfer 를 지정 대상에게만 허용", ev)


@check("U-52")
def u52(b):
    hits = _telnet_on(b)
    if hits:
        return bad("Telnet 서비스 사용 중: " + ", ".join(hits))
    return ok("Telnet 서비스 비활성")


@check("U-55")
def u55(b):
    ftp_users = [u for u in b.users if u["name"] == "ftp"]
    if not ftp_users:
        return ok("ftp 계정 없음")
    u = ftp_users[0]
    ev = ["/etc/passwd  ftp 쉘=%s" % u["shell"]]
    if u["shell"] in NOLOGIN_SHELLS:
        return ok("ftp 계정에 %s 쉘 부여" % u["shell"], ev)
    return bad("ftp 계정에 로그인 쉘 %s 부여" % u["shell"], ev)


FTPUSERS = ["/etc/vsftpd/ftpusers", "/etc/ftpusers", "/etc/vsftpd/user_list", "/etc/vsftpd.user_list"]


@check("U-57")
def u57(b):
    ftp = _ftp_on(b)
    if not ftp:
        return ok("FTP 서비스 미사용")
    ev = ["FTP 사용: " + ", ".join(ftp)]
    listed = []
    for p in FTPUSERS:
        if b.exists(p):
            has = "root" in b.lines(p)
            ev.append("%s  root %s" % (p, "포함" if has else "없음"))
            if has:
                listed.append(p)
    if listed:
        return ok("ftpusers 로 root 직접 접속 차단 (%s)" % ", ".join(listed), ev)
    return bad("FTP 접속 차단 목록에 root 없음", ev)


@check("U-60")
def u60(b):
    snmp = b.data.get("snmp")
    on = b.process("snmpd") + b.unit_on("snmpd.service")
    if b.listening(161, "udp"):
        on.append("udp/161 리스닝")
    if snmp is None:
        if on:
            return error("SNMP 실행 중이나 snmpd.conf 를 읽지 못함", ["SNMP: " + ", ".join(on)])
        return ok("SNMP 미사용")
    comms = snmp.get("communities") or []
    ev = (["SNMP 사용: " + ", ".join(on)] if on else []) + [
        "snmpd.conf:%d  %s (길이 %d, 영문%s 숫자%s 특수%s%s)" % (
            c["line"], c["directive"], c["length"], "O" if c["alpha"] else "X",
            "O" if c["digit"] else "X", "O" if c["special"] else "X", ", 기본값" if c["default"] else "")
        for c in comms]
    if not comms:
        if snmp.get("v3_directives"):
            return manual("SNMPv3 만 사용 — 인증 비밀번호 복잡도는 직접 확인 필요", ev)
        return ok("community 설정 없음", ev)
    weak = []
    for c in comms:
        strong = (c["length"] >= 10 and c["alpha"] and c["digit"]) or \
                 (c["length"] >= 8 and c["alpha"] and c["digit"] and c["special"])
        if c["default"] or not strong:
            weak.append("%d번째 줄" % c["line"])
    if weak:
        return bad("기본값이거나 복잡도 미달인 community: " + ", ".join(weak), ev)
    return ok("모든 community 가 복잡도 기준 충족", ev)


@check("U-63")
def u63(b):
    return _perm(b, ["/etc/sudoers"], ("root",), 0o640, na("/etc/sudoers 없음 (sudo 미설치)"))


# ---------------------------------------------------------------- 5. 로그 관리
@check("U-65")
def u65(b):
    # 켜져 있어야 하는 항목이라 enabled 만으로는 부족 — 지금 실행 중인지(프로세스·active) 본다
    on = b.process("chronyd", "ntpd", "systemd-timesyncd") + b.unit_active(
        "chronyd.service", "chrony.service", "ntpd.service", "ntp.service", "systemd-timesyncd.service")
    servers, ev = [], []
    conf = ["/etc/chrony.conf", "/etc/chrony/chrony.conf", "/etc/ntp.conf"] +         b.glob("/etc/chrony/conf.d/", ".conf") + b.glob("/etc/chrony/sources.d/", ".sources") +         b.glob("/etc/chrony.d/", ".conf")
    for p in conf:
        for n, line in b.numbered(p):
            # refclock: 하이퍼바이저·GPS 시계 (예: Azure 의 refclock PHC /dev/ptp_hyperv)
            if re.match(r"(server|pool|peer|refclock)\s+\S+", line):
                servers.append(line)
                ev.append("%s:%d  %s" % (p, n, line))
    ts = kv(b.lines("/etc/systemd/timesyncd.conf"), "NTP", "=")
    if ts:
        servers.append(ts)
        ev.append("/etc/systemd/timesyncd.conf  NTP=%s" % ts)
    if not on:
        return bad("시각 동기화 서비스(chrony·ntpd·timesyncd) 미실행", ev)
    ev.insert(0, "동기화 서비스: " + ", ".join(on))
    if not servers:
        return manual("동기화 서비스는 실행 중이나 서버 설정을 찾지 못함 — 기관 기준 NTP 서버 사용 여부 확인", ev)
    return ok("시각 동기화 서비스 실행, 시간 출처 %d개 설정" % len(servers), ev)


@check("U-67")
def u67(b):
    logs = b.data.get("logs") or []
    if not logs:
        return error("/var/log 파일 정보 없음")
    problems = []
    for f in logs:
        own, within = b.owner(f), mode_within(f, 0o644)
        if own != "root" or within is False:
            problems.append("%s 소유자=%s 권한=%s" % (f["path"], own, f.get("mode")))
    if problems:
        shown = problems[:15] + (["…외 %d개" % (len(problems) - 15)] if len(problems) > 15 else [])
        return bad("기준 미달 로그 파일 %d개 (전체 %d개)" % (len(problems), len(logs)), shown)
    return ok("로그 파일 %d개 모두 root 소유, 644 이하" % len(logs))
