# -*- coding: utf-8 -*-
"""컨테이너 이미지 모드 보정과 이미지 전용 추가 점검.

KISA 항목은 서버(호스트) 기준이라 이미지에는 맞지 않는 것이 있다. 억지로 취약으로 내지 않고
'해당 없음'과 그 이유(어디서 점검해야 하는지)를 남긴다. 판정 기준 자체를 바꾸지는 않는다.
"""
import datetime

from .result import Verdict, ok, bad, manual, na, PASS, FAIL, MANUAL, NA

REMOTE_LOGIN_PROCS = ("sshd", "dropbear", "in.telnetd", "telnetd", "login", "agetty", "getty")
RISKY_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
               27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API", 5900: "VNC"}


def is_image(b):
    return b.data.get("mode_kind") == "image"


def _remote_login(b):
    return bool(b.process(*REMOTE_LOGIN_PROCS)) or b.listening(22) or b.listening(23)


def _passwords_usable(b):
    """비밀번호로 로그인할 수 있는 계정이 있는가 (해시 설정 또는 빈 비밀번호)."""
    shadow = b.data.get("shadow") or []
    return [s["name"] for s in shadow if s["state"] in ("hash", "empty")]


# 서비스 비활성화 항목 → 그 서비스의 프로세스 이름들
SERVICE_ITEMS = {
    "U-34": ("Finger", ("fingerd", "in.fingerd")),
    "U-36": ("r 계열", ("rshd", "rlogind", "rexecd", "in.rshd", "in.rlogind", "in.rexecd")),
    "U-38": ("echo·discard·daytime·chargen", ("echo", "discard", "daytime", "chargen")),
    "U-39": ("NFS", ("nfsd", "rpc.nfsd", "rpc.mountd")),
    "U-40": ("NFS", ("nfsd", "rpc.nfsd", "rpc.mountd")),
    "U-41": ("automountd", ("automount", "automountd")),
    "U-42": ("RPC", ("rpcbind", "portmap", "rpc.statd")),
    "U-43": ("NIS", ("ypserv", "ypbind", "rpc.yppasswdd")),
    "U-44": ("tftp·talk", ("tftpd", "in.tftpd", "talkd", "in.talkd", "ntalkd")),
    "U-45": ("메일", ("sendmail", "postfix", "master", "exim", "exim4")),
    "U-46": ("메일", ("sendmail", "postfix", "master", "exim", "exim4")),
    "U-47": ("메일", ("sendmail", "postfix", "master", "exim", "exim4")),
    "U-48": ("메일", ("sendmail", "postfix", "master", "exim", "exim4")),
    "U-49": ("DNS", ("named", "named-pkcs11")),
    "U-51": ("DNS", ("named", "named-pkcs11")),
    "U-53": ("FTP", ("vsftpd", "proftpd", "pure-ftpd", "ftpd", "in.ftpd")),
    "U-54": ("FTP", ("vsftpd", "proftpd", "pure-ftpd", "ftpd", "in.ftpd")),
    "U-56": ("FTP", ("vsftpd", "proftpd", "pure-ftpd", "ftpd", "in.ftpd")),
    "U-58": ("SNMP", ("snmpd",)),
    "U-59": ("SNMP", ("snmpd",)),
    "U-61": ("SNMP", ("snmpd",)),
}
# 여러 서비스를 띄울 수 있는 Entrypoint (이 경우 이미지 설정만으로는 실행 서비스를 알 수 없음)
MULTI_SERVICE = ("systemd", "init", "supervisord", "s6-svscan", "runsvdir", "xinetd", "inetd", "openrc", "tini-supervisor")


def _single_process(b):
    procs = set(b.runtime.get("processes") or [])
    return bool(procs) and not procs.intersection(MULTI_SERVICE)


def adjust(code, v, b):
    if not is_image(b):
        return v
    login, usable = _remote_login(b), _passwords_usable(b)
    procs = sorted(b.runtime.get("processes") or [])
    if code in SERVICE_ITEMS and v.status in (MANUAL, "error"):
        name, binaries = SERVICE_ITEMS[code]
        running = [p for p in procs if p in binaries]
        if running:
            return manual("이미지 Entrypoint 가 %s 서비스(%s)를 실행 — 가이드 기준으로 설정 확인" % (name, ", ".join(running)))
        if _single_process(b):
            return ok("컨테이너는 Entrypoint 프로세스(%s)만 실행 — %s 서비스 미실행" % (", ".join(procs), name),
                      ["이미지 설정 기준 추정: 실행 시 docker run 명령으로 다른 프로그램을 지정하면 달라질 수 있음"])
    if code == "U-62" and v.status == MANUAL and not login:
        return na("이미지에 로그인 서비스가 없어 로그인 경고 메시지 대상 아님")
    if code == "U-19" and v.status == "error":
        return na("/etc/hosts 는 컨테이너 런타임이 실행 시 주입 — 이미지에는 없음 (실행 중 컨테이너·호스트에서 점검)")
    if code == "U-22" and v.status == "error":
        return na("/etc/services 파일이 이미지에 없음 (netbase 미설치)")
    no_login_note = "이미지에 원격 로그인 서비스가 없고 비밀번호가 설정된 계정도 없음"
    if code == "U-65":
        return na("컨테이너는 호스트 커널 시계를 사용 — 시각 동기화는 호스트에서 U-65 로 점검")
    if code == "U-67" and v.status in ("error",) or code == "U-67" and not (b.data.get("logs") or []):
        return na("이미지에 로그 파일 없음 (컨테이너 로그는 stdout 으로 런타임이 관리)")
    if code in ("U-02", "U-03", "U-12") and v.status == FAIL and not login and not usable:
        return Verdict(NA, "%s — 로그인 정책이 적용될 경로가 없어 해당 없음 (원래 판정: %s)" % (no_login_note, v.summary),
                       v.evidence)
    if code == "U-23":
        sf = b.data.get("special_files") or {}
        items = sf.get("suid_sgid") or []
        if not items:
            return ok("이미지에 SUID·SGID 파일 없음")
        return manual("SUID·SGID 파일 %d개 — 꼭 필요한 파일인지 확인 (컨테이너는 대부분 불필요, 빌드 시 chmod u-s 권장)"
                      % sf.get("suid_sgid_total", len(items)),
                      ["%s  %s uid=%s" % (x["path"], x["mode"], x["uid"]) for x in items[:40]])
    if code == "U-25":
        sf = b.data.get("special_files") or {}
        items = sf.get("world_writable") or []
        if not items:
            return ok("이미지에 world writable 파일 없음")
        return manual("world writable 파일 %d개 — 설정 이유 확인" % sf.get("world_writable_total", len(items)),
                      ["%s  %s uid=%s" % (x["path"], x["mode"], x["uid"]) for x in items[:40]])
    if code == "U-64":
        return manual("이미지의 패키지 최신 여부는 이미지 생성일·베이스 이미지 버전으로 판단 (IMG-05 참고)")
    return v


def image_checks(b):
    """KISA 항목 밖의 이미지 전용 점검. (코드, 제목, Verdict) 목록."""
    if not is_image(b):
        return []
    img = b.data.get("image") or {}
    out = []

    user = (img.get("user") or "").strip()
    if "note" in img and not img.get("entrypoint") and not img.get("cmd"):
        out.append(("IMG-01", "컨테이너 실행 사용자", na("이미지 설정이 없는 파일 (docker export) — 실행 사용자 알 수 없음")))
    elif user in ("", "root", "0", "0:0", "root:root"):
        ev = ["User=%r" % user]
        drops = img.get("privilege_drop") or []
        if drops:
            ev += ["%s:%d  %s" % (d["script"], d["line"], d["text"]) for d in drops]
            out.append(("IMG-01", "컨테이너 실행 사용자",
                        manual("root 로 시작하지만 entrypoint 스크립트가 권한을 낮춤 (공식 redis·postgres 방식) — "
                               "근거 줄의 조건(예: 첫 인자가 서비스 이름일 때만)에서 실제 서비스가 일반 사용자로 도는지 확인", ev)))
        else:
            entry = " ".join(img.get("entrypoint") or [])
            if entry and "privilege_drop" not in img:
                ev.append("Entrypoint(%s) — 이 번들은 entrypoint 스크립트를 살피지 않은 수집기로 만들어짐" % entry)
            out.append(("IMG-01", "컨테이너 실행 사용자",
                        bad("root 로 시작함 (USER 지시어 없음 또는 root) — 컨테이너 탈출 시 피해가 커짐. "
                            "Dockerfile 에 USER 로 일반 사용자 지정 권장", ev)))
    else:
        out.append(("IMG-01", "컨테이너 실행 사용자", ok("일반 사용자로 실행 (%s)" % user)))

    secretish = [e for e in img.get("env") or [] if e["secretish"] and e["has_value"]]
    if secretish:
        out.append(("IMG-02", "환경변수 비밀값 의심",
                    manual("비밀값처럼 보이는 환경변수가 이미지에 값과 함께 들어 있음 — 이미지 레이어·설정은 누구나 읽을 수 있으니 "
                           "런타임 주입(시크릿)으로 옮겼는지 확인",
                           ["%s (값 길이 %d, 값은 수집하지 않음)" % (e["name"], e["value_length"]) for e in secretish])))
    else:
        out.append(("IMG-02", "환경변수 비밀값 의심", ok("비밀값처럼 보이는 환경변수 없음")))

    ports = img.get("exposed_ports") or []
    risky = []
    for p in ports:
        num = p.split("/")[0]
        if num.isdigit() and int(num) in RISKY_PORTS:
            risky.append("%s (%s)" % (p, RISKY_PORTS[int(num)]))
    if risky:
        out.append(("IMG-03", "노출 포트", manual("관리·DB 서비스 포트 노출 — 외부 공개가 필요한지 확인", risky)))
    elif ports:
        out.append(("IMG-03", "노출 포트", ok("노출 포트: %s" % ", ".join(ports))))
    else:
        out.append(("IMG-03", "노출 포트", na("EXPOSE 없음")))

    sf = b.data.get("special_files") or {}
    n = sf.get("suid_sgid_total", 0)
    out.append(("IMG-04", "SUID·SGID 파일",
                manual("%d개 — 컨테이너에서는 대부분 불필요 (U-23 참고)" % n) if n else ok("없음")))

    created = img.get("created")
    try:
        age = (datetime.datetime.utcnow() - datetime.datetime.strptime(created[:19], "%Y-%m-%dT%H:%M:%S")).days
    except (TypeError, ValueError):
        age = None
    if age is None:
        out.append(("IMG-05", "이미지 생성 시점", na("생성일 정보 없음")))
    elif age > 180:
        out.append(("IMG-05", "이미지 생성 시점",
                    manual("%d일 전에 만든 이미지 — 그 뒤 나온 보안 패치가 빠져 있을 수 있으니 다시 빌드 권장" % age, [created])))
    else:
        out.append(("IMG-05", "이미지 생성 시점", ok("%d일 전 생성" % age, [created])))
    return out
