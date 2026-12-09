# -*- coding: utf-8 -*-
"""테스트용 가짜 루트 파일시스템 두 벌을 만든다.

  rootfs-vuln : 흔한 취약 설정 모음 (자동 항목 대부분이 '취약'이어야 함)
  rootfs-hard : 가이드대로 조치한 설정 (자동 항목 대부분이 '양호'여야 함)

Windows 에서는 소유자·권한을 파일로 표현할 수 없어 .kisa-meta.json 에 적고,
프로세스·포트 상태는 .kisa-runtime.json 에 적는다 (collect.py --root 가 읽음).

  python tests/make_fixtures.py
"""
import json
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "fixtures")

PASSWD_BASE = """root:x:0:0:root:/root:/bin/bash
bin:x:1:1:bin:/bin:/sbin/nologin
daemon:x:2:2:daemon:/sbin:/sbin/nologin
sync:x:5:0:sync:/sbin:/bin/sync
nobody:x:65534:65534:Kernel Overflow User:/:/sbin/nologin
sshd:x:74:74:Privilege-separated SSH:/usr/share/empty.sshd:/sbin/nologin
"""

COMMON = {
    "/etc/hosts": "127.0.0.1 localhost\n",
    "/etc/services": "ssh 22/tcp\n",
    "/etc/os-release": 'NAME="Rocky Linux"\nPRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\nID="rocky"\nVERSION_ID="9.4"\n',
    "/etc/rsyslog.conf": "*.info;mail.none;authpriv.none;cron.none /var/log/messages\n",
    "/var/log/messages": "",
    "/var/log/secure": "",
}

VULN = dict(COMMON)
VULN.update({
    "/etc/hostname": "web-vuln\n",
    "/etc/passwd": PASSWD_BASE + """daemon2:x:0:0:backdoor:/root:/bin/bash
lp:x:4:7:lp:/var/spool/lpd:/bin/bash
ftp:x:14:50:FTP User:/var/ftp:/bin/bash
alice:x:1000:1000::/home/alice:/bin/bash
bob:x:1000:1000::/home/bob:/bin/bash
carol:x:1002:1002::/home/carol:/bin/bash
""",
    "/etc/shadow": """root:$1$abc$0123456789abcdefghijkl:19000:0:99999:7:::
bin:*:19000:0:99999:7:::
alice:$6$salt$hashhashhash:19000:0:99999:7:::
bob:!!:19000:0:99999:7:::
""",
    "/etc/group": "root:x:0:root,alice\nwheel:x:10:\nftp:x:50:\nalice:x:1000:\ncarol:x:1002:\n",
    "/etc/login.defs": "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nENCRYPT_METHOD MD5\nUMASK 002\n",
    "/etc/ssh/sshd_config": "#PermitRootLogin prohibit-password\nPermitRootLogin yes\nPasswordAuthentication yes\n",
    "/etc/securetty": "console\ntty1\npts/0\npts/1\n",
    "/etc/pam.d/login": "auth include system-auth\n",
    "/etc/pam.d/su": "auth sufficient pam_rootok.so\n#auth required pam_wheel.so use_uid\n",
    "/etc/pam.d/system-auth": "auth required pam_env.so\nauth sufficient pam_unix.so\npassword requisite pam_pwquality.so retry=3\npassword sufficient pam_unix.so sha512 shadow\n",
    "/etc/security/pwquality.conf": "# minlen = 8\nminlen = 6\n",
    "/etc/profile": "PATH=.:$PATH:/usr/local/bin\nexport PATH\nif [ $UID -gt 199 ]; then\n  umask 002\nfi\n",
    "/root/.bashrc": "export PATH=$PATH:/root/bin\n",
    "/etc/xinetd.conf": "defaults\n{\n}\n",
    "/etc/xinetd.d/telnet": "service telnet\n{\n  disable = no\n  server = /usr/sbin/in.telnetd\n}\n",
    "/etc/xinetd.d/rsh": "service shell\n{\n  disable = no\n}\n",
    "/etc/hosts.equiv": "+\n",
    "/home/alice/.rhosts": "+ +\n",
    "/home/bob/.keep": "",
    "/etc/vsftpd/vsftpd.conf": "anonymous_enable=YES\nlocal_enable=YES\n",
    "/etc/vsftpd/ftpusers": "bin\ndaemon\n",
    "/etc/named.conf": 'options {\n  directory "/var/named";\n  allow-transfer { any; };\n};\n',
    "/etc/snmp/snmpd.conf": "rocommunity public default\ncom2sec notConfigUser default abc123\n",
    "/etc/sudoers": "root ALL=(ALL) ALL\n",
    "/var/log/app.log": "",
})
VULN_META = {
    "/etc/passwd": {"mode": "0666", "uid": 0},
    "/etc/shadow": {"mode": "0644", "uid": 0},
    "/etc/hosts": {"mode": "0666", "uid": 1000},
    "/etc/services": {"mode": "0664", "uid": 0},
    "/etc/xinetd.conf": {"mode": "0644", "uid": 0},
    "/etc/rsyslog.conf": {"mode": "0644", "uid": 0},
    "/etc/sudoers": {"mode": "0660", "uid": 0},
    "/etc/hosts.equiv": {"mode": "0644", "uid": 0},
    "/home/alice": {"mode": "0777", "uid": 1000, "type": "dir"},
    "/home/alice/.rhosts": {"mode": "0644", "uid": 1000},
    "/home/bob": {"mode": "0755", "uid": 0, "type": "dir"},
    "/usr/bin/su": {"mode": "4755", "uid": 0, "gid": 0},
    "/var/log/messages": {"mode": "0644", "uid": 0},
    "/var/log/secure": {"mode": "0600", "uid": 0},
    "/var/log/app.log": {"mode": "0666", "uid": 1000},
}
VULN_RUNTIME = {
    "processes": ["sshd", "xinetd", "vsftpd", "named", "snmpd", "rsyslogd"],
    "listening": [{"proto": "tcp", "port": p} for p in (21, 22, 23, 53, 514)] +
                 [{"proto": "udp", "port": 161}],
    "units": {"sshd.service": "enabled+active", "vsftpd.service": "enabled+active",
              "named.service": "enabled+active", "snmpd.service": "enabled+active",
              "chronyd.service": "disabled"},
}

HARD = dict(COMMON)
HARD.update({
    "/etc/hostname": "web-hard\n",
    "/etc/passwd": PASSWD_BASE + "alice:x:1000:1000::/home/alice:/bin/bash\n",
    "/etc/shadow": "root:$6$s$h:19000:1:90:7:::\nbin:*:19000:0:99999:7:::\nalice:$y$j9T$s$h:19000:1:90:7:::\n",
    "/etc/group": "root:x:0:\nwheel:x:10:alice\nalice:x:1000:\n",
    "/etc/login.defs": "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nENCRYPT_METHOD SHA512\nUMASK 022\n",
    "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nMatch User backup\n  PermitRootLogin yes\n",
    "/etc/ssh/sshd_config.d/50-hardening.conf": "PermitRootLogin no\n",
    "/etc/pam.d/su": "auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid\n",
    "/etc/pam.d/system-auth": ("auth required pam_faillock.so preauth silent deny=5 unlock_time=600\n"
                               "auth sufficient pam_unix.so\n"
                               "auth [default=die] pam_faillock.so authfail deny=5\n"
                               "password requisite pam_pwquality.so retry=3\n"
                               "password required pam_pwhistory.so remember=4 use_authtok\n"
                               "password sufficient pam_unix.so sha512 shadow\n"),
    "/etc/security/pwquality.conf": "minlen = 8\nminclass = 3\n",
    "/etc/profile": "PATH=$PATH:/usr/local/bin\nexport PATH\numask 022\n",
    "/etc/profile.d/tmout.sh": "TMOUT=600\nreadonly TMOUT\nexport TMOUT\n",
    "/root/.bashrc": "export PATH=/usr/local/sbin:/usr/sbin:/usr/bin:.\n",
    "/home/alice/.keep": "",
    "/etc/chrony.conf": "server time.bora.net iburst\nserver ntp.kornet.net iburst\n",
    "/etc/sudoers": "root ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n",
})
HARD_META = {
    "/etc/passwd": {"mode": "0644", "uid": 0},
    "/etc/shadow": {"mode": "0000", "uid": 0},
    "/etc/hosts": {"mode": "0644", "uid": 0},
    "/etc/services": {"mode": "0644", "uid": 0},
    "/etc/rsyslog.conf": {"mode": "0640", "uid": 0},
    "/etc/sudoers": {"mode": "0440", "uid": 0},
    "/home/alice": {"mode": "0700", "uid": 1000, "type": "dir"},
    "/usr/bin/su": {"mode": "4755", "uid": 0, "gid": 0},
    "/var/log/messages": {"mode": "0600", "uid": 0},
    "/var/log/secure": {"mode": "0600", "uid": 0},
}
HARD_RUNTIME = {
    "processes": ["sshd", "chronyd", "rsyslogd"],
    "listening": [{"proto": "tcp", "port": 22}, {"proto": "udp", "port": 323}],
    "units": {"sshd.service": "enabled+active", "chronyd.service": "enabled+active"},
}


def build(name, files, meta, runtime):
    root = os.path.join(OUT, name)
    if os.path.isdir(root):
        shutil.rmtree(root)
    for path, content in files.items():
        real = os.path.join(root, path.lstrip("/"))
        os.makedirs(os.path.dirname(real), exist_ok=True)
        with open(real, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
    for d in ("/usr/bin",):
        os.makedirs(os.path.join(root, d.lstrip("/")), exist_ok=True)
    open(os.path.join(root, "usr", "bin", "su"), "w").close()
    # 기본값: 메타가 없는 파일은 root 소유 0644
    full = {}
    for path in list(files) + ["/usr/bin/su"]:
        full[path] = {"uid": 0, "gid": 0, "mode": "0644"}
    full.update(meta)
    with open(os.path.join(root, ".kisa-meta.json"), "w", encoding="utf-8") as f:
        json.dump(full, f, indent=1, ensure_ascii=False)
    with open(os.path.join(root, ".kisa-runtime.json"), "w", encoding="utf-8") as f:
        json.dump(runtime, f, indent=1)
    print("wrote", root)


if __name__ == "__main__":
    build("rootfs-vuln", VULN, VULN_META, VULN_RUNTIME)
    build("rootfs-hard", HARD, HARD_META, HARD_RUNTIME)
