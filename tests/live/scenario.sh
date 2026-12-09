#!/bin/bash
# 실제 리눅스에서 판정이 맞는지 확인하는 검증 시나리오 (GitHub Actions 전용).
#
#   1) baseline : 손대지 않은 상태로 수집 (참고용, 판정을 강제하지 않음)
#   2) weaken   : 항목별로 일부러 취약하게 바꾼 뒤 수집 → 해당 항목이 모두 '취약'이어야 함
#   3) harden   : 같은 항목을 조치한 뒤 수집           → 해당 항목이 모두 '양호'여야 함
#
# 시스템 설정(/etc/shadow 권한, 계정 추가, sshd 설정 등)을 실제로 바꾸므로 버리는 VM·컨테이너에서만 돌린다.
# sudoers 권한을 바꾸는 동안 sudo 가 막히므로, 이 스크립트 전체를 root 로 한 번에 실행한다.
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" != "true" ] && [ "${KISA_LIVE_TEST:-}" != "I_UNDERSTAND_THIS_CHANGES_SYSTEM_FILES" ]; then
  echo "이 스크립트는 시스템 설정을 바꿉니다. GitHub Actions 같은 버리는 환경에서만 실행하세요." >&2
  exit 2
fi
[ "$(id -u)" = 0 ] || { echo "root 로 실행하세요 (sudo bash $0)" >&2; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
OUT="${1:-$REPO/live-out}"
SKIP="${KISA_SKIP:-}"           # 이 환경에서 바꿀 수 없는 항목 (예: 컨테이너의 /etc/hosts 는 런타임이 마운트)
mkdir -p "$OUT"
PY="$(command -v python3)"

skip() { [[ " $SKIP " == *" $1 "* ]]; }
collect() { "$PY" "$REPO/collector/collect.py" --out "$OUT/$1.json"; echo "수집: $OUT/$1.json"; }

SSHD_DROPIN=/etc/ssh/sshd_config.d/00-kisa-live.conf
set_permit_root() {
  # 첫 번째로 나온 값이 적용되므로 Include 가 맨 위에 있으면 drop-in 을, 없으면 맨 앞에 넣는다
  if grep -qiE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    mkdir -p /etc/ssh/sshd_config.d
    echo "PermitRootLogin $1" > "$SSHD_DROPIN"
  else
    sed -i '/# kisa-live$/d' /etc/ssh/sshd_config
    sed -i "1i PermitRootLogin $1 # kisa-live" /etc/ssh/sshd_config
  fi
}

PROFILE_MARK="# kisa-live"
clear_profile() { sed -i "/$PROFILE_MARK\$/d" /etc/profile; }

weaken() {
  echo "== weaken"
  set_permit_root yes                                                    # U-01
  useradd -o -u 0 -g 0 -M -s /sbin/nologin kisa_uid0                     # U-05, U-10
  clear_profile
  echo "TMOUT=3600 $PROFILE_MARK" >> /etc/profile                        # U-12
  echo "PATH=.:\$PATH $PROFILE_MARK" >> /etc/profile                     # U-14
  echo "umask 000 $PROFILE_MARK" >> /etc/profile                         # U-30
  chmod 666 /etc/passwd                                                  # U-16
  chmod 644 /etc/shadow                                                  # U-18
  skip U-19 || chmod 666 /etc/hosts                                      # U-19
  chmod 666 /etc/services                                                # U-22
  useradd -M -d /home/kisa_nohome -s /bin/bash kisa_nohome               # U-32
  chmod 660 /etc/sudoers                                                 # U-63
  touch /var/log/kisa-live.log && chmod 666 /var/log/kisa-live.log       # U-67
  weaken_accounts
  if services; then weaken_services; fi
}

# ------------------------------------------------------------------ 계정·PAM·파일 (모든 환경)
PAM_PASSWORD="/etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-password"
PAM_AUTH="/etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-auth"
existing() { for f in "$@"; do [ -e "$f" ] && echo "$f"; done; }
set_def() {   # login.defs 키 값 바꾸기 (없으면 추가)
  if grep -qE "^\s*$1\b" /etc/login.defs; then sed -i -E "s/^\s*$1\b.*/$1 $2/" /etc/login.defs; else echo "$1 $2" >> /etc/login.defs; fi
}
NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
note_skip() { echo "$1 $2" >> "$OUT/skipped.txt"; echo "건너뜀: $1 ($2)"; }

weaken_accounts() {
  # U-02: 비밀번호 사용 기간 기준 미달
  set_def PASS_MAX_DAYS 99999; set_def PASS_MIN_DAYS 0
  rm -f /etc/security/pwquality.conf.d/kisa-live.conf
  # U-03: 계정 잠금 모듈 줄을 주석 처리
  for f in $(existing $PAM_AUTH); do sed -i -E 's/^(\s*auth.*pam_(faillock|tally2?)\.so.*)$/#\1/' "$f"; done
  # U-04: /etc/passwd 에 해시를 직접 넣은 계정
  useradd -M -s "$NOLOGIN" kisa_inline
  sed -i -E 's/^kisa_inline:x:/kisa_inline:$6$kisalive$Zm9vYmFyYmF6cXV4:/' /etc/passwd
  # U-06·08·31: 일반 사용자, su 제한 해제, 관리자 그룹 추가, 홈 디렉터리 777
  useradd -m -s /bin/bash kisa_normal
  [ -f /etc/pam.d/su ] && sed -i -E 's/^(\s*auth.*pam_wheel\.so.*)$/#\1/' /etc/pam.d/su
  for su in /usr/bin/su /bin/su; do [ -f "$su" ] && chmod 4755 "$su"; done
  usermod -aG root kisa_normal
  chmod 777 /home/kisa_normal
  # U-11: 로그인이 필요 없는 시스템 계정에 쉘
  usermod -s /bin/bash daemon
  # U-13: 신규 비밀번호 해시 MD5
  set_def ENCRYPT_METHOD MD5
  # U-21: syslog 설정 파일 권한
  for f in /etc/rsyslog.conf /etc/syslog.conf; do [ -f "$f" ] && chmod 644 "$f"; done
  # U-55: ftp 계정에 로그인 쉘
  id ftp >/dev/null 2>&1 || useradd -r -M -s /bin/bash ftp
  usermod -s /bin/bash ftp
}

harden_accounts() {
  set_def PASS_MAX_DAYS 90; set_def PASS_MIN_DAYS 1                      # U-02
  mkdir -p /etc/security/pwquality.conf.d
  printf 'minlen = 8\nminclass = 3\n' > /etc/security/pwquality.conf.d/kisa-live.conf
  if [ -n "$(existing $PAM_PASSWORD)" ]; then
    for f in $(existing $PAM_PASSWORD); do echo "password requisite pam_pwhistory.so remember=4 use_authtok" >> "$f"; done
  else
    note_skip U-02 "PAM password 설정 파일 없음"
  fi
  if [ -n "$(existing $PAM_AUTH)" ]; then                                # U-03
    for f in $(existing $PAM_AUTH); do echo "auth required pam_faillock.so authfail deny=5" >> "$f"; done
  else
    note_skip U-03 "PAM auth 설정 파일 없음"
  fi
  userdel kisa_inline                                                    # U-04
  if [ -f /etc/pam.d/su ]; then echo "auth required pam_wheel.so use_uid" >> /etc/pam.d/su   # U-06
  else note_skip U-06 "/etc/pam.d/su 없음"; fi
  gpasswd -d kisa_normal root >/dev/null                                 # U-08
  for u in daemon bin sys adm lp sync uucp nuucp mail news operator games gopher nobody listen; do  # U-11
    id "$u" >/dev/null 2>&1 && [ "$u" != sync ] && usermod -s "$NOLOGIN" "$u" 2>/dev/null || true
  done
  set_def ENCRYPT_METHOD SHA512                                          # U-13
  for f in /etc/rsyslog.conf /etc/syslog.conf; do [ -f "$f" ] && chmod 640 "$f"; done   # U-21
  # U-31: 일반 사용자(UID 1000 이상) 홈의 타 사용자 쓰기 제거
  awk -F: '$3>=1000 && $3<60000 {print $6}' /etc/passwd | while read -r h; do [ -d "$h" ] && chmod o-w "$h"; done
  usermod -s "$NOLOGIN" ftp                                              # U-55
}

# ------------------------------------------------------------------ 서비스 (systemd 가 있는 VM 만)
services() { [ "${KISA_SERVICES:-}" = 1 ]; }
INETD_SVC=inetutils-inetd

weaken_services() {
  echo "== weaken services"
  chmod 644 /etc/inetd.conf                                              # U-20
  # U-27: r 서비스(rsh) 를 inetd 에 등록 + /root/.rhosts '+ +'
  grep -q '^shell' /etc/inetd.conf || echo "shell stream tcp nowait root /usr/sbin/tcpd /usr/sbin/in.rshd" >> /etc/inetd.conf
  printf '+ +\n' > /root/.rhosts && chmod 644 /root/.rhosts
  sed -i 's/^#<off># telnet/telnet/' /etc/inetd.conf                     # U-52 (telnetd 는 설치 때 등록됨)
  systemctl restart "$INETD_SVC"
  sed -i -E 's/^\s*anonymous_enable=.*/anonymous_enable=YES/' /etc/vsftpd.conf   # U-35
  for f in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.user_list; do [ -f "$f" ] && sed -i '/^root$/d' "$f"; done  # U-57
  # U-50: Zone Transfer 를 모두에게
  sed -i '/allow-transfer/d' /etc/bind/named.conf.options
  sed -i 's/^options {/options {\n\tallow-transfer { any; };/' /etc/bind/named.conf.options
  # U-60: SNMP community public
  sed -i -E 's/^\s*((ro|rw)community6?|com2sec6?)\b/#&/' /etc/snmp/snmpd.conf
  echo "rocommunity public localhost" >> /etc/snmp/snmpd.conf
  # U-65: 시각 동기화 서비스 중지
  for s in chrony chronyd systemd-timesyncd ntp ntpd; do systemctl stop "$s" 2>/dev/null || true; done
  sleep 2
}

harden_services() {
  echo "== harden services"
  sed -i '/^shell stream/d' /etc/inetd.conf; rm -f /root/.rhosts          # U-27
  sed -i 's/^telnet/#<off># telnet/' /etc/inetd.conf                     # U-52
  chown root /etc/inetd.conf; chmod 600 /etc/inetd.conf                  # U-20
  systemctl restart "$INETD_SVC"
  sed -i -E 's/^\s*anonymous_enable=.*/anonymous_enable=NO/' /etc/vsftpd.conf    # U-35
  grep -qx root /etc/ftpusers 2>/dev/null || echo root >> /etc/ftpusers  # U-57
  sed -i 's/allow-transfer { any; };/allow-transfer { none; };/' /etc/bind/named.conf.options   # U-50
  sed -i '/^rocommunity public localhost$/d' /etc/snmp/snmpd.conf        # U-60
  echo "rocommunity Kisa2026live9 localhost" >> /etc/snmp/snmpd.conf
  systemctl start chrony                                                 # U-65
  sleep 3
}

harden() {
  echo "== harden"
  set_permit_root no                                                     # U-01
  userdel kisa_uid0 2>/dev/null || sed -i '/^kisa_uid0:/d' /etc/passwd /etc/shadow
  clear_profile
  echo "TMOUT=600 $PROFILE_MARK" >> /etc/profile                         # U-12
  echo "export TMOUT $PROFILE_MARK" >> /etc/profile
  # U-30: 배포판 기본 파일의 umask 002(조건부 포함)도 022 로, login.defs 도 022 로
  for f in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh /root/.bashrc /root/.profile /root/.bash_profile; do
    [ -f "$f" ] && sed -i -E 's/\bumask[[:space:]]+0?0?[0-7][0-7]\b/umask 022/' "$f"
  done
  if grep -qE '^\s*UMASK' /etc/login.defs 2>/dev/null; then
    sed -i -E 's/^\s*UMASK.*/UMASK 022/' /etc/login.defs
  else
    echo "UMASK 022" >> /etc/login.defs
  fi
  echo "umask 022 $PROFILE_MARK" >> /etc/profile
  chown root /etc/passwd /etc/shadow /etc/services /etc/sudoers
  chmod 644 /etc/passwd                                                  # U-16
  chmod 400 /etc/shadow                                                  # U-18
  skip U-19 || { chown root /etc/hosts; chmod 644 /etc/hosts; }          # U-19
  chmod 644 /etc/services                                                # U-22
  userdel kisa_nohome                                                    # U-32
  chmod 440 /etc/sudoers                                                 # U-63
  harden_accounts
  if services; then harden_services; fi
  # U-67: /var/log 바로 아래(수집 범위) 파일을 root 소유·644 이하로 (서비스가 만든 로그까지 마지막에)
  find /var/log -maxdepth 2 -type f -exec chown root {} + -exec chmod go-wx,u-x {} +
}

rm -f "$OUT/skipped.txt"

collect baseline
weaken
collect weakened
harden
collect hardened
# sudo 로 돌렸으면 결과 폴더를 원래 사용자에게 돌려준다 (다음 단계가 일반 권한으로 결과 표를 씀)
[ -n "${SUDO_UID:-}" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT"
exit 0
