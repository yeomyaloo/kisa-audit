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
  # U-67: /var/log 바로 아래(수집 범위) 파일을 root 소유·644 이하로
  find /var/log -maxdepth 2 -type f -exec chown root {} + -exec chmod go-wx,u-x {} +
}

collect baseline
weaken
collect weakened
harden
collect hardened
# sudo 로 돌렸으면 결과 폴더를 원래 사용자에게 돌려준다 (다음 단계가 일반 권한으로 결과 표를 씀)
[ -n "${SUDO_UID:-}" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT"
exit 0
