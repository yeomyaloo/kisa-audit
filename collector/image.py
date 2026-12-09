# -*- coding: utf-8 -*-
"""컨테이너 이미지를 실행하지 않고 점검하기 위해 레이어를 풀어 가짜 루트를 만든다.

입력
  - docker save / podman save 결과 tar (docker 형식 manifest.json 또는 OCI index.json)
  - docker export 결과 tar (레이어 하나짜리 루트 파일시스템)
  - registry.pull() 로 받은 레이어 파일들

디스크를 아끼려고 점검에 필요한 경로(/etc, /root, .rhosts 등)만 실제로 풀고,
나머지는 tar 헤더의 소유자·권한·종류만 메타데이터(.kisa-meta.json)로 남긴다.
Windows 처럼 소유자를 표현할 수 없는 곳에서도 원래 소유자·권한으로 판정할 수 있다.

안전: 레이어 내용은 신뢰하지 않는다. 경로 이탈·장치 파일을 막고, 심볼릭 링크는 디스크에 만들지 않으며
루트 안에서만 직접 해석해 내용을 복사한다. 이미지 안의 어떤 것도 실행하지 않는다.
"""
from __future__ import print_function

import io
import json
import os
import posixpath
import re
import shutil
import stat
import tarfile

MAX_FILE = 1024 * 1024          # 내용을 풀 파일 하나의 최대 크기
MAX_ENTRIES = 2000000

# 내용까지 풀 경로 (나머지는 메타데이터만)
CONTENT_PREFIXES = ("etc/", "root/.profile", "root/.bashrc", "root/.bash_profile", "usr/lib/os-release")
CONTENT_SUFFIXES = ("/.rhosts",)
# 메타데이터를 남길 파일 (디렉터리는 전부 남김)
META_PREFIXES = ("etc/", "root/", "home/", "var/log/", "usr/bin/su", "bin/su", "var/spool/cron/", "tmp/")

SECRETISH = re.compile(r"PASS(WORD|WD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL|AUTH|_KEY$|^KEY$", re.I)


# entrypoint 스크립트가 서비스 프로세스를 일반 사용자로 띄우는 흔한 방법
DROP_RE = re.compile(r"\b(gosu|su-exec|setpriv\s+.*--reuid|chroot\s+--userspec|runuser|s6-setuidgid|setuidgid|chpst\s+-u)\b"
                     r"|\bsu\s+(-s\s+\S+\s+)?\S+\s+-c\b|\bsudo\s+-u\s+\S+")
SCRIPT_DIRS = ("usr/local/bin", "usr/bin", "bin", "usr/local/sbin", "usr/sbin", "")


def entrypoint_scripts(cfg):
    """Entrypoint·Cmd 의 첫 프로그램 경로 후보 (내용을 풀어 권한 낮춤 여부를 본다)."""
    c = (cfg or {}).get("config") or (cfg or {}).get("Config") or {}
    out = set()
    for argv in (c.get("Entrypoint") or [], c.get("Cmd") or []):
        for a in argv[:2]:
            if not a or a.startswith("-") or " " in a:
                continue
            name = a.lstrip("/")
            if "/" in name:
                n = _norm(name)
                if n:
                    out.add(n)
            elif name.endswith(".sh") or "entrypoint" in name:
                out.update(posixpath.join(d, name) if d else name for d in SCRIPT_DIRS)
    return sorted(out)


class ImageError(Exception):
    pass


def _norm(name):
    """tar 멤버 이름 → 'etc/passwd' 형태. 위험하면 None."""
    name = name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    name = name.lstrip("/")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def _wants_content(p):
    return p.startswith(CONTENT_PREFIXES) or p.endswith(CONTENT_SUFFIXES)


def _wants_meta(p, mode, kind):
    if kind == "dir":
        return True
    if p.startswith(META_PREFIXES) or p.endswith(CONTENT_SUFFIXES):
        return True
    if kind == "file" and (mode & 0o6000 or mode & 0o002):
        return True                                  # SUID·SGID·world-writable 은 어디 있든 기록 (U-23·U-25)
    return False


class RootBuilder(object):
    """레이어를 순서대로 적용해 dest 에 부분 루트를 만든다."""

    def __init__(self, dest, extra_content=()):
        self.dest = os.path.abspath(dest)
        self.extra = set(extra_content)   # 내용까지 풀 추가 경로 (entrypoint 스크립트 후보)
        self.meta = {}            # '/etc/passwd' → {type, mode, uid, gid, owner?, link?}
        self.skipped = []
        self.layers = 0
        self.entries = 0

    # ---------------------------------------------------------------- disk
    def _real(self, p):
        return os.path.join(self.dest, *p.split("/"))

    def _remove(self, p):
        """p 와 그 아래를 메타·디스크에서 지운다 (whiteout)."""
        key = "/" + p
        for k in [k for k in self.meta if k == key or k.startswith(key + "/")]:
            del self.meta[k]
        real = self._real(p)
        if os.path.isdir(real):
            shutil.rmtree(real, ignore_errors=True)
        elif os.path.exists(real):
            os.remove(real)

    def _clear_dir(self, p):
        """opaque whiteout: 디렉터리 안의 아래 레이어 내용을 비운다."""
        key = "/" + p + "/" if p else "/"
        for k in [k for k in self.meta if k.startswith(key)]:
            del self.meta[k]
        real = self._real(p) if p else self.dest
        if os.path.isdir(real):
            for name in os.listdir(real):
                if name.startswith(".kisa-"):
                    continue
                full = os.path.join(real, name)
                shutil.rmtree(full, ignore_errors=True) if os.path.isdir(full) else os.remove(full)

    def _write(self, p, data):
        real = self._real(p)
        try:
            if os.path.isdir(real):
                shutil.rmtree(real)
            os.makedirs(os.path.dirname(real), exist_ok=True)
            with open(real, "wb") as f:
                f.write(data)
        except OSError as e:                 # Windows 에서 쓸 수 없는 이름 등
            self.skipped.append("%s (%s)" % (p, e.__class__.__name__))

    # ---------------------------------------------------------------- layers
    def apply_layer(self, fileobj):
        """tar 스트림 하나 적용 (gzip·무압축 자동 판별)."""
        self.layers += 1
        try:
            tf = tarfile.open(fileobj=fileobj, mode="r|*")
        except tarfile.ReadError as e:
            raise ImageError("레이어를 읽을 수 없음 (zstd 압축 레이어는 아직 미지원): %s" % e)
        pending_links = []
        with tf:
            for m in tf:
                self.entries += 1
                if self.entries > MAX_ENTRIES:
                    raise ImageError("레이어 항목 수 한도 초과")
                p = _norm(m.name)
                if p is None:
                    if m.name.strip("./") and not m.isdir():
                        self.skipped.append(m.name + " (경로 이탈)")
                    continue
                base = posixpath.basename(p)
                parent = posixpath.dirname(p)
                if base == ".wh..wh..opq":
                    self._clear_dir(parent)
                    continue
                if base.startswith(".wh."):
                    self._remove(posixpath.join(parent, base[4:]) if parent else base[4:])
                    continue
                kind = "dir" if m.isdir() else "file" if m.isreg() else "link" if m.issym() else \
                    "hardlink" if m.islnk() else "other"
                mode = m.mode & 0o7777
                # 같은 경로가 아래 레이어에 있었다면 덮어쓴다 (디렉터리→파일 전환 포함)
                if kind != "dir" and os.path.isdir(self._real(p)):
                    self._remove(p)
                entry = {"type": "file" if kind == "hardlink" else kind, "mode": "%04o" % mode,
                         "uid": m.uid, "gid": m.gid}
                if m.uname:
                    entry["owner"] = m.uname
                if m.gname:
                    entry["group"] = m.gname
                if kind == "link":
                    entry["link"] = m.linkname
                if kind == "hardlink":
                    pending_links.append((p, _norm(m.linkname)))
                if _wants_meta(p, mode, entry["type"]) or kind == "link" and _wants_content(p):
                    self.meta["/" + p] = entry
                elif ("/" + p) in self.meta:
                    del self.meta["/" + p]
                if kind == "file" and p in self.extra and not _wants_content(p):
                    if m.size <= MAX_FILE:            # 큰 파일은 스크립트가 아닌 실행 파일 — 조용히 건너뜀
                        self._write(p, tf.extractfile(m).read())
                elif kind == "file" and _wants_content(p):
                    if m.size > MAX_FILE:
                        self.skipped.append(p + " (내용 생략: 너무 큼)")
                    else:
                        self._write(p, tf.extractfile(m).read())
                elif kind == "dir" and _wants_content(p + "/"):
                    os.makedirs(self._real(p), exist_ok=True)
        for p, target in pending_links:
            if target and (_wants_content(p) or p in self.extra) and os.path.isfile(self._real(target)):
                shutil.copyfile(self._real(target), self._real(p))

    def _privilege_drop(self):
        """entrypoint 스크립트에서 권한을 낮추는 줄만 뽑는다 (스크립트 전체는 남기지 않음)."""
        found = []
        for p in sorted(self.extra):
            real = self._real(p)
            if not os.path.isfile(real) or os.path.getsize(real) > MAX_FILE:
                continue
            with open(real, "rb") as f:
                if f.read(2) != b"#!":              # 셸 스크립트만 (실행 파일 안의 문자열은 보지 않음)
                    continue
            with io.open(real, encoding="utf-8", errors="replace") as f:
                for n, line in enumerate(f, 1):
                    t = line.strip()
                    if t and not t.startswith("#") and DROP_RE.search(t):
                        found.append({"script": "/" + p, "line": n, "text": t[:200]})
                        if len(found) >= 10:
                            return found
        return found

    # ---------------------------------------------------------------- symlinks
    def _resolve(self, p, depth=0):
        """루트 안에서 심볼릭 링크를 따라간 최종 경로 ('etc/x'). 루트 밖·순환이면 None."""
        if depth > 16:
            return None
        parts = p.split("/")
        for i in range(1, len(parts) + 1):
            head = "/".join(parts[:i])
            e = self.meta.get("/" + head)
            if e and e.get("type") == "link":
                target = e["link"]
                base = "" if target.startswith("/") else posixpath.dirname(head)
                joined = posixpath.normpath(posixpath.join("/", base, target)).lstrip("/")
                rest = "/".join(parts[i:])
                return self._resolve(posixpath.join(joined, rest) if rest else joined, depth + 1)
        return p

    def resolve_links(self):
        """점검에 필요한 파일 심볼릭 링크(예: /etc/os-release → ../usr/lib/os-release)를 내용 복사로 바꾼다."""
        for key, e in list(self.meta.items()):
            if e.get("type") != "link" or not _wants_content(key[1:]):
                continue
            target = self._resolve(key[1:])
            if target and os.path.isfile(self._real(target)):
                with open(self._real(target), "rb") as f:
                    self._write(key[1:], f.read())
                t = self.meta.get("/" + target, {})
                self.meta[key] = dict(t, link=e["link"], type="file") if t else dict(e, type="file")

    def finish(self, runtime, image_info):
        self.resolve_links()
        image_info = dict(image_info, privilege_drop=self._privilege_drop())
        os.makedirs(self.dest, exist_ok=True)
        with io.open(os.path.join(self.dest, ".kisa-meta.json"), "w", encoding="utf-8") as f:
            json.dump(self.meta, f, ensure_ascii=False)
        with io.open(os.path.join(self.dest, ".kisa-runtime.json"), "w", encoding="utf-8") as f:
            json.dump(runtime, f, ensure_ascii=False)
        image_info = dict(image_info, layers=self.layers, entries=self.entries,
                          extract_skipped=self.skipped[:100])
        with io.open(os.path.join(self.dest, ".kisa-image.json"), "w", encoding="utf-8") as f:
            json.dump(image_info, f, ensure_ascii=False)
        return self.dest


# -------------------------------------------------------------------- config → runtime/info
def _first_program(argv):
    if not argv:
        return None
    if len(argv) >= 3 and posixpath.basename(argv[0]) in ("sh", "bash", "ash", "dash") and argv[1] == "-c":
        toks = argv[2].replace("exec ", "").split()
        return posixpath.basename(toks[0]) if toks else None
    return posixpath.basename(argv[0])


def summarize_config(cfg, ref=None, digest=None):
    """이미지 설정에서 점검용 정보만 뽑는다. 환경변수 값은 저장하지 않는다."""
    cfg = cfg or {}
    c = cfg.get("config") or cfg.get("Config") or {}
    env = []
    for kv in c.get("Env") or []:
        name, _, value = kv.partition("=")
        env.append({"name": name, "has_value": bool(value), "value_length": len(value),
                    "secretish": bool(SECRETISH.search(name))})
    ports = sorted((c.get("ExposedPorts") or {}).keys())
    entry, cmd = c.get("Entrypoint") or [], c.get("Cmd") or []
    programs = [x for x in (_first_program(entry), _first_program(cmd) if not entry else None) if x]
    if entry and cmd and posixpath.basename(entry[0]) in ("docker-entrypoint.sh", "entrypoint.sh", "tini", "dumb-init"):
        programs.append(_first_program(cmd if posixpath.basename(entry[0]) != "tini" else cmd[1:] or cmd))
    info = {"ref": ref, "digest": digest, "os": cfg.get("os"), "architecture": cfg.get("architecture"),
            "created": cfg.get("created"), "user": c.get("User") or "", "workdir": c.get("WorkingDir"),
            "entrypoint": entry, "cmd": cmd, "exposed_ports": ports, "env": env,
            "labels": sorted((c.get("Labels") or {}).keys())[:40],
            "healthcheck": bool(c.get("Healthcheck"))}
    listening = []
    for p in ports:
        num, _, proto = p.partition("/")
        if num.isdigit():
            listening.append({"proto": proto or "tcp", "port": int(num)})
    runtime = {"processes": sorted(set(x for x in programs if x)), "listening": listening, "units": {},
               "source": "image-config"}
    return runtime, info


# -------------------------------------------------------------------- archive inputs
def build_from_archive(path, dest):
    """docker save / OCI archive / docker export tar → 부분 루트."""
    with tarfile.open(path, "r:*") as outer:
        names = set(outer.getnames())

        def read_json(name):
            return json.load(outer.extractfile(name))

        cfg, ref, layers = None, None, None
        if "manifest.json" in names:
            man = read_json("manifest.json")
            if not man:
                raise ImageError("manifest.json 이 비어 있음")
            m = man[0]
            ref = (m.get("RepoTags") or [None])[0]
            cfg = read_json(m["Config"])
            layers = m["Layers"]
        elif "index.json" in names and "oci-layout" in names:
            idx = read_json("index.json")
            desc = idx["manifests"][0]
            blob = lambda d: "blobs/%s" % d["digest"].replace(":", "/")
            man = read_json(blob(desc))
            if "manifests" in man:          # 멀티 플랫폼 인덱스
                man = read_json(blob(_pick_platform(man["manifests"])))
            cfg = read_json(blob(man["config"]))
            layers = [blob(l) for l in man["layers"]]
            ref = (desc.get("annotations") or {}).get("org.opencontainers.image.ref.name")
        b = RootBuilder(dest, entrypoint_scripts(cfg))
        if layers is None:                   # docker export: 파일 자체가 루트 파일시스템
            outer.close()
            with open(path, "rb") as f:
                b.apply_layer(f)
            runtime, info = summarize_config(None, os.path.basename(path))
            info["note"] = "docker export 파일: 이미지 설정(사용자·포트·Entrypoint)이 없음"
        else:
            for name in layers:
                b.apply_layer(outer.extractfile(name))
            runtime, info = summarize_config(cfg, ref)
    return b.finish(runtime, info)


def _pick_platform(manifests, os_="linux", arch="amd64"):
    for d in manifests:
        p = d.get("platform") or {}
        if p.get("os") == os_ and p.get("architecture") == arch:
            return d
    for d in manifests:
        if (d.get("platform") or {}).get("os") == os_:
            return d
    return manifests[0]
