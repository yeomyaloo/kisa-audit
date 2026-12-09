# -*- coding: utf-8 -*-
"""docker 없이 OCI/Docker 레지스트리에서 이미지를 받아 점검용 부분 루트를 만든다 (표준 라이브러리만).

  ref 예: nginx:1.25, library/alpine:3.20, ghcr.io/org/app:1.0, registry.example.com:5000/app@sha256:...

공개 이미지는 익명 토큰으로 받는다. 비공개 레지스트리는 환경변수 KISA_REGISTRY_TOKEN(Bearer) 또는
KISA_REGISTRY_USER / KISA_REGISTRY_PASSWORD(Basic → 토큰 교환)를 쓴다. 자격 증명은 결과에 남기지 않는다.
레이어는 받으면서 sha256 을 검증하고, 풀고 나면 지운다.
"""
from __future__ import print_function

import base64
import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from image import ImageError, RootBuilder, _pick_platform, entrypoint_scripts, summarize_config

UA = "kisa-audit/0.2"
ACCEPT_MANIFEST = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
MAX_LAYER = int(os.environ.get("KISA_MAX_LAYER_BYTES", 4 * 1024 ** 3))
REF_RE = re.compile(r"^[a-z0-9][a-z0-9._:/@-]{0,250}$", re.I)


def parse_ref(ref):
    """'nginx:1.25' → ('registry-1.docker.io', 'library/nginx', '1.25')"""
    if not REF_RE.match(ref or "") or ".." in ref:
        raise ImageError("이미지 이름 형식이 아님: %r" % ref)
    if "@" in ref:
        name, reference = ref.split("@", 1)
    else:
        name, reference = ref, "latest"
        last = ref.rsplit("/", 1)[-1]
        if ":" in last:
            name, reference = ref.rsplit(":", 1)
    first = name.split("/", 1)[0]
    if "/" in name and ("." in first or ":" in first or first == "localhost"):
        registry, repo = name.split("/", 1)
    else:
        registry, repo = "docker.io", name
    if registry in ("docker.io", "index.docker.io"):
        registry = "registry-1.docker.io"
        if "/" not in repo:
            repo = "library/" + repo
    return registry, repo, reference


class _StripAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """다른 호스트(레이어 CDN 등)로 리다이렉트될 때 Authorization 을 넘기지 않는다.
    urllib 기본 동작은 리다이렉트 대상이 어디든 헤더를 그대로 복사한다."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
            new.unredirected_hdrs.pop("Authorization", None)
        return new


_OPENER = urllib.request.build_opener(_StripAuthOnRedirect)


class Client(object):
    def __init__(self, registry, repo):
        self.base = "https://%s/v2/%s/" % (registry, repo)
        self.repo = repo
        self.token = os.environ.get("KISA_REGISTRY_TOKEN")

    def _open(self, url, accept, retry=True):
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            return _OPENER.open(req, timeout=60)
        except urllib.error.HTTPError as e:
            if e.code == 401 and retry:
                self._auth(e.headers.get("WWW-Authenticate", ""))
                return self._open(url, accept, retry=False)
            if e.code == 404:
                raise ImageError("레지스트리에 없음: %s" % url)
            raise ImageError("레지스트리 오류 HTTP %d: %s" % (e.code, url))
        except urllib.error.URLError as e:
            raise ImageError("레지스트리 연결 실패: %s" % e.reason)

    def _auth(self, challenge):
        m = re.match(r"Bearer\s+(.*)", challenge, re.I)
        if not m:
            raise ImageError("지원하지 않는 레지스트리 인증 방식: %s" % challenge[:80])
        params = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
        realm = params.pop("realm", "")
        if not realm.startswith("https://"):
            raise ImageError("토큰 서버가 https 가 아님")
        params.setdefault("scope", "repository:%s:pull" % self.repo)
        req = urllib.request.Request(realm + "?" + urllib.parse.urlencode(params), headers={"User-Agent": UA})
        user, pw = os.environ.get("KISA_REGISTRY_USER"), os.environ.get("KISA_REGISTRY_PASSWORD")
        if user and pw:
            req.add_header("Authorization", "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode())
        try:
            with _OPENER.open(req, timeout=30) as r:
                data = json.load(r)
        except urllib.error.HTTPError as e:
            raise ImageError("레지스트리 토큰 발급 실패 HTTP %d (비공개 이미지면 KISA_REGISTRY_* 환경변수 필요)" % e.code)
        self.token = data.get("token") or data.get("access_token")
        if not self.token:
            raise ImageError("토큰 응답에 token 이 없음")

    def manifest(self, reference):
        with self._open(self.base + "manifests/" + urllib.parse.quote(reference, safe=":@"), ACCEPT_MANIFEST) as r:
            digest = r.headers.get("Docker-Content-Digest")
            return json.loads(r.read(8 * 1024 * 1024).decode("utf-8")), digest

    def blob_json(self, digest):
        with self._open(self.base + "blobs/" + digest, "*/*") as r:
            data = r.read(16 * 1024 * 1024)
        _verify(data, digest)
        return json.loads(data.decode("utf-8"))

    def blob_to_file(self, digest, size, fobj):
        if size and size > MAX_LAYER:
            raise ImageError("레이어가 너무 큼 (%d MB > 한도 %d MB, KISA_MAX_LAYER_BYTES 로 조정)" % (size >> 20, MAX_LAYER >> 20))
        algo, _, want = digest.partition(":")
        if algo != "sha256":
            raise ImageError("지원하지 않는 digest: %s" % digest)
        h, total = hashlib.sha256(), 0
        with self._open(self.base + "blobs/" + digest, "*/*") as r:
            while True:
                chunk = r.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_LAYER:
                    raise ImageError("레이어가 한도보다 큼")
                h.update(chunk)
                fobj.write(chunk)
        if h.hexdigest() != want:
            raise ImageError("레이어 digest 불일치 (변조 또는 전송 오류): %s" % digest)
        return total


def _verify(data, digest):
    algo, _, want = digest.partition(":")
    if algo == "sha256" and hashlib.sha256(data).hexdigest() != want:
        raise ImageError("digest 불일치: %s" % digest)


def pull(ref, dest, platform="linux/amd64", progress=None):
    """레지스트리에서 받아 dest 에 부분 루트를 만든다. dest 경로를 돌려준다."""
    registry, repo, reference = parse_ref(ref)
    os_, _, arch = platform.partition("/")
    c = Client(registry, repo)
    man, digest = c.manifest(reference)
    if "manifests" in man:                       # 멀티 플랫폼 인덱스
        d = _pick_platform(man["manifests"], os_, arch or "amd64")
        man, digest = c.manifest(d["digest"])
    if "layers" not in man:
        raise ImageError("이미지 manifest 형식이 아님 (schema 1 은 미지원)")
    cfg = c.blob_json(man["config"]["digest"])
    b = RootBuilder(dest, entrypoint_scripts(cfg))
    total = 0
    for i, layer in enumerate(man["layers"], 1):
        if progress:
            progress("레이어 %d/%d 받는 중 (%d MB)" % (i, len(man["layers"]), (layer.get("size") or 0) >> 20))
        with tempfile.TemporaryFile() as tmp:
            total += c.blob_to_file(layer["digest"], layer.get("size"), tmp)
            tmp.seek(0)
            b.apply_layer(tmp)
    runtime, info = summarize_config(cfg, ref, digest)
    info.update({"registry": registry, "repository": repo, "platform": platform, "downloaded_bytes": total})
    return b.finish(runtime, info)
