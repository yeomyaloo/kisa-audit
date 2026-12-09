# -*- coding: utf-8 -*-
"""점검 결과 저장소 (JSON 파일). 웹 서버와 MCP 서버가 같이 쓴다.

위치: 환경변수 KISA_AUDIT_DATA, 없으면 ~/.kisa-audit
  scans/<id>.json   판정 결과 + 수동 판정 기록
  bundles/<id>.json 원본 수집 번들 (재판정용)
"""
import io
import json
import os
import re
import time

from . import evaluate
from .result import LABELS

VALID_ID = re.compile(r"^[0-9]{8}-[0-9]{6}-[a-z0-9_.-]{1,64}$")


def data_dir():
    return os.environ.get("KISA_AUDIT_DATA") or os.path.join(os.path.expanduser("~"), ".kisa-audit")


def _path(kind, scan_id):
    if not VALID_ID.match(scan_id or ""):
        raise ValueError("잘못된 scan id: %r" % scan_id)
    return os.path.join(data_dir(), kind, scan_id + ".json")


def _write(path, obj):
    # 번들에는 서버 설정 원본이 들어 있으므로 같은 PC 의 다른 사용자가 읽지 못하게 (Unix: 0700/0600)
    root = data_dir()
    os.makedirs(root, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with io.open(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _read(path):
    with io.open(path, encoding="utf-8") as f:
        return json.load(f)


def save_bundle(bundle, label=None):
    """번들을 판정해서 저장하고 scan dict 를 돌려준다."""
    host = (bundle.get("host") or {}).get("hostname") or "host"
    slug = re.sub(r"[^a-z0-9_.-]+", "-", (label or host).lower()).strip("-")[:64] or "host"
    scan_id = time.strftime("%Y%m%d-%H%M%S-") + slug
    n = 1
    while os.path.exists(_path("scans", scan_id)):
        n += 1
        scan_id = time.strftime("%Y%m%d-%H%M%S-") + "%s-%d" % (slug, n)
    report = evaluate(bundle)
    report["id"] = scan_id
    report["label"] = label or host
    report["manual"] = {}
    _write(_path("bundles", scan_id), bundle)
    _write(_path("scans", scan_id), report)
    return report


def get(scan_id):
    return apply_manual(_read(_path("scans", scan_id)))


def get_bundle(scan_id):
    return _read(_path("bundles", scan_id))


def list_scans():
    d = os.path.join(data_dir(), "scans")
    out = []
    if not os.path.isdir(d):
        return out
    for fn in sorted(os.listdir(d), reverse=True):
        if not fn.endswith(".json"):
            continue
        try:
            r = apply_manual(_read(os.path.join(d, fn)))
        except (ValueError, OSError):
            continue
        out.append({"id": r["id"], "label": r.get("label"), "host": r.get("host", {}).get("hostname"),
                    "os": r.get("host", {}).get("os"), "collected_at": r.get("collected_at"),
                    "evaluated_at": r.get("evaluated_at"), "counts": r["counts"],
                    "kind": r.get("target_kind", "host")})
    return out


def delete(scan_id):
    for kind in ("scans", "bundles"):
        p = _path(kind, scan_id)
        if os.path.exists(p):
            os.remove(p)


def record_manual(scan_id, code, status, note, by="analyst"):
    """수동 확인 항목에 사람(또는 Claude)이 내린 판정을 기록한다. 자동 판정은 덮지 않고 따로 남긴다."""
    if status not in ("pass", "fail", "na"):
        raise ValueError("status 는 pass / fail / na 중 하나")
    path = _path("scans", scan_id)
    raw = _read(path)
    if not any(r["code"] == code for r in raw["results"]):
        raise ValueError("없는 항목 코드: %s" % code)
    raw.setdefault("manual", {})[code] = {"status": status, "note": note, "by": by,
                                         "at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    _write(path, raw)
    return apply_manual(raw)


def apply_manual(report):
    """수동 판정을 결과에 반영하고 집계를 다시 낸다 (원래 자동 판정은 auto_status 로 보존)."""
    manual = report.get("manual") or {}
    counts = {k: 0 for k in LABELS}
    for r in report["results"]:
        m = manual.get(r["code"])
        if m:
            r.setdefault("auto_status", r["status"])
            r["status"] = m["status"]
            r["status_label"] = LABELS[m["status"]]
            r["manual_note"] = m["note"]
            r["manual_by"] = m.get("by")
        counts[r["status"]] += 1
    report["counts"] = counts
    return report


def diff(old_id, new_id):
    """두 점검 결과의 항목별 상태 변화."""
    a, b = get(old_id), get(new_id)
    before = {r["code"]: r for r in a["results"]}
    changes = []
    for r in b["results"]:
        o = before.get(r["code"])
        if o and o["status"] != r["status"]:
            changes.append({"code": r["code"], "title": r["title"], "severity": r["severity"],
                            "before": o["status_label"], "after": r["status_label"],
                            "fixed": o["status"] == "fail" and r["status"] == "pass",
                            "regressed": r["status"] == "fail" and o["status"] != "fail"})
    return {"old": old_id, "new": new_id, "old_counts": a["counts"], "new_counts": b["counts"],
            "changes": changes}
