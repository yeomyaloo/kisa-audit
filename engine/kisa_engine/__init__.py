# -*- coding: utf-8 -*-
"""KISA 2026판 기술적 취약점 판정 엔진.

    from kisa_engine import evaluate, load_rules
    report = evaluate(bundle_dict)
"""
import json
import os
import time

from . import checks_unix, container
from .bundle import Bundle
from .result import LABELS, MANUAL, ERROR, Verdict

__version__ = "0.2.0"

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES_DIR = os.path.join(REPO_ROOT, "rules")


def load_rules(platform="unix"):
    with open(os.path.join(RULES_DIR, platform + ".json"), encoding="utf-8") as f:
        return json.load(f)


def evaluate(bundle_data, platform="unix"):
    rules = load_rules(platform)
    b = Bundle(bundle_data)
    results = []
    for item in rules["items"]:
        fn = checks_unix.CHECKS.get(item["code"])
        if fn is None:
            v = Verdict(MANUAL, "자동 점검 미지원 — 가이드 %d쪽 판단 기준으로 직접 확인" % item["guide_page"])
            auto = False
        else:
            auto = True
            try:
                v = fn(b)
            except Exception as e:  # 한 항목의 오류가 전체 점검을 멈추지 않게
                v = Verdict(ERROR, "판정 중 오류: %s: %s" % (type(e).__name__, e))
        if container.is_image(b):
            v2 = container.adjust(item["code"], v, b)
            if v2 is not v:
                auto = True
                v = v2
        results.append({
            "code": item["code"], "title": item["title"], "category": item["category"],
            "severity": item["severity"], "auto": auto,
            "status": v.status, "status_label": LABELS[v.status],
            "summary": v.summary, "evidence": v.evidence,
            "good": item.get("good"), "bad": item.get("bad"),
            "remediation": item.get("remediation"), "guide_page": item["guide_page"],
        })
    counts = {k: 0 for k in LABELS}
    for r in results:
        counts[r["status"]] += 1
    return {
        "engine": "kisa-audit " + __version__,
        "guide": rules["source"],
        "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "host": bundle_data.get("host") or {},
        "collected_at": bundle_data.get("collected_at"),
        "collector_errors": bundle_data.get("errors") or [],
        "counts": counts,
        "results": results,
        "target_kind": "image" if container.is_image(b) else "host",
        "image": _image_summary(bundle_data) if container.is_image(b) else None,
        "image_checks": [{"code": c, "title": t, "status": v.status, "status_label": LABELS[v.status],
                          "summary": v.summary, "evidence": v.evidence}
                         for c, t, v in container.image_checks(b)],
    }


def _image_summary(bundle_data):
    i = bundle_data.get("image") or {}
    return {k: i.get(k) for k in ("ref", "digest", "os", "architecture", "created", "user", "entrypoint", "cmd",
                                  "exposed_ports", "layers", "platform", "note")}
