# -*- coding: utf-8 -*-
"""scenario.sh 가 만든 번들 3개(baseline·weakened·hardened)를 판정하고 기대값과 비교한다.

    python3 tests/live/check.py live-out --label "ubuntu-24.04 VM" [--skip U-19]

결과 표를 출력하고 GITHUB_STEP_SUMMARY 가 있으면 거기에도 쓴다. 기대와 다르면 exit 1."""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "engine"))
from kisa_engine import evaluate  # noqa: E402

# weaken 에서 '취약', harden 에서 '양호' 여야 하는 항목 (scenario.sh 와 짝)
CODES = ["U-01", "U-05", "U-10", "U-12", "U-14", "U-16", "U-18", "U-19", "U-22", "U-30", "U-32", "U-63", "U-67"]
LABEL = {"pass": "양호", "fail": "취약", "manual": "수동 확인", "na": "해당 없음", "error": "점검 불가"}


def load(d, name):
    with open(os.path.join(d, name + ".json"), encoding="utf-8") as f:
        return {r["code"]: r for r in evaluate(json.load(f))["results"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--label", default="")
    ap.add_argument("--skip", nargs="*", default=[])
    a = ap.parse_args()
    base, weak, hard = (load(a.out, n) for n in ("baseline", "weakened", "hardened"))
    os_name = json.load(open(os.path.join(a.out, "baseline.json"), encoding="utf-8"))["host"].get("os")
    rows, bad = [], 0
    for c in CODES:
        if c in a.skip:
            rows.append("| %s | %s | %s | - | - | 건너뜀 (이 환경에서 바꿀 수 없음) |" % (c, base[c]["title"], LABEL[base[c]["status"]]))
            continue
        w, h = weak[c]["status"], hard[c]["status"]
        okw, okh = w == "fail", h == "pass"
        bad += (not okw) + (not okh)
        note = "" if okw and okh else "**불일치** — " + " / ".join(
            x for x in ((("취약화 후: " + weak[c]["summary"]) if not okw else ""),
                        (("조치 후: " + hard[c]["summary"]) if not okh else "")) if x)
        rows.append("| %s | %s | %s | %s %s | %s %s | %s |" % (
            c, base[c]["title"], LABEL[base[c]["status"]], LABEL[w], "✅" if okw else "❌",
            LABEL[h], "✅" if okh else "❌", note.replace("|", "\|")))
    counts = {}
    for r in base.values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    md = ["### %s — %s" % (a.label or "live", os_name), "",
          "기본 상태 전체: " + " · ".join("%s %d" % (LABEL[k], counts.get(k, 0)) for k in LABEL), "",
          "| 코드 | 항목 | 기본 상태 | 취약하게 바꾼 뒤 (기대: 취약) | 조치 후 (기대: 양호) | 비고 |",
          "|---|---|---|---|---|---|"] + rows + ["", "불일치 %d건" % bad, ""]
    text = "\n".join(md)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text + "\n")
    with open(os.path.join(a.out, "result.md"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
