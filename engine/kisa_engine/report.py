# -*- coding: utf-8 -*-
"""판정 결과 → 마크다운 보고서."""
from .result import LABELS

ORDER = ["fail", "error", "manual", "pass", "na"]
SEV_ORDER = {"상": 0, "중": 1, "하": 2}


def to_markdown(report, include_pass=True):
    h = report.get("host") or {}
    c = report["counts"]
    out = [
        "# 취약점 진단 결과: %s" % (h.get("hostname") or "unknown"),
        "",
        "- 기준: %s" % report["guide"],
        "- 대상: %s (%s)" % (h.get("hostname"), h.get("os")),
        "- 수집: %s · 판정: %s · 엔진: %s" % (report.get("collected_at"), report["evaluated_at"], report["engine"]),
        "- 결과: " + " · ".join("%s %d" % (LABELS[k], c.get(k, 0)) for k in ORDER),
        "",
        "> 자동 판정은 수집 시점의 설정 파일·권한·서비스 상태만 근거로 합니다. "
        "'수동 확인'은 관리자 판단이 필요하거나 자동화하지 않은 항목입니다.",
        "",
    ]
    img = report.get("image")
    if img:
        out += ["> **컨테이너 이미지 점검**: 이미지를 실행하지 않고 레이어 파일만 읽었습니다. 실행 상태는 이미지 설정"
                "(Entrypoint·EXPOSE)에서 추정했고, 호스트에서 점검할 항목(시각 동기화 등)은 '해당 없음'으로 표시합니다.",
                "",
                "- 이미지: `%s`%s" % (img.get("ref"), " (`%s`)" % img["digest"] if img.get("digest") else ""),
                "- 플랫폼: %s/%s · 생성: %s · 레이어 %s개" % (img.get("os"), img.get("architecture"), img.get("created"),
                                                       img.get("layers")),
                "- 실행 사용자: %s · Entrypoint: %s · Cmd: %s · EXPOSE: %s" % (
                    img.get("user") or "root(기본)", img.get("entrypoint") or "-", img.get("cmd") or "-",
                    ", ".join(img.get("exposed_ports") or []) or "-"),
                "", "## 컨테이너 이미지 추가 점검 (KISA 항목 외)", "",
                "| 코드 | 항목 | 결과 | 요약 |", "|---|---|---|---|"]
        for x in report.get("image_checks") or []:
            out.append("| %s | %s | %s | %s |" % (x["code"], x["title"], x["status_label"], x["summary"].replace("|", "\\|")))
        out += ["", "## KISA 항목", ""]
    out += [
        "| 코드 | 중요도 | 항목 | 결과 | 요약 |",
        "|---|---|---|---|---|",
    ]
    rows = sorted(report["results"], key=lambda r: (ORDER.index(r["status"]), SEV_ORDER.get(r["severity"], 9), r["code"]))
    for r in rows:
        if not include_pass and r["status"] in ("pass", "na"):
            continue
        out.append("| %s | %s | %s | %s | %s |" % (r["code"], r["severity"], r["title"], r["status_label"],
                                                  r["summary"].replace("|", "\\|")))
    out.append("")
    out.append("## 취약 항목 상세")
    fails = [r for r in rows if r["status"] == "fail"]
    if not fails:
        out.append("\n취약 항목 없음.")
    for r in fails:
        out += ["", "### %s %s (%s)" % (r["code"], r["title"], r["severity"]), "",
                "- 판정: **%s** — %s" % (r["status_label"], r["summary"]),
                "- 양호 기준: %s" % r.get("good"),
                "- 조치 방법: %s" % r.get("remediation"),
                "- 가이드: %d쪽" % r["guide_page"]]
        if r["evidence"]:
            out += ["", "```"] + r["evidence"] + ["```"]
    if report.get("collector_errors"):
        out += ["", "## 수집 중 오류", ""] + ["- %s" % e for e in report["collector_errors"]]
    return "\n".join(out) + "\n"
