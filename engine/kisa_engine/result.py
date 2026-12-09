# -*- coding: utf-8 -*-
"""판정 결과 표현."""

PASS, FAIL, MANUAL, NA, ERROR = "pass", "fail", "manual", "na", "error"
LABELS = {PASS: "양호", FAIL: "취약", MANUAL: "수동 확인", NA: "해당 없음", ERROR: "점검 불가"}


class Verdict(object):
    __slots__ = ("status", "summary", "evidence")

    def __init__(self, status, summary, evidence=None):
        self.status = status
        self.summary = summary
        self.evidence = list(evidence or [])


def ok(summary, evidence=None):
    return Verdict(PASS, summary, evidence)


def bad(summary, evidence=None):
    return Verdict(FAIL, summary, evidence)


def manual(summary, evidence=None):
    return Verdict(MANUAL, summary, evidence)


def na(summary, evidence=None):
    return Verdict(NA, summary, evidence)


def error(summary, evidence=None):
    return Verdict(ERROR, summary, evidence)
