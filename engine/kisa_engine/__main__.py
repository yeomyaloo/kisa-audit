# -*- coding: utf-8 -*-
"""python -m kisa_engine bundle.json [--md] [--fails-only]"""
import argparse
import io
import json
import sys

from . import evaluate
from .report import to_markdown


def main(argv=None):
    p = argparse.ArgumentParser(description="KISA 2026 수집 번들 판정")
    p.add_argument("bundle", help="collect.py 가 만든 JSON (- 는 표준입력)")
    p.add_argument("--md", action="store_true", help="마크다운 보고서로 출력")
    p.add_argument("--fails-only", action="store_true", help="양호·해당없음 행은 생략")
    args = p.parse_args(argv)
    if args.bundle == "-":
        data = json.load(sys.stdin)
    else:
        with io.open(args.bundle, encoding="utf-8") as f:
            data = json.load(f)
    report = evaluate(data)
    out = to_markdown(report, include_pass=not args.fails_only) if args.md else \
        json.dumps(report, ensure_ascii=False, indent=1)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.stdout.write(out)


if __name__ == "__main__":
    main()
