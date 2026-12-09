# -*- coding: utf-8 -*-
"""데모용 샘플 번들 만들기 (모두 합성 데이터: tests/fixtures 와 테스트용 합성 이미지)."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(ROOT, "collector"), os.path.join(ROOT, "tests")]
import collect  # noqa: E402
import test_image  # noqa: E402

def save(name, bundle, host):
    bundle["host"]["hostname"] = host
    with open(os.path.join(HERE, "samples", name), "w", encoding="utf-8") as f:
        json.dump(bundle, f, ensure_ascii=False)

for kind, host in (("vuln", "demo-web01 (조치 전)"), ("hard", "demo-web01 (조치 후)")):
    save("server-%s.json" % kind, collect.Collector(os.path.join(ROOT, "tests", "fixtures", "rootfs-" + kind)).collect(), host)
tar = os.path.join(tempfile.mkdtemp(), "save.tar")
test_image.docker_save(tar)
b = collect.collect_image(tar_path=tar)
b["image"]["ref"] = "demo/app:1.0"
save("image-demo-app.json", b, "demo/app:1.0")
print(sorted(os.listdir(os.path.join(HERE, "samples"))))
