// 브라우저 데모 모드: 서버 없이 판정 엔진(Python)을 Pyodide 로 브라우저 안에서 실행한다.
// 켜지는 조건: GitHub Pages(*.github.io) 에서 열었거나 주소에 ?demo 가 있을 때. 로컬 서버로 열면 아무것도 하지 않는다.
// 올린 번들은 이 브라우저 밖으로 나가지 않는다(네트워크로 보내는 것은 엔진 코드·Pyodide 를 받는 요청뿐).
"use strict";
(function () {
  const on = location.hostname.endsWith("github.io") || new URLSearchParams(location.search).has("demo");
  if (!on) return;
  window.KISA_DEMO = true;

  const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
  const BASE = new URL("../", location.href);   // 저장소 루트 (web/ 의 한 단계 위)
  const ENGINE = ["__init__", "bundle", "checks_unix", "container", "report", "result", "store"];
  const SAMPLES = [
    ["server-vuln.json", "demo-web01 (조치 전)"],
    ["server-hard.json", "demo-web01 (조치 후)"],
    ["image-demo-app.json", "demo/app:1.0"],
  ];
  let py = null;

  function status(text) {
    let s = document.getElementById("demoStatus");
    if (!s) {
      s = document.createElement("div");
      s.id = "demoStatus";
      s.className = "demo-banner";
      document.body.prepend(s);
    }
    s.textContent = text;
  }

  async function text(rel) {
    const r = await fetch(new URL(rel, BASE), { cache: "no-cache" });
    if (!r.ok) throw new Error(rel + " 를 받지 못했습니다 (" + r.status + ")");
    return r.text();
  }

  async function boot() {
    status("데모 준비 중… Python 실행기(Pyodide, 약 10MB)를 받고 있습니다. 처음 한 번만 오래 걸립니다.");
    await new Promise((ok, fail) => {
      const s = document.createElement("script");
      s.src = PYODIDE + "pyodide.js";
      s.onload = ok;
      s.onerror = () => fail(new Error("Pyodide 를 받지 못했습니다 (네트워크 확인)"));
      document.head.append(s);
    });
    py = await loadPyodide({ indexURL: PYODIDE });
    const fs = py.FS;
    for (const d of ["/app", "/app/engine", "/app/engine/kisa_engine", "/app/rules", "/data"]) fs.mkdirTree(d);
    await Promise.all(ENGINE.map(async m =>
      fs.writeFile(`/app/engine/kisa_engine/${m}.py`, await text(`engine/kisa_engine/${m}.py`))));
    fs.writeFile("/app/rules/unix.json", await text("rules/unix.json"));
    py.runPython(`
import os, sys, json
os.environ["KISA_AUDIT_DATA"] = "/data"
sys.path.insert(0, "/app/engine")
from kisa_engine import store, load_rules
from kisa_engine.report import to_markdown

def _call(method, path, query, body):
    q = json.loads(query); b = json.loads(body) if body else None
    parts = [p for p in path.split("/") if p][1:]
    try:
        if parts == ["rules"]:
            return 200, load_rules()
        if parts == ["scans"] and method == "GET":
            return 200, store.list_scans()
        if parts == ["scans"] and method == "POST":
            if not isinstance(b, dict) or "files" not in b:
                return 400, {"error": "collect.py 번들 형식이 아닙니다"}
            return 201, store.save_bundle(b, q.get("label"))
        if parts == ["images"]:
            return 400, {"error": "브라우저 데모에서는 레지스트리에서 이미지를 받을 수 없습니다. 설치판(collect.py --image)을 쓰세요"}
        if len(parts) >= 2 and parts[0] == "scans":
            sid = parts[1]
            if len(parts) == 2 and method == "GET":
                return 200, store.get(sid)
            if len(parts) == 2 and method == "DELETE":
                store.delete(sid); return 200, {"deleted": sid}
            if parts[2:] == ["report.md"]:
                return 200, to_markdown(store.get(sid))
            if parts[2:] == ["manual"]:
                return 200, store.record_manual(sid, b.get("code"), b.get("status"), b.get("note") or "", "web")
        if parts == ["diff"]:
            return 200, store.diff(q.get("old", ""), q.get("new", ""))
        return 404, {"error": "not found"}
    except FileNotFoundError:
        return 404, {"error": "점검 결과 없음"}
    except ValueError as e:
        return 400, {"error": str(e)}

def call(method, path, query, body):
    code, out = _call(method, path, query, body)
    return json.dumps([code, out], ensure_ascii=False)
`);
    // 샘플(합성 데이터) 3개를 미리 판정해 둔다
    for (const [file, label] of SAMPLES) {
      const body = await text("demo/samples/" + file);
      py.globals.get("call")("POST", "/api/scans", JSON.stringify({ label }), body);
    }
    status("브라우저 데모 · 판정은 이 브라우저 안에서만 실행되고 올린 번들은 어디에도 전송되지 않습니다. " +
      "새로고침하면 결과가 사라집니다. 샘플 3개(합성 데이터)가 들어 있습니다.");
  }

  const ready = boot().catch(e => { status("데모를 시작하지 못했습니다: " + e.message); throw e; });

  window.demoApi = async function (path, opts = {}) {
    await ready;
    const u = new URL(path, location.href);
    const q = Object.fromEntries(u.searchParams);
    const [code, out] = JSON.parse(py.globals.get("call")(opts.method || "GET", u.pathname.replace(/^.*\/api\//, "/api/"),
      JSON.stringify(q), opts.body || ""));
    if (code >= 400) throw new Error(out.error || "오류 " + code);
    return out;
  };

  document.addEventListener("DOMContentLoaded", () => {
    const link = document.querySelector('a[href$="collect.py"]');
    if (link) link.href = new URL("collector/collect.py", BASE).href;
    const img = document.getElementById("imgForm");
    if (img) {
      img.querySelectorAll("input,select,button").forEach(x => { x.disabled = true; });
      const p = document.createElement("p");
      p.className = "muted small";
      p.textContent = "브라우저 데모에서는 레지스트리에서 이미지를 받을 수 없습니다. 설치판에서 collect.py --image 로 번들을 만든 뒤 위에서 올리면 같은 화면으로 볼 수 있습니다. (샘플 demo/app:1.0 참고)";
      img.after(p);
    }
  });
})();
