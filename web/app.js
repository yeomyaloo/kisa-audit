// kisa-audit 대시보드. 번들 내용(설정 파일 줄 등)은 신뢰할 수 없으므로 모든 출력은 textContent 로만 넣는다.
"use strict";
const $ = (s, el = document) => el.querySelector(s);
const LABEL = { pass: "양호", fail: "취약", manual: "수동 확인", na: "해당 없음", error: "점검 불가" };
const ORDER = ["fail", "error", "manual", "pass", "na"];
let current = null;
let filter = { status: "all", category: "all", q: "" };

async function api(path, opts = {}) {
  if (window.demoApi) return window.demoApi(path, opts);
  const res = await fetch(path, opts);
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}

async function loadScans(selectId) {
  const scans = await api("/api/scans");
  const ul = $("#scans");
  ul.replaceChildren();
  const opts = scans.map(s => { const o = el("option", null, `${s.label} · ${s.evaluated_at}`); o.value = s.id; return o; });
  $("#diffOld").replaceChildren(...opts.map(o => o.cloneNode(true)));
  $("#diffNew").replaceChildren(...opts);
  if (scans.length > 1) $("#diffOld").selectedIndex = 1;
  if (!scans.length) ul.append(el("li", "muted", "아직 없음"));
  for (const s of scans) {
    const li = el("li");
    li.dataset.id = s.id;
    li.append(el("b", null, (s.kind === "image" ? "[이미지] " : "") + s.label), el("small", null, `${s.os || ""} · ${s.evaluated_at}`));
    const bar = el("div", "mini");
    for (const k of ["fail", "manual", "pass"]) bar.append(el("span", k, `${LABEL[k]} ${s.counts[k]}`));
    li.append(bar);
    li.onclick = () => openScan(s.id);
    ul.append(li);
  }
  if (selectId) openScan(selectId);
}

async function openScan(id) {
  current = await api(`/api/scans/${encodeURIComponent(id)}`);
  document.querySelectorAll("#scans li").forEach(li => li.classList.toggle("on", li.dataset.id === id));
  render();
}

function render() {
  const r = current, v = $("#view");
  v.replaceChildren();
  const head = el("div", "head");
  head.append(el("h2", null, r.label), el("p", "muted",
    `${r.host.os || ""} · 수집 ${r.collected_at || "-"} · 판정 ${r.evaluated_at} · ${r.engine}`));
  const actions = el("div", "actions");
  const md = el("a", "btn", "보고서 (.md)");
  md.href = `/api/scans/${encodeURIComponent(r.id)}/report.md`;
  if (window.demoApi) md.onclick = async e => {
    e.preventDefault();
    const blob = new Blob([await api(md.getAttribute("href"))], { type: "text/markdown" });
    const a = el("a"); a.href = URL.createObjectURL(blob); a.download = `${r.id}.md`; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  const del = el("button", "btn ghost", "삭제");
  del.onclick = async () => {
    if (!confirm(`${r.label} 점검 결과를 삭제할까요?`)) return;
    await api(`/api/scans/${encodeURIComponent(r.id)}`, { method: "DELETE" });
    current = null; $("#view").replaceChildren(el("div", "empty", "삭제했습니다.")); loadScans();
  };
  actions.append(md, del);
  head.append(actions);
  v.append(head);
  if (r.image) v.append(imageBlock(r));

  const total = r.results.length;
  const tiles = el("div", "tiles");
  for (const k of ORDER) {
    const t = el("button", `tile ${k}${filter.status === k ? " on" : ""}`);
    t.append(el("strong", null, r.counts[k]), el("span", null, LABEL[k]));
    t.onclick = () => { filter.status = filter.status === k ? "all" : k; render(); };
    tiles.append(t);
  }
  v.append(tiles);
  const decided = r.counts.pass + r.counts.fail;
  const score = decided ? Math.round((r.counts.pass / decided) * 100) : 0;
  v.append(el("p", "muted", `판정된 ${decided}/${total}개 중 양호 ${score}% · 수동 확인 ${r.counts.manual}개는 아래에서 근거와 함께 판정을 기록하세요.`));

  const bar = el("div", "filters");
  const cat = el("select");
  for (const c of ["all", ...new Set(r.results.map(x => x.category))]) {
    const o = el("option", null, c === "all" ? "전체 분류" : c); o.value = c; cat.append(o);
  }
  cat.value = filter.category;
  cat.onchange = () => { filter.category = cat.value; renderItems(); };
  const q = el("input"); q.placeholder = "코드·항목명 검색"; q.value = filter.q;
  q.oninput = () => { filter.q = q.value.trim(); renderItems(); };
  bar.append(cat, q);
  v.append(bar, el("div", "items"));
  renderItems();
}

function imageBlock(r) {
  const i = r.image, box = el("section", "imgbox");
  box.append(el("h3", null, "컨테이너 이미지"));
  const dl = el("dl");
  const rows = [
    ["이미지", i.ref + (i.digest ? `  (${i.digest.slice(0, 19)}…)` : "")],
    ["플랫폼", `${i.os || "-"}/${i.architecture || "-"} · 레이어 ${i.layers ?? "-"}개 · 생성 ${i.created || "-"}`],
    ["실행", `사용자 ${i.user || "root(기본)"} · Entrypoint ${JSON.stringify(i.entrypoint || [])} · Cmd ${JSON.stringify(i.cmd || [])}`],
    ["EXPOSE", (i.exposed_ports || []).join(", ") || "-"],
  ];
  for (const [k, val] of rows) dl.append(el("dt", null, k), el("dd", null, val));
  box.append(dl, el("p", "muted small", "이미지를 실행하지 않고 레이어만 읽었습니다. 실행 상태는 이미지 설정에서 추정하며, 호스트에서 볼 항목은 '해당 없음'으로 표시합니다."));
  const t = el("table", "diff");
  const hr = el("tr");
  for (const h of ["코드", "이미지 추가 점검", "결과", "요약"]) hr.append(el("th", null, h));
  t.append(hr);
  for (const x of r.image_checks || []) {
    const tr = el("tr");
    tr.append(el("td", null, x.code), el("td", null, x.title));
    const st = el("td", "badge " + x.status, x.status_label);
    const sm = el("td", null, x.summary);
    if (x.evidence?.length) sm.title = x.evidence.join("\n");
    tr.append(st, sm);
    t.append(tr);
  }
  box.append(t);
  return box;
}

function renderItems() {
  const box = $(".items");
  box.replaceChildren();
  const rows = current.results
    .filter(x => filter.status === "all" || x.status === filter.status)
    .filter(x => filter.category === "all" || x.category === filter.category)
    .filter(x => !filter.q || (x.code + x.title).toLowerCase().includes(filter.q.toLowerCase()))
    .sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status) || a.code.localeCompare(b.code));
  if (!rows.length) box.append(el("div", "empty", "조건에 맞는 항목 없음"));
  for (const x of rows) box.append(itemNode(x));
}

function itemNode(x) {
  const n = $("#itemTpl").content.firstElementChild.cloneNode(true);
  $(".code", n).textContent = x.code;
  $(".sev", n).textContent = x.severity;
  $(".sev", n).classList.add("s" + x.severity);
  $(".title", n).textContent = x.title + (x.auto ? "" : "  · 수동");
  const badge = $(".badge", n);
  badge.textContent = x.status_label + (x.manual_note ? " ✎" : "");
  badge.classList.add(x.status);
  $(".summary", n).textContent = x.summary + (x.manual_note ? `\n기록된 판정 근거: ${x.manual_note} (${x.manual_by || ""}, 자동 판정: ${LABEL[x.auto_status] || "-"})` : "");
  const ev = $(".evidence", n);
  if (x.evidence?.length) ev.textContent = x.evidence.join("\n"); else ev.remove();
  $(".good", n).textContent = x.good || "가이드 원문 참조";
  $(".bad", n).textContent = x.bad || "가이드 원문 참조";
  $(".fix", n).textContent = x.remediation || "가이드 원문 참조";
  $(".page", n).textContent = `상세가이드 ${x.guide_page}쪽`;
  const form = $("form.judge", n);
  if (!["manual", "error"].includes(x.auto_status || x.status)) form.remove();
  else form.onsubmit = async e => {
    e.preventDefault();
    const f = new FormData(form);
    current = await api(`/api/scans/${encodeURIComponent(current.id)}/manual`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: x.code, status: f.get("status"), note: f.get("note"), by: "web" }),
    });
    render(); loadScansKeep();
  };
  return n;
}

async function loadScansKeep() { const id = current?.id; await loadScans(); if (id) document.querySelectorAll("#scans li").forEach(li => li.classList.toggle("on", li.dataset.id === id)); }

$("#file").onchange = async e => {
  const file = e.target.files[0];
  if (!file) return;
  const msg = $("#upmsg");
  msg.textContent = "판정 중…";
  try {
    const label = $("#label").value.trim();
    const r = await api("/api/scans" + (label ? `?label=${encodeURIComponent(label)}` : ""), {
      method: "POST", headers: { "Content-Type": "application/json" }, body: await file.text(),
    });
    msg.textContent = `완료: 취약 ${r.counts.fail} · 수동 확인 ${r.counts.manual}`;
    loadScans(r.id);
  } catch (err) { msg.textContent = "실패: " + err.message; }
  e.target.value = "";
};

$("#imgForm").onsubmit = async e => {
  e.preventDefault();
  const msg = $("#imgMsg"), btn = $("#imgBtn");
  msg.textContent = "레지스트리에서 받는 중… (이미지 크기에 따라 수십 초)";
  btn.disabled = true;
  try {
    const r = await api("/api/images", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ref: $("#imgRef").value.trim(), platform: $("#imgPlatform").value }),
    });
    msg.textContent = `완료: 취약 ${r.counts.fail} · 수동 확인 ${r.counts.manual}`;
    loadScans(r.id);
  } catch (err) { msg.textContent = "실패: " + err.message; }
  btn.disabled = false;
};

$("#diffBtn").onclick = async () => {
  const d = await api(`/api/diff?old=${encodeURIComponent($("#diffOld").value)}&new=${encodeURIComponent($("#diffNew").value)}`);
  const v = $("#view");
  v.replaceChildren(el("h2", null, "조치 전후 비교"),
    el("p", "muted", `${d.old} → ${d.new} · 취약 ${d.old_counts.fail} → ${d.new_counts.fail}`));
  const t = el("table", "diff");
  const hr = el("tr");
  for (const h of ["코드", "중요도", "항목", "이전", "이후", ""]) hr.append(el("th", null, h));
  t.append(hr);
  for (const c of d.changes) {
    const tr = el("tr", c.fixed ? "fixed" : c.regressed ? "regressed" : "");
    for (const s of [c.code, c.severity, c.title, c.before, c.after, c.fixed ? "조치됨" : c.regressed ? "악화" : ""]) tr.append(el("td", null, s));
    t.append(tr);
  }
  v.append(d.changes.length ? t : el("div", "empty", "달라진 항목 없음"));
};

loadScans().catch(e => $("#view").replaceChildren(el("div", "empty", (window.KISA_DEMO ? "데모 시작 실패: " : "서버 연결 실패: ") + e.message)));
