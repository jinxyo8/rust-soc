// Case workflow (ADR 0043): response plans and tasks, observables, TLP/PAP,
// response-time metrics and the Markdown report.
const TASK_STATUS = [
  ["todo", "To do / 待辦"],
  ["in_progress", "In progress / 進行中"],
  ["done", "Done / 完成"],
  ["skipped", "Skipped / 略過"],
];
const TLP_LEVELS = ["clear", "green", "amber", "amber+strict", "red"];
const PAP_LEVELS = ["clear", "green", "amber", "red"];
const TLP_CLASS = { clear: "neutral", green: "ok", amber: "warn", "amber+strict": "warn", red: "err" };
let caseTemplateList = null;

function tlpTag(kind, level) {
  return h("span", { class: "tag " + (TLP_CLASS[level] || "neutral"), title: kind === "TLP" ? "Traffic Light Protocol" : "Permissible Actions Protocol" }, null, `${kind}:${String(level || "amber").toUpperCase()}`);
}

function durationText(secs) {
  if (secs === null || secs === undefined) return "—";
  if (secs < 3600) return `${Math.round(secs / 60)} min`;
  if (secs < 86400) return `${(secs / 3600).toFixed(1)} h`;
  return `${(secs / 86400).toFixed(1)} d`;
}

async function loadCaseMetrics() {
  const box = $("cmetrics");
  if (!box) return;
  try {
    const m = await api("GET", "/cases/metrics?days=30");
    box.replaceChildren();
    const t = m.total;
    h("span", { class: "muted" }, box, "Last 30 days: / 近 30 天：");
    h("span", { class: "tag neutral" }, box, `${t.opened} opened / ${t.opened} 件新增`);
    h("span", { class: "tag neutral" }, box, `${t.closed} closed / ${t.closed} 件結案`);
    h("span", { class: "tag neutral", title: "Median time to acknowledge / 確認時間中位數" }, box, `ack ${durationText(t.time_to_acknowledge.median_secs)} / 確認 ${durationText(t.time_to_acknowledge.median_secs)}`);
    h("span", { class: "tag neutral", title: "Median time to close / 結案時間中位數" }, box, `close ${durationText(t.time_to_close.median_secs)} / 結案 ${durationText(t.time_to_close.median_secs)}`);
    for (const s of ["critical", "high", "medium", "low", "info"]) {
      const x = m.by_severity[s];
      if (!x) continue;
      const tag = h("span", { class: "tag neutral" }, box);
      tag.append(sev(s), ` ${x.opened} · ${durationText(x.time_to_close.median_secs)}`);
    }
    if (m.tasks_open) h("span", { class: "tag warn" }, box, `${m.tasks_open} open tasks / ${m.tasks_open} 項未完成任務`);
    box.hidden = false;
  } catch (_) { box.hidden = true; }
}

async function downloadCaseReport(c) {
  try {
    const r = await fetch("/api/v1/cases/" + encodeURIComponent(c.id) + "/report", { credentials: "same-origin", headers: { "X-SOC-Request": "1" } });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
    downloadBlob(`case-${c.id}.md`, "text/markdown;charset=utf-8", await r.text());
  } catch (e) { $("cerror").textContent = e.message; }
}

function caseTasksCard(box, c) {
  const card = h("div", { class: "subcard" }, box);
  const head = h("div", { class: "subcard-head" }, card);
  const done = (c.tasks || []).filter((t) => t.status === "done" || t.status === "skipped").length;
  h("strong", {}, head, `Tasks / 任務 (${done}/${(c.tasks || []).length})`);
  if (c.template) h("span", { class: "tag accent" }, head, "Plan / 回應計畫: " + c.template);
  const ul = h("ul", { class: "slist" }, card);
  for (const t of c.tasks || []) {
    const li = h("li", {}, ul);
    const left = h("div", { style: "min-width:0; flex:1" }, li);
    h("div", { style: t.status === "done" || t.status === "skipped" ? "text-decoration:line-through" : "" }, left, `${t.id}. ${t.title}`);
    const meta = [];
    if (t.owner) meta.push(I18N.join(": ", "owner / 負責人", t.owner));
    if (t.done_at) meta.push(`${t.done_by} · ${when(t.done_at)}`);
    if (meta.length) h("div", { class: "muted" }, left, meta.join(" · "));
    const right = h("span", { style: "display:inline-flex; gap:4px; align-items:center; flex-shrink:0" }, li);
    if (canWrite()) {
      const sel = h("select", { "aria-label": "Task status / 任務狀態" }, right);
      for (const [v, label] of TASK_STATUS) h("option", { value: v }, sel, label);
      sel.value = t.status;
      sel.onchange = () => changeCase(c.id, "/tasks/" + t.id, "PATCH", { status: sel.value });
      if (t.owner !== principal.username) right.append(btn("Mine / 我負責", () => changeCase(c.id, "/tasks/" + t.id, "PATCH", { owner: principal.username }), "secondary xs"));
    } else {
      h("span", { class: "tag neutral" }, right, (TASK_STATUS.find((x) => x[0] === t.status) || [t.status, t.status])[1]);
    }
  }
  if (!(c.tasks || []).length) h("li", { class: "muted" }, ul, "No tasks yet / 尚無任務");
  if (!canWrite()) return;
  const row = h("div", { class: "row" }, card);
  const inp = h("input", { placeholder: "New task / 新任務", "aria-label": "New task / 新任務", style: "flex:1" }, row);
  row.append(btn("Add / 新增", () => inp.value.trim() && changeCase(c.id, "/tasks", "POST", { title: inp.value.trim() }), "secondary sm"));
  const plans = (caseTemplateList || []).filter((p) => !(c.tasks || []).some((t) => t.template === p.name));
  if (plans.length) {
    const sel = h("select", { "aria-label": "Response plan / 回應計畫" }, row);
    h("option", { value: "" }, sel, "Apply plan… / 套用計畫…");
    for (const p of plans) h("option", { value: p.name }, sel, p.name);
    sel.onchange = () => sel.value && changeCase(c.id, "/template", "POST", { name: sel.value });
  }
}

async function caseObservablesCard(box, c) {
  const card = h("div", { class: "subcard" }, box);
  const head = h("div", { class: "subcard-head" }, card);
  h("strong", {}, head, "Observables / 可觀察指標");
  const body = h("div", { class: "muted" }, card, "Loading… / 載入中…");
  let list;
  try { list = await api("GET", "/cases/" + encodeURIComponent(c.id) + "/observables"); } catch (e) { body.textContent = e.message; return; }
  body.replaceChildren();
  body.className = "";
  if (!list.length) { body.className = "muted"; body.textContent = "None found in the alert rows / 告警資料中未找到"; return; }
  const table = h("table", {}, body);
  const tb = tableHead(table, ["Kind / 類型", "Value / 值", "Intel / 情資", "Other cases / 其他案件"]);
  for (const o of list) {
    const tr = h("tr", {}, tb);
    h("td", {}, tr, o.kind);
    h("td", { style: "word-break:break-all" }, tr).append(o.kind === "host" || o.kind === "user" || o.kind === "ip" ? renderEntityChip(o.kind + ":" + o.value) : o.value);
    const ti = h("td", {}, tr);
    for (const hit of o.intel) h("span", { class: "tag err", title: hit.note || "" }, ti, hit.feed);
    for (const t of o.tags || []) h("span", { class: "tag" }, ti, t);
    if (!o.intel.length && !(o.tags || []).length) ti.textContent = "—";
    const oc = h("td", {}, tr);
    for (const id of o.other_cases.slice(0, 3)) {
      const a = h("a", { style: "margin-right:6px" }, oc, id.slice(0, 8));
      a.onclick = () => showCase(id);
    }
    if (o.other_cases.length > 3) h("span", { class: "muted" }, oc, `+${o.other_cases.length - 3}`);
    if (!o.other_cases.length) oc.textContent = "—";
  }
}

function caseWorkflow(box, c) {
  if (caseTemplateList === null) {
    caseTemplateList = [];
    api("GET", "/case-templates").then((t) => { caseTemplateList = t; }).catch(() => {});
  }
  caseTasksCard(box, c);
  caseObservablesCard(box, c);
}
