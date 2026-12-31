// ---- On-demand checks / 按需檢查 (ADR 0048) ----
// Everything here reads local state. Only "Start" in the run dialog and "Test connection" make the server contact a
// provider. / 此頁一律讀取本機狀態；只有執行對話框的「開始」與「測試連線」會讓伺服器連線服務商。
let checksTab = "overview", checksSel = null, checksOverview = null, checksConnectors = [], checksAll = { checks: [], refused: [] }, checksSeq = 0, checksTimer = null;
let checksLimit = 200;
const CHECK_TABS = ["overview", "changes", "findings", "assets", "list", "integrations"];

// Shared with the run report, so both say the same. / 與執行報告共用，兩者用語一致。
const { titles: CHECK_TITLES, reasons: CHECK_REASONS, errors: CHECK_ERRORS, causes: CHECK_CAUSES, stages: CHECK_STAGES, notes: CHECK_NOTES, facts: CHECK_FACTS, closed: CHECK_CLOSED } = CHECK_LABELS;
// What went wrong, as exactly as the source told. / 發生的問題，依來源所能說明的最精確程度。
const checkProblem = (e) => CHECK_CAUSES[e.cause] || CHECK_ERRORS[e.kind] || e.kind;
const CHECK_STAGE_STATES = { ok: ["OK / 正常", "ok"], failed: ["Failed / 失敗", "err"], not_tested: ["Not tested / 未測試", "neutral"] };
// What a check from a file does with its findings. / 來自檔案的檢查如何處理發現。
const CHECK_MODES = {
  test: ["Test / 測試", "accent"],
  live: ["Live / 正式", "ok"],
  off: ["Off / 停用", "neutral"],
};
// Reasons a finding about a whole scope counts instances under, and the coverage state those have. / 針對整個範圍的發現所列的原因，以及對應主機的覆蓋狀態。
const CHECK_REASON_BUCKETS = {
  likely_match: "likely", hint_only: "unresolved", several_agents: "unresolved", agent_id_reused: "unresolved", identity_disagrees: "unresolved", identity_ambiguous: "unresolved",
  mapping_unproven: "unknown", too_many_unmapped: "unknown",
  heartbeat_missing: "installed_unknown", heartbeat_in_future: "installed_unknown", agent_state_unknown: "installed_unknown",
};
const CHECK_BUCKETS = {
  healthy: ["Healthy / 健康", "ok"],
  offline: ["Agent offline / 代理離線", "warn"],
  installed_unknown: ["Installed, state unknown / 已安裝，狀態未知", "warn"],
  missing: ["No agent / 無代理", "err"],
  likely: ["Likely match / 可能相符", "accent"],
  unresolved: ["Identity unresolved / 身分未確認", "accent"],
  unknown: ["Not provable / 無法證明", "accent"],
  undetermined: ["Scope unclear / 範圍不明", "accent"],
  excluded: ["Not in scope / 不在範圍", "neutral"],
};
const CHECK_OUTCOMES = {
  pass: ["Pass / 通過", "ok"],
  fail: ["Fail / 未通過", "err"],
  unknown: ["Unknown / 未知", "accent"],
  not_applicable: ["Not applicable / 不適用", "neutral"],
};
const CHECK_STATES = {
  open: ["Open / 未解決", "err"],
  resolved: ["Resolved / 已解決", "ok"],
  retired: ["Retired / 已除役", "neutral"],
};
const CHECK_RUNS = {
  running: ["Running / 執行中", "accent"],
  complete: ["Complete / 完整", "ok"],
  partial: ["Partial / 部分完成", "warn"],
  failed: ["Failed / 失敗", "err"],
  canceled: ["Canceled / 已取消", "neutral"],
  incomplete: ["Incomplete / 不完整", "warn"],
  never_run: ["Never run / 從未執行", "neutral"],
  never_read: ["Never read / 從未讀取", "neutral"],
  stale: ["Stale / 已過期", "warn"],
};
// What ties an agent to an instance, and why an analyst's word about it ended. / 代理與主機之間的關聯依據，以及分析師確認失效的原因。
const CHECK_MATCHED = {
  cloud_id: "cloud id / 雲端 ID",
  confirmed: "confirmed by an analyst / 分析師確認",
  mac: "same network card / 相同網路卡",
  address: "same address / 相同位址",
  hostname: "same name / 相同名稱",
};
const CHECK_ENDED = {
  expired: "It expired / 已到期",
  changed: "The agent or the instance changed / 代理或主機已變更",
  agent_gives_id: "The agent reports a cloud id now, which decides / 代理現在會回報雲端 ID，以此為準",
  withdrawn: "Withdrawn / 已撤回",
};

const isCheckAlert = (i) => Boolean(i && i.alert && typeof i.alert.rule_id === "string" && i.alert.rule_id.startsWith("check:"));
// The finding a check's alert is about: its first row names it. / 檢查告警的第一列記錄對應的發現。
function checkFindingId(a) {
  const r = (a.rows || []).find((x) => x[0] === "finding");
  return r ? String(r[1]) : null;
}
const checkTag = (map, key) => h("span", { class: "tag " + (map[key] || [key, "neutral"])[1] }, null, (map[key] || [key])[0]);
const checkReason = (code) => CHECK_REASONS[code] || code;
// A check from a content pack brings its own title, shown as it was written. / 內容包中的檢查自帶標題，依原文顯示。
const checkTitle = (id, title) => I18N.join(" · ", id, CHECK_TITLES[id] || title || (checksAll.checks.find((c) => c.id === id) || {}).title || "");
// A long value (a scope id) and a label go into two nodes: in one, the splitter would not find the Chinese part.
// 較長的值（範圍 ID）與標籤分成兩個節點；放在同一節點時，拆分器會找不到中文部分。
function checkNamed(parent, value, label) {
  h("span", {}, parent, value + " · ");
  h("span", {}, parent, label);
}
const checkOwner = (o) => (o ? o.name : "—");

function checksShowTab() {
  for (const b of document.querySelectorAll("#checkstabs button")) b.classList.toggle("on", b.dataset.tab === checksTab);
  for (const t of CHECK_TABS) show("checks" + t, t === checksTab);
}

// The assets in one coverage state, of one scope or all. / 指定覆蓋狀態的資產，可限定單一範圍。
function showAssets(coverage, scope) {
  $("casscov").value = coverage;
  assetScopes(scope);
  openChecks("assets");
}

// The filter lists the configured cloud scopes and the one picked. / 篩選器列出已設定的雲端範圍與目前所選的範圍。
function assetScopes(picked) {
  const sel = $("cassscope"), known = checksConnectors.flatMap((c) => c.scopes).filter((s) => s.kind === "cloud").map((s) => s.id);
  sel.replaceChildren();
  h("option", { value: "" }, sel, "All scopes / 所有範圍");
  for (const id of new Set([...known, picked].filter(Boolean))) h("option", { value: id }, sel, id);
  sel.value = picked;
}

function openChecks(tab, id) {
  navigate("checksview", tab + (id ? "/" + id : ""));
}

// Shows the page's button only on servers with [checks] on. / 僅在啟用 [checks] 的伺服器上顯示此頁。
async function probeChecks() {
  try {
    const c = await api("GET", "/connectors");
    checksConnectors = c.connectors;
    show("navchecks", c.enabled);
    show("checkschangestab", c.compare_readings);
  } catch (_) { show("navchecks", false); }
}

async function loadChecks(subId) {
  const cut = String(subId || "").indexOf("/");
  const tab = cut > 0 ? subId.slice(0, cut) : subId || checksTab;
  if (CHECK_TABS.includes(tab)) checksTab = tab;
  checksSel = cut > 0 ? subId.slice(cut + 1) : null;
  setHash("checksview", checksTab + (checksSel ? "/" + checksSel : ""));
  checksShowTab();
  const seq = ++checksSeq;
  $("checkserror").textContent = "";
  try {
    const [o, c, all] = await Promise.all([api("GET", "/checks/overview"), api("GET", "/connectors"), api("GET", "/checks")]);
    if (seq !== checksSeq) return;
    checksOverview = o;
    checksConnectors = c.connectors;
    checksAll = all;
    // The filter lists the built-in checks; add those from files. / 篩選器只列出內建檢查，在此加入來自檔案的檢查。
    for (const { id } of all.checks) if (![...$("cfcheck").options].some((x) => x.value === id)) h("option", {}, $("cfcheck"), id);
    renderChecksHead();
    if (checksTab === "overview") await renderChecksOverview(seq);
    if (checksTab === "changes") await renderChanges(seq);
    if (checksTab === "findings") await loadFindings(seq);
    if (checksTab === "assets") await loadAssets(seq);
    if (checksTab === "list") renderCheckList();
    if (checksTab === "integrations") renderIntegrations();
  } catch (e) {
    if (!(e instanceof AuthError) && seq === checksSeq) $("checkserror").textContent = e.message;
  }
}

function renderChecksHead() {
  const o = checksOverview, box = $("checksstate");
  box.replaceChildren(checkTag(CHECK_RUNS, o.state));
  const last = o.last_run;
  if (last) h("span", { class: "muted", title: when(last.started_at) }, box, `Last run ${relTime(last.started_at)} by ${last.operator} / 上次執行 ${relTime(last.started_at)}，${last.operator}`);
  show("checkssynthetic", o.synthetic);
  clearTimeout(checksTimer);
  if (last && last.status === "running") {
    checksTimer = setTimeout(() => { if (currentView === "checksview") loadChecks(checksTab + (checksSel ? "/" + checksSel : "")); }, 2000);
  }
}

function statBox(parent, value, label, onPick) {
  const b = h(onPick ? "button" : "div", { class: "check-stat", type: onPick ? "button" : null }, parent);
  h("strong", {}, b, String(value));
  h("span", {}, b, label);
  if (onPick) b.onclick = onPick;
  return b;
}

// The headline. A share is shown only when every eligible instance is settled: "0%" must mean that none has an agent,
// never that nothing could be matched. / 標題數字：只有在每台適用主機都有定論時才顯示百分比；「0%」必須代表都沒有代理，而不是無法比對。
function checksShare(line, o) {
  const t = o.totals, open = t.counts.likely + t.counts.unresolved + t.counts.unknown, n = t.eligible, v = t.verified;
  if (!o.coverage.length) { h("span", {}, line, "The inventories were not compared yet. / 尚未比對清單。"); return; }
  const old = o.coverage.filter((c) => c.stale).map((c) => c.observed_at).sort()[0];
  if (old) checkNamed(h("span", { class: "check-old" }, line), when(old), "Old result: run again for a current answer / 舊結果，請重新執行以取得目前狀態");
  if (t.percent !== null) h("strong", {}, line, t.percent + "%");
  if (!n) h("span", {}, line, "No instance is known to be eligible. / 沒有已知適用的主機。");
  else if (open && !v) h("span", {}, line, `Coverage cannot be shown: for ${open} of ${n} eligible instances it is not known whether they have an agent. / 無法顯示覆蓋率：${n} 台適用主機中有 ${open} 台無法確認是否有代理。`);
  else if (open) h("span", {}, line, `At least ${v} of ${n} eligible instances have a verified agent; ${open} could not be settled / ${n} 台適用主機中至少 ${v} 台確認有代理，${open} 台沒有定論`);
  else h("span", {}, line, `${v} of ${n} eligible instances have a verified agent / ${n} 台適用主機中有 ${v} 台確認有代理`);
}

async function renderChecksOverview(seq) {
  const o = checksOverview, box = $("checksoverview");
  const runs = await api("GET", "/runs?limit=10");
  if (seq !== checksSeq) return;
  box.replaceChildren();
  const active = runs.find((r) => r.status === "running");
  if (active) runProgress(h("div", { class: "subcard" }, box), active);

  if (o.state === "never_run") {
    h("p", {}, box, "Nothing was read yet. Run a check to see which running Linux instances have a HIDS agent. / 尚未讀取任何資料。執行檢查即可得知哪些執行中的 Linux 主機有 HIDS 代理。");
  } else {
    const t = o.totals, c = t.counts;
    h("h3", {}, box, "HIDS coverage / HIDS 覆蓋");
    checksShare(h("p", { class: "check-share" }, box), o);
    const extra = [];
    if (c.undetermined) extra.push(`For ${c.undetermined} of ${c.total} instances it is not known whether they need an agent. / ${c.total} 台主機中有 ${c.undetermined} 台無法得知是否需要代理。`);
    if (c.likely) extra.push(`${c.likely} more likely have one: network card and private address agree, which is not proof. / 另有 ${c.likely} 台可能有代理：網路卡與私有位址相符，但不構成證明。`);
    if (c.confirmed) extra.push(`${c.confirmed} of the verified ones rest on an analyst's word. / 已確認的主機中有 ${c.confirmed} 台以分析師的確認為依據。`);
    for (const x of extra) h("p", { class: "muted" }, box, x);
    if (t.percent === null && t.withheld.length) {
      const w = h("div", { class: "banner warn" }, box);
      h("div", {}, w, "No percentage, because: / 不顯示百分比，原因：");
      for (const x of t.withheld) checkNamed(h("div", {}, w), x.scope, CHECK_NOTES[x.code]);
    }
    const stats = h("div", { class: "check-stats" }, box);
    for (const k of ["healthy", "offline", "installed_unknown", "missing", "likely", "unresolved", "unknown", "undetermined", "excluded"]) {
      if (c[k] || ["healthy", "offline", "missing", "unresolved"].includes(k)) {
        statBox(stats, c[k], CHECK_BUCKETS[k][0], () => showAssets(k, ""));
      }
    }
    h("p", { class: "muted" }, box, "Eligible: running Linux past its grace time. Not in scope and scope unclear are counted apart. / 適用：已過寬限期且執行中的 Linux。「不在範圍」與「範圍不明」另外計數。");
    const open = Object.entries(o.open);
    h("h3", {}, box, "Open findings / 未解決的發現");
    if (!open.length) h("p", { class: "muted" }, box, "None. / 無。");
    const fs = h("div", { class: "check-stats" }, box);
    for (const [k, n] of open) statBox(fs, n, checkTitle(k), () => { $("cfcheck").value = k; $("cfstate").value = "open"; openChecks("findings"); });
    const trial = Object.values(o.open_test).reduce((n, x) => n + x, 0);
    if (trial) h("p", { class: "muted" }, box, `${trial} more from checks in test mode, which raise no alerts. / 另有 ${trial} 項來自測試模式的檢查，不會產生告警。`);
    if (o.open_unconfirmed) h("p", { class: "muted" }, box, `${o.open_unconfirmed} of them could not be confirmed by the latest run. / 其中 ${o.open_unconfirmed} 項未能由最近一次執行確認。`);
  }

  h("h3", {}, box, "Sources / 來源");
  const wrap = h("div", { class: "table-wrap" }, box);
  const tb = tableHead(h("table", {}, wrap), ["Scope / 範圍", "State / 狀態", "Last complete / 上次完整讀取", "Records / 筆數", "Problem / 問題"]);
  for (const s of o.scopes) {
    const tr = h("tr", {}, tb);
    h("td", {}, tr, s.scope);
    h("td", {}, tr).append(s.enabled ? checkTag(CHECK_RUNS, s.state) : h("span", { class: "tag neutral" }, null, "Off / 已停用"));
    h("td", { title: s.last_complete ? when(s.last_complete.observed_at) : null }, tr, s.last_complete ? relTime(s.last_complete.observed_at) : "—");
    h("td", {}, tr, s.last_complete ? String(s.last_complete.records) : "—");
    const e = s.last_attempt && s.last_attempt.error;
    h("td", { title: e ? e.detail : null }, tr, e ? checkProblem(e) : "");
  }
  h("h3", {}, box, "Recent runs / 最近的執行");
  if (!runs.length) h("p", { class: "muted" }, box, "None. / 無。");
  else {
    const rt = tableHead(h("table", {}, h("div", { class: "table-wrap" }, box)), ["Started / 開始", "By / 執行者", "Result / 結果", "Requests / 請求", "Changes / 變更"]);
    for (const r of runs) {
      const tr = makePickRow(rt, false, () => showRun(r.id));
      h("td", {}, tr, when(r.started_at));
      h("td", {}, tr, r.operator);
      h("td", {}, tr).append(checkTag(CHECK_RUNS, r.status));
      h("td", {}, tr, String(r.scopes.reduce((n, s) => n + s.requests, 0)));
      h("td", {}, tr, runChanges(r));
    }
  }
}

function runChanges(r) {
  const c = r.changes, n = c.opened + c.reopened;
  if (!n && !c.resolved && !c.retired) return "—";
  return `${n} opened, ${c.resolved} resolved, ${c.retired} retired / ${n} 項新增、${c.resolved} 項解決、${c.retired} 項除役`;
}

function runProgress(box, r) {
  const row = h("div", { class: "row", style: "margin-top:0" }, box);
  row.append(checkTag(CHECK_RUNS, r.status));
  h("span", {}, row, `Reading ${r.scopes.length} scope(s), started ${relTime(r.started_at)} / 正在讀取 ${r.scopes.length} 個範圍，${relTime(r.started_at)}開始`);
  if (canWrite()) {
    row.append(btn("Cancel run / 取消執行", async (e) => {
      e.currentTarget.disabled = true;
      try { await api("POST", "/runs/" + encodeURIComponent(r.id) + "/cancel"); } catch (err) { toast(err.message, "err"); }
      loadChecks("overview");
    }, "secondary sm"));
  }
}

async function showRun(id) {
  let r;
  try { r = await api("GET", "/runs/" + encodeURIComponent(id)); } catch (e) { toast(e.message, "err"); return; }
  openModal("Run / 執行", (body) => {
    kv(body, [
      ["Result / 結果", checkTag(CHECK_RUNS, r.status)],
      ["By / 執行者", r.operator],
      ...(r.credentials_for ? [["Keys for this run only / 僅用於本次執行的金鑰", r.credentials_for.join(", ")]] : []),
      ["Started / 開始", when(r.started_at)],
      ["Finished / 結束", r.finished_at ? when(r.finished_at) : "—"],
      ["Changes / 變更", runChanges(r)],
      ["Id / 編號", r.id],
    ]);
    const t = tableHead(h("table", {}, h("div", { class: "table-wrap" }, body)), ["Scope / 範圍", "Result / 結果", "Requests / 請求", "Retries / 重試", "Records / 筆數", "Problem / 問題"]);
    for (const s of r.scopes) {
      const tr = h("tr", {}, t);
      h("td", {}, tr, s.scope);
      h("td", {}, tr).append(checkTag(CHECK_RUNS, s.status));
      for (const n of [s.requests, s.retries, s.records]) h("td", {}, tr, String(n));
      h("td", { title: s.error ? s.error.detail : null }, tr, s.error ? checkProblem(s.error) : "");
    }
    if (r.outcomes.length) {
      const c = tableHead(h("table", {}, h("div", { class: "table-wrap" }, body)), ["Check / 檢查", "Pass / 通過", "Fail / 未通過", "Unknown / 未知", "Not applicable / 不適用"]);
      for (const x of r.outcomes) {
        const tr = h("tr", {}, c);
        h("td", { title: CHECK_TITLES[x.check] }, tr, `${x.check} v${x.version}`);
        for (const n of [x.pass, x.fail, x.unknown, x.not_applicable]) h("td", {}, tr, String(n));
      }
    }
    if (r.report) h("div", { class: "row" }, body).append(btn("Download report / 下載報告", async () => {
      const g = await fetch("/api/v1/runs/" + encodeURIComponent(r.id) + "/report", { credentials: "same-origin", headers: { "X-SOC-Request": "1" } });
      if (!g.ok) { toast((await g.json().catch(() => ({}))).error || g.statusText, "err"); return; }
      downloadBlob("rust-soc-run-" + r.id + ".html", "text/html", await g.text());
    }, "secondary sm"));
  }, true);
}

const CREDENTIAL_NAMES = {
  access_key_id: "Access key ID / 存取金鑰 ID",
  secret_access_key: "Secret access key / 私密存取金鑰",
  session_token: "Session token, if there is one / 工作階段權杖（如有）",
  access_token: "Access token / 存取權杖",
};

// Credentials for the run about to start, per connector that takes some. / 為即將開始的執行輸入憑證，僅列出可接受憑證的連接器。
function runKeys(body, chosen) {
  const parts = [];
  for (const c of checksConnectors) {
    if (!c.enabled || !c.credential_fields.length) continue;
    const box = h("details", { class: "subcard", open: !c.has_credentials }, body);
    checkNamed(h("summary", {}, box), c.id, "Keys for this run only / 僅用於本次執行的金鑰");
    h("p", { class: "muted" }, box, c.has_credentials
      ? "Leave empty to use the stored ones. Keys typed here stay in memory until the run ends and are never saved. / 留空則使用已儲存的金鑰。在此輸入的金鑰只在執行結束前保留於記憶體中，絕不儲存。"
      : "None are stored, so this run needs them. Keys typed here stay in memory until the run ends and are never saved. / 尚未儲存金鑰，因此本次執行需要輸入。在此輸入的金鑰只在執行結束前保留於記憶體中，絕不儲存。");
    const inputs = c.credential_fields.map((f) => {
      const l = h("label", { class: "f" }, box, CREDENTIAL_NAMES[f.name]);
      return [f.name, h("input", { type: "password", autocomplete: "off", spellcheck: "false" }, l)];
    });
    parts.push({ c, box, inputs });
  }
  const used = ({ c }) => c.scopes.some((s) => chosen.has(s.id));
  return {
    show() { for (const p of parts) p.box.hidden = !used(p); },
    // Only what was typed; the server says what is missing. / 只送出已輸入的內容，缺少的欄位由伺服器說明。
    given() {
      const out = {};
      for (const p of parts.filter(used)) {
        const v = p.inputs.map(([k, i]) => [k, i.value.trim()]).filter(([, x]) => x);
        if (v.length) out[p.c.id] = Object.fromEntries(v);
      }
      return out;
    },
  };
}

// Pick scopes, see exactly what would be read, then start. / 選擇範圍、查看將讀取的內容，再開始。
function openRunDialog() {
  openModal("Run checks / 執行檢查", (body, close) => {
    const scopes = checksConnectors.filter((c) => c.enabled).flatMap((c) => c.scopes);
    if (!scopes.length) { h("p", {}, body, "No connector is switched on. / 沒有啟用的連接器。"); return; }
    const chosen = new Set(scopes.map((s) => s.id));
    const list = h("div", { class: "check-scopes" }, body);
    const plan = h("div", {}, body);
    const keys = runKeys(body, chosen);
    const msg = h("div", { class: "err", role: "alert" }, body);
    const row = h("div", { class: "row" }, body);
    const go = btn("Start / 開始", async () => {
      go.disabled = true;
      try { await api("POST", "/runs", { scopes: [...chosen], credentials: keys.given() }); close(); openChecks("overview"); } catch (e) { msg.textContent = e.message; go.disabled = false; }
    });
    row.append(go, btn("Close / 關閉", close, "secondary"));
    let seq = 0;
    const preview = async () => {
      const mine = ++seq;
      keys.show();
      msg.textContent = "";
      go.disabled = true;
      plan.replaceChildren();
      if (!chosen.size) return;
      let p;
      try { p = await api("POST", "/runs/preview", { scopes: [...chosen] }); } catch (e) { if (mine === seq) msg.textContent = e.message; return; }
      if (mine !== seq) return;
      go.disabled = false;
      const b = p.budget;
      kv(plan, [
        ["Checks / 檢查", p.checks.map((c) => c.id).join(", ") || "—"],
        ["At most / 上限", `${b.max_requests} requests, ${b.run_timeout_secs} s, ${b.concurrent_requests_per_connector} at a time per connector / ${b.max_requests} 次請求、${b.run_timeout_secs} 秒，每個連接器同時 ${b.concurrent_requests_per_connector} 次`],
      ]);
      for (const n of p.notes) checkNamed(h("div", { class: "banner " + (n.code === "baseline" ? "" : "warn") }, plan), n.scope, CHECK_NOTES[n.code]);
      const t = tableHead(h("table", {}, h("div", { class: "table-wrap" }, plan)), ["Account or project / 帳號或專案", "Region or group / 區域或群組", "Operations / 操作", "Fields kept / 保留欄位"]);
      for (const s of p.scopes) {
        const tr = h("tr", {}, t);
        for (const v of [s.account, s.location, s.operations.join(", "), s.fields.join(", ")]) h("td", { style: "white-space:normal" }, tr, v);
      }
    };
    for (const s of scopes) {
      const l = h("label", {}, list);
      const c = h("input", { type: "checkbox" }, l);
      c.checked = true;
      c.onchange = () => { if (c.checked) chosen.add(s.id); else chosen.delete(s.id); preview(); };
      h("span", {}, l, " " + s.id);
      if (s.synthetic) h("span", { class: "tag neutral" }, l, "Made up / 虛構");
    }
    preview();
  }, true);
}

async function loadFindings(seq) {
  const q = new URLSearchParams({ limit: String(checksLimit) });
  for (const [k, id] of [["state", "cfstate"], ["check", "cfcheck"], ["q", "cfsearch"]]) if ($(id).value.trim()) q.set(k, $(id).value.trim());
  const { data, total } = await apiPage("GET", "/findings?" + q);
  if (seq !== checksSeq) return;
  truncBanner("cftrunc", data.length, total, checksLimit, ["findings", "發現"], (n) => { checksLimit = n; loadChecks("findings"); });
  const tb = tableHead($("cflist"), ["Severity / 嚴重性", "Finding / 發現", "Asset or scope / 資產或範圍", "State / 狀態", "Latest result / 最近結果", "Owner / 負責單位", "Case / 案件"]);
  if (!data.length) h("td", { colspan: 7, class: "muted" }, h("tr", {}, tb), "No findings. / 沒有發現。");
  for (const f of data) {
    const tr = makePickRow(tb, f.id === checksSel, () => openChecks("findings", f.id));
    h("td", {}, tr).append(sev(f.severity));
    h("td", {}, tr, checkTitle(f.check, f.title));
    h("td", { title: f.asset_id || f.scope }, tr, f.asset_name || f.asset_id || f.scope);
    const st = h("td", {}, tr);
    st.append(checkTag(CHECK_STATES, f.state));
    if (f.test) st.append(" ", checkTag(CHECK_MODES, "test"));
    const l = h("td", {}, tr);
    l.append(checkTag(CHECK_OUTCOMES, f.latest_outcome));
    if (f.stale) l.append(" ", checkTag(CHECK_RUNS, "stale"));
    h("td", {}, tr, checkOwner(f.owner));
    h("td", {}, tr, f.case ? (f.case.closed ? "Closed / 已結案" : "Open / 進行中") : "—");
  }
  if (checksSel) await showFinding(checksSel, seq);
  else $("cfdetail").replaceChildren(h("span", { class: "muted" }, null, "Pick a finding / 選擇一項發現"));
}

function evidenceBlock(box, title, e) {
  const d = h("details", { class: "subcard", open: title.open }, box);
  h("summary", {}, d, title.text);
  const row = h("div", { class: "row", style: "margin:6px 0" }, d);
  row.append(checkTag(CHECK_OUTCOMES, e.outcome));
  h("span", {}, row, checkReason(e.reason));
  kv(d, [
    ["Checked / 檢查時間", when(e.at)],
    ["Check version / 檢查版本", String(e.check_version)],
    ...e.sources.map((s) => ["Read / 讀取", s.scope + " · " + when(s.observed_at)]),
    ...e.facts.map((f) => [CHECK_FACTS[f.name] || checkReason(f.name), /^\d{4}-\d\d-\d\dT/.test(f.value) ? when(f.value) : f.value]),
    ["Run / 執行", e.run_id],
  ]);
}

async function showFinding(id, seq) {
  const f = await api("GET", "/findings/" + encodeURIComponent(id));
  if (seq !== undefined && seq !== checksSeq) return;
  const box = $("cfdetail");
  box.replaceChildren();
  const top = h("div", { class: "row", style: "margin-top:0" }, box);
  top.append(sev(f.severity), checkTag(CHECK_STATES, f.state));
  if (f.stale) top.append(checkTag(CHECK_RUNS, "stale"));
  if (f.test) top.append(checkTag(CHECK_MODES, "test"));
  if (f.synthetic) h("span", { class: "tag neutral" }, top, "Made up / 虛構");
  h("h3", {}, box, checkTitle(f.check, f.title));
  h("p", {}, box, checkReason(f.latest.reason));
  if (f.state === "open" && f.latest.outcome !== "fail") {
    h("div", { class: "banner warn" }, box, "The latest run could not confirm this. It stays open until a comparable run passes. / 最近一次執行無法確認此項；在可比對的執行通過前會保持未解決。");
  }
  const whole = !f.asset_id;
  const asset = h("a", {}, null, f.asset_name || f.asset_id);
  asset.onclick = () => openChecks("assets", f.asset_id);
  const cs = f.case ? h("a", {}, null, f.case.id) : "—";
  const al = h("a", {}, null, "Open, with its responses / 開啟，含其回應");
  al.onclick = () => { $("fstatus").value = ""; navigate("alertsview", f.occurrences.at(-1).alert_id); };
  if (f.case) cs.onclick = () => navigate("casesview", f.case.id);
  kv(box, [
    ...(whole ? [["Whole scope / 整個範圍", f.scope]] : [
      ["Asset / 資產", asset],
      ["Asset id / 資產 ID", f.asset_id],
      ["Owner / 負責單位", f.owner ? f.owner.name + (f.owner.source === "tag" ? " (tag)" : "") : "Nobody: add it to the assets list / 無：請加入資產清單"],
    ]),
    ["Opened / 發現時間", when(f.opened_at)],
    ["Last seen / 最後看到", when(f.last_seen_at)],
    ["Occurrence / 第幾次", String(f.occurrence)],
    ...(f.test ? [] : [["Alert / 告警", al]]),
    ["Case / 案件", cs],
  ]);
  if (whole && f.state === "open") {
    const row = h("div", { class: "row" }, box);
    for (const b of new Set(f.latest.facts.map((x) => CHECK_REASON_BUCKETS[x.name]).filter(Boolean))) row.append(btn(I18N.join(": ", "Show instances / 顯示主機", CHECK_BUCKETS[b][0]), () => showAssets(b, f.scope), "secondary sm"));
  }
  if (canWrite()) {
    const row = h("div", { class: "row" }, box);
    row.append(btn(f.case ? "Open case / 開啟案件" : "Create case / 建立案件", async (e) => {
      e.currentTarget.disabled = true;
      try { const r = await api("POST", "/findings/" + encodeURIComponent(id) + "/case"); navigate("casesview", r.case_id); } catch (err) { toast(err.message, "err"); loadChecks("findings/" + id); }
    }, "sm"));
    const gone = f.latest.reason === "asset_gone";
    if (f.state === "open" && (gone || ["CLOUD-001", "CLOUD-002"].includes(f.check))) {
      row.append(btn(gone ? "Confirm it was removed / 確認已移除" : "Accept this change / 接受此變更", () => acceptFinding(f, gone), "secondary sm"));
    }
  }
  evidenceBlock(box, { text: "Latest evidence / 最近證據", open: true }, f.latest);
  if (f.previous) evidenceBlock(box, { text: "Previous observation / 前一次觀察" }, f.previous);
  h("strong", {}, box, "History / 歷史");
  for (const o of [...f.occurrences].reverse()) {
    const d = h("details", { class: "subcard" }, box);
    h("summary", {}, d, `#${o.number} · ${when(o.opened_at)}` + (o.closed ? "" : " · " + I18N.t("still open / 仍未解決")));
    const pairs = [["Runs that found it / 發現次數", String(o.seen)], ["Last seen / 最後看到", when(o.last_seen_at)], ["First reason / 最初原因", checkReason(o.first.reason)]];
    if (o.closed) {
      pairs.push(["Closed / 結束", when(o.closed.at)], ["How / 方式", CHECK_CLOSED[o.closed.how] || o.closed.how]);
      if (o.closed.by) pairs.push(["By / 由", o.closed.by], ["Reason / 理由", o.closed.reason]);
    }
    kv(d, pairs);
  }
}

function acceptFinding(f, gone) {
  openModal(gone ? "Confirm it was removed / 確認已移除" : "Accept this change / 接受此變更", (body, close) => {
    h("p", {}, body, gone
      ? "The inventory no longer lists this instance. Confirm only if you know it was removed: this closes the finding on your word. / 清單中已沒有此主機。只有在確定已移除時才確認：此發現會依您的說明結束。"
      : "This becomes the expected state, and the finding closes on your word. / 此狀態會成為預期狀態，並依您的說明結束此發現。");
    const l = h("label", { class: "f" }, body, "Reason / 理由");
    const t = h("textarea", { rows: 3, maxlength: 1000, required: true }, l);
    const msg = h("div", { class: "err", role: "alert" }, body);
    const row = h("div", { class: "row" }, body);
    const ok = btn("Confirm / 確認", async () => {
      ok.disabled = true;
      try { await api("POST", "/findings/" + encodeURIComponent(f.id) + "/accept", { reason: t.value }); close(); loadChecks("findings/" + f.id); } catch (e) { msg.textContent = e.message; ok.disabled = false; }
    });
    row.append(ok, btn("Cancel / 取消", close, "secondary"));
    t.focus();
  });
}

async function loadAssets(seq) {
  const q = new URLSearchParams({ limit: String(checksLimit) });
  assetScopes($("cassscope").value);
  if ($("cassscope").value) q.set("scope", $("cassscope").value);
  if ($("casscov").value) q.set("coverage", $("casscov").value);
  if ($("casssearch").value.trim()) q.set("q", $("casssearch").value.trim());
  const { data, total } = await apiPage("GET", "/assets?" + q);
  if (seq !== checksSeq) return;
  truncBanner("casstrunc", data.length, total, checksLimit, ["assets", "資產"], (n) => { checksLimit = n; loadChecks("assets"); });
  const tb = tableHead($("casslist"), ["Name / 名稱", "Instance / 主機", "Scope / 範圍", "State / 狀態", "HIDS", "Owner / 負責單位", "Last seen / 最後看到"]);
  if (!data.length) h("td", { colspan: 7, class: "muted" }, h("tr", {}, tb), "No assets. / 沒有資產。");
  for (const a of data) {
    const tr = makePickRow(tb, a.id === checksSel, () => openChecks("assets", a.id));
    h("td", {}, tr, a.instance.name || "—");
    h("td", {}, tr, a.instance.instance_id);
    h("td", {}, tr, a.scope);
    h("td", {}, tr, a.present ? a.instance.state : "not listed / 不在清單");
    const c = h("td", {}, tr);
    if (a.hids) c.append(checkTag(CHECK_BUCKETS, a.hids.bucket));
    if (a.stale) c.append(" ", checkTag(CHECK_RUNS, "stale"));
    h("td", {}, tr, checkOwner(a.owner));
    h("td", { title: when(a.last_seen) }, tr, relTime(a.last_seen));
  }
  const box = $("cassdetail");
  if (!checksSel) { box.replaceChildren(h("span", { class: "muted" }, null, "Pick an asset / 選擇一項資產")); return; }
  let a = data.find((x) => x.id === checksSel);
  if (!a) a = (await api("GET", "/assets?q=" + encodeURIComponent(checksSel))).find((x) => x.id === checksSel);
  const found = await api("GET", "/findings?asset=" + encodeURIComponent(checksSel));
  if (seq !== checksSeq) return;
  box.replaceChildren();
  if (!a) { h("span", { class: "muted" }, box, "No such asset. / 沒有此資產。"); return; }
  const i = a.instance;
  h("h3", { style: "margin-top:0" }, box, i.name || i.instance_id);
  const pairs = [
    ["Asset id / 資產 ID", a.id],
    ["State / 狀態", a.present ? i.state : "not listed / 不在清單"],
    ["Operating system / 作業系統", i.os.family + (i.os.field ? ` (${i.os.field}: ${i.os.value})` : "")],
    ["Private addresses / 私有位址", i.private_addresses.join(", ") || "—"],
    ["Public addresses / 公開位址", i.public_addresses.join(", ") || "—"],
    ["Network cards / 網路卡", (i.macs || []).join(", ") || "—"],
    ["Launched / 啟動時間", when(i.launched_at) || "—"],
    ["First seen / 首次看到", when(a.first_seen)],
    ["Last seen / 最後看到", when(a.last_seen)],
    ["Owner / 負責單位", checkOwner(a.owner)],
    ["Tags / 標籤", Object.entries(i.tags).map(([k, v]) => k + "=" + v).join(", ") || "—"],
  ];
  kv(box, pairs);
  h("strong", {}, box, "HIDS coverage / HIDS 覆蓋");
  if (!a.hids) h("p", { class: "muted" }, box, "Not compared with an agent inventory yet. / 尚未與代理清單比對。");
  else {
    const row = h("div", { class: "row", style: "margin:6px 0" }, box);
    row.append(checkTag(CHECK_BUCKETS, a.hids.bucket));
    if (a.stale) row.append(checkTag(CHECK_RUNS, "stale"));
    h("span", {}, row, checkReason(a.hids.reason));
    kv(box, [["Read / 讀取", when(a.hids.observed_at)]]);
    for (const g of a.hids.agents) checkAgent(box, a, g);
  }
  if (a.confirmation) checkConfirmation(box, a);
  h("strong", {}, box, "Findings / 發現");
  if (!found.length) h("p", { class: "muted" }, box, "None. / 無。");
  for (const f of found) {
    const row = h("div", { class: "row", style: "margin:4px 0" }, box);
    row.append(checkTag(CHECK_STATES, f.state));
    const l = h("a", {}, row, checkTitle(f.check, f.title));
    l.onclick = () => openChecks("findings", f.id);
  }
}

// One agent beside an instance: what ties it, and the way to say it is the one. / 主機旁的一個代理：關聯依據，以及確認它的方式。
function checkAgent(box, a, g) {
  const by = g.matched_by || [], d = h("div", { class: "subcard" }, box);
  const pairs = [["Agent / 代理", `${g.agent_id} · ${g.connector} · ${g.state}`]];
  if (g.hostname) pairs.push(["Hostname / 主機名稱", g.hostname]);
  if (g.heartbeat) pairs.push(["Last heartbeat / 最後心跳", when(g.heartbeat)]);
  if (by.length) pairs.push(["Matched by / 比對依據", I18N.join(", ", ...by.map((x) => CHECK_MATCHED[x] || x))]);
  if (g.shared && g.shared.length) pairs.push(["In common / 共同之處", g.shared.join(", ")]);
  kv(d, pairs);
  const c = a.confirmation, mine = c && !c.ended && !pastTime(c) && c.connector === g.connector && c.agent_id === g.agent_id;
  if (!canWrite() || !by.length || by.includes("cloud_id") || mine) return;
  h("div", { class: "row" }, d).append(btn("This is its agent / 這是它的代理", () => confirmAgent(a, g), "secondary sm"));
}

// Past its time; the next run ends it. / 已到期，下一次執行時會結束。
const pastTime = (c) => new Date(c.expires_at) <= new Date();

function checkConfirmation(box, a) {
  const c = a.confirmation;
  h("strong", {}, box, "An analyst's word / 分析師的確認");
  const pairs = [["Agent / 代理", `${c.agent_id} · ${c.connector}`], ["By / 由", c.by], ["Reason / 理由", c.reason], ["At / 時間", when(c.at)]];
  if (c.ended) pairs.push(["Ended / 失效時間", when(c.ended.at)], ["Why / 原因", CHECK_ENDED[c.ended.why] || c.ended.why]);
  else if (pastTime(c)) pairs.push(["Expired / 已到期", when(c.expires_at)], ["", "The next run no longer counts it. / 下一次執行將不再採用。"]);
  else pairs.push(["Until / 有效至", when(c.expires_at)]);
  kv(box, pairs);
  if (c.ended || !canWrite()) return;
  h("div", { class: "row" }, box).append(btn("Withdraw / 撤回", async (e) => {
    e.currentTarget.disabled = true;
    try { await api("POST", "/assets/withdraw-agent", { asset_id: a.id }); } catch (err) { toast(err.message, "err"); }
    loadChecks("assets/" + a.id);
  }, "secondary sm"));
}

function confirmAgent(a, g) {
  openModal("This is its agent / 這是它的代理", (body, close) => {
    h("p", {}, body, "Confirm only what you checked elsewhere, such as in the HIDS console or on the host. From the next run on, this instance counts as having this agent, marked as your word. It ends in time, or when the agent or the instance changes. / 請只確認您已在別處查證的內容，例如在 HIDS 主控台或主機上。自下一次執行起，此主機會視為擁有此代理，並標示為您的確認。確認到期，或代理、主機有變更時即失效。");
    kv(body, [["Instance / 主機", a.instance.name ? `${a.instance.name} (${a.instance.instance_id})` : a.instance.instance_id], ["Agent / 代理", g.agent_id]]);
    const l = h("label", { class: "f" }, body, "How you know / 如何得知");
    const t = h("textarea", { rows: 3, maxlength: 1000, required: true }, l);
    const msg = h("div", { class: "err", role: "alert" }, body);
    const row = h("div", { class: "row" }, body);
    const ok = btn("Confirm / 確認", async () => {
      ok.disabled = true;
      try { await api("POST", "/assets/confirm-agent", { asset_id: a.id, connector: g.connector, agent_id: g.agent_id, reason: t.value }); close(); loadChecks("assets/" + a.id); } catch (e) { msg.textContent = e.message; ok.disabled = false; }
    });
    row.append(ok, btn("Cancel / 取消", close, "secondary"));
    t.focus();
  });
}

// Every check. Those from files start in test mode, and an analyst switches them. / 所有檢查；來自檔案的檢查以測試模式起始，由分析師切換。
function renderCheckList() {
  const { checks, refused } = checksAll;
  const box = $("checkslist");
  box.replaceChildren();
  h("p", { class: "muted" }, box, "Built-in checks are always live. A check from a file starts in test mode: its findings are kept but raise no alert until you switch it to live. / 內建檢查一律為正式。來自檔案的檢查以測試模式起始：發現會保留，但在切換為正式之前不會產生告警。");
  const t = tableHead(h("table", {}, h("div", { class: "table-wrap" }, box)), ["Severity / 嚴重性", "Check / 檢查", "Source / 來源", "Mode / 模式", "Open / 未解決", ""]);
  for (const c of checks) {
    const tr = h("tr", {}, t);
    h("td", {}, tr).append(sev(c.severity));
    h("td", { title: c.description || null }, tr, checkTitle(c.id, c.title));
    h("td", { style: "white-space:normal;overflow-wrap:anywhere" }, tr, c.origin === "built-in" ? "Built in / 內建" : c.origin);
    const m = h("td", {}, tr);
    if (c.waits_for) {
      h("span", { class: "tag neutral" }, m, "Needs a setting / 需要設定");
      h("span", { class: "muted" }, m, " [checks] " + c.waits_for);
    }
    else m.append(checkTag(CHECK_MODES, c.mode));
    h("td", {}, tr, String(c.open));
    const act = h("td", {}, tr);
    if (c.origin === "built-in" || !canWrite()) continue;
    const go = { test: "Try it / 試行", live: "Go live / 轉為正式", off: "Switch off / 停用" };
    for (const k of ["live", "test", "off"]) {
      if (k === c.mode) continue;
      act.append(btn(go[k], async (e) => {
        e.currentTarget.disabled = true;
        try { await api("PUT", "/checks/" + encodeURIComponent(c.id), { mode: k }); } catch (err) { toast(err.message, "err"); }
        loadChecks("list");
      }, "secondary sm"), " ");
    }
  }
  if (!refused.length) return;
  h("h3", {}, box, "Files that could not be used / 無法使用的檔案");
  for (const r of refused) h("div", { class: "banner warn" }, box, r.origin + ": " + r.error);
}

// What changed between two saved readings (ADR 0050). / 兩次已儲存讀取之間的變化（ADR 0050）。
const CHECK_CHANGES = {
  went_offline: ["Agent went offline / 代理離線", "err"],
  lost_agent: ["Lost its agent / 失去代理", "err"],
  identity_unclear: ["Identity became unclear / 身分變得不明", "warn"],
  new_host: ["New host / 新主機", "accent"],
  gone: ["No longer listed / 不再列出", "warn"],
  terminated: ["Terminated / 已終止", "neutral"],
  other: ["State changed / 狀態變更", "neutral"],
  now_healthy: ["Healthy now / 現在正常", "ok"],
};
// A condition of a pattern: its label, and a value of the inventory if it has one. / 規律的條件：標籤，以及清單中的值（如有）。
const checkTrait = ({ what, value }) => ({
  owner: ["Owner / 負責單位", value],
  network: ["Network / 網路", value],
  public_address: [value ? "Has a public address / 有公開位址" : "No public address / 沒有公開位址", ""],
  launched_since: ["Launched since / 建立時間不早於", when(value)],
  launched_until: ["Launched until / 建立時間不晚於", when(value)],
})[what] || [what, String(value)];
let changesPick = { scope: "", before: "", after: "" };

function checkFindingLinks(parent, links) {
  if (!links.length) h("span", { class: "muted" }, parent, "—");
  links.forEach((f, n) => {
    if (n) parent.append(", ");
    h("a", { title: CHECK_TITLES[f.check] || null }, parent, f.check).onclick = () => openChecks("findings", f.id);
  });
}

function checkHostLink(parent, x) {
  h("a", { title: x.asset_id }, parent, x.name || x.asset_id.split("/").pop()).onclick = () => openChecks("assets", x.asset_id);
}

async function renderChanges(seq) {
  const box = $("checkschanges"), scopes = checksConnectors.flatMap((c) => c.scopes).filter((s) => s.kind === "cloud").map((s) => s.id);
  if (!scopes.length) { box.replaceChildren(h("p", { class: "muted" }, null, "No cloud scope is configured. / 尚未設定雲端範圍。")); return; }
  const pick = changesPick;
  if (!scopes.includes(pick.scope)) Object.assign(pick, { scope: scopes[0], before: "", after: "" });
  const q = new URLSearchParams({ scope: pick.scope });
  for (const k of ["before", "after"]) if (pick[k]) q.set(k, pick[k]);
  let r, problem = "";
  try { r = await api("GET", "/checks/changes?" + q); } catch (e) {
    if (e instanceof AuthError || !(pick.before || pick.after)) throw e;
    // A picked reading may be gone or not fit the other: show the newest instead. / 所選讀取可能已移除或無法搭配，改為顯示最新的。
    problem = e.message;
    Object.assign(pick, { before: "", after: "" });
    r = await api("GET", "/checks/changes?scope=" + encodeURIComponent(pick.scope));
  }
  if (seq !== checksSeq) return;
  box.replaceChildren();
  h("p", { class: "muted" }, box, "Compares two saved readings by the settings of today. It reads this server only and changes no finding. / 以目前的設定比較兩次已儲存的讀取。只讀取本伺服器，不會變更任何發現。");
  const c = r.comparison, row = h("div", { class: "row" }, box);
  const sel = (label, values, value, onPick) => {
    const l = h("label", { class: "muted" }, row, label), s = h("select", {}, h("span", {}, l, " "));
    for (const [v, text, off] of values) h("option", { value: v, disabled: Boolean(off) }, s, text);
    s.value = value;
    s.onchange = () => { onPick(s.value); loadChecks("changes"); };
  };
  sel("Scope / 範圍", scopes.map((x) => [x, x]), pick.scope, (v) => { changesPick = { scope: v, before: "", after: "" }; });
  if (c) {
    const times = r.readings.map((x) => [x.run_id, when(x.observed_at), x.reason]);
    sel("From / 從", times, c.before.run_id, (v) => { pick.before = v; pick.after = c.after.run_id; });
    sel("To / 到", times, c.after.run_id, (v) => { pick.after = v; pick.before = c.before.run_id; });
  }
  if (problem) h("div", { class: "err", role: "alert" }, box, problem);

  // Newer readings that cannot be compared come first: silence about them would read as "nothing changed since".
  // 較新但無法比較的讀取先說明；若不提及，會被誤以為「之後沒有變化」。
  const newer = c ? r.readings.slice(0, r.readings.findIndex((x) => x.run_id === c.after.run_id)) : r.readings;
  const unusable = newer.filter((x) => x.reason);
  if (unusable.length) {
    const w = h("div", { class: "banner warn" }, box);
    h("div", {}, w, c ? "What changed after the later reading is not known. These readings are newer, but cannot be compared: / 較新讀取之後的變化無法得知。以下讀取較新，但無法比較：" : "These readings cannot be compared: / 以下讀取無法比較：");
    for (const x of unusable) checkNamed(h("div", {}, w), [when(x.observed_at), ...(x.lacks || [])].join(" · "), x.reason === "no_hids" ? CHECK_NOTES.no_hids : checkReason(x.reason));
  }
  if (!c) {
    h("p", {}, box, "This needs two readings of the scope, each with all its agent inventories in full. Run the checks again. / 需要此範圍的兩次讀取，且每次都完整讀取其所有代理清單。請再次執行檢查。");
    return;
  }

  const n = Object.values(c.by_kind).reduce((a, b) => a + b, 0);
  h("h3", {}, box, "What changed / 變化");
  h("p", {}, box, `${n} hosts changed, ${c.unchanged} did not / ${n} 台主機有變化，${c.unchanged} 台沒有`);
  if (n) {
    const stats = h("div", { class: "check-stats" }, box);
    for (const k of Object.keys(CHECK_CHANGES)) if (c.by_kind[k]) statBox(stats, c.by_kind[k], CHECK_CHANGES[k][0]);
    const t = tableHead(h("table", {}, h("div", { class: "table-wrap" }, box)), ["Change / 變化", "Host / 主機", "Before / 先前", "After / 之後", "Last heartbeat / 最後心跳", "Open findings now / 目前未解決的發現"]);
    for (const x of c.changes) {
      const tr = h("tr", {}, t);
      h("td", {}, tr).append(checkTag(CHECK_CHANGES, x.kind));
      checkHostLink(h("td", {}, tr), x);
      for (const s of [x.before, x.after]) {
        const td = h("td", { title: s ? checkReason(s.reason) : null }, tr);
        if (s) td.append(checkTag(CHECK_BUCKETS, s.bucket)); else td.append("—");
      }
      const beat = (x.after || x.before).heartbeat;
      h("td", {}, tr, beat ? when(beat) : "—");
      checkFindingLinks(h("td", {}, tr), x.findings);
    }
    if (c.changes.length < n) h("p", { class: "muted" }, box, `Only the first ${c.changes.length} are listed. / 僅列出前 ${c.changes.length} 項。`);
  }

  h("h3", {}, box, "Went silent together / 同時失去回應");
  h("p", { class: "muted" }, box, "Agents that went offline since the earlier reading, with last heartbeats within 10 minutes. This does not say why. / 自先前讀取後離線，且最後心跳相距在 10 分鐘內的代理。這並未說明原因。");
  if (!c.silent_together.length) h("p", {}, box, "None. / 無。");
  for (const g of c.silent_together) {
    const p = h("p", {}, box);
    h("strong", {}, p, `${g.count} hosts / ${g.count} 台主機`);
    p.append(` · ${when(g.from)} – ${when(g.to)} · `);
    g.hosts.slice(0, 20).forEach((x, i) => { if (i) p.append(", "); checkHostLink(p, x); });
    if (g.count > 20) p.append(" …");
  }

  h("h3", {}, box, "In common / 共同點");
  h("p", { class: "muted" }, box, "Groups of at least 5 hosts, by owner, network, age and public address, that are nearly all in one state which is rare elsewhere, and more than luck would explain. This does not say why. / 依負責單位、網路、建立時間與公開位址，找出至少 5 台主機、幾乎都處於同一狀態且該狀態在其他主機中少見、且無法以巧合解釋的群組。這並未說明原因。");
  if (!c.patterns.length) h("p", {}, box, "None found. / 沒有找到。");
  else {
    const t = tableHead(h("table", {}, h("div", { class: "table-wrap" }, box)), ["Hosts with / 具有以下條件的主機", "State / 狀態", "In that state / 處於該狀態", "Elsewhere / 其他主機"]);
    for (const x of c.patterns) {
      const tr = h("tr", {}, t), td = h("td", {}, tr);
      for (const y of x.traits) {
        const [label, value] = checkTrait(y), d = h("div", {}, td);
        h("span", {}, d, label);
        if (value) d.append(" " + value);
      }
      h("td", {}, tr).append(checkTag(CHECK_BUCKETS, x.state));
      h("td", {}, tr, `${x.hits} of ${x.of} / ${x.of} 台中 ${x.hits} 台`);
      h("td", {}, tr, `${x.elsewhere_hits} of ${x.elsewhere_of} / ${x.elsewhere_of} 台中 ${x.elsewhere_hits} 台`);
    }
  }

  h("h3", {}, box, "Several open findings / 多項未解決的發現");
  if (!c.several_findings.length) h("p", {}, box, "No host has more than one. / 沒有主機有多於一項。");
  else {
    const t = tableHead(h("table", {}, h("div", { class: "table-wrap" }, box)), ["Host / 主機", "Open findings now / 目前未解決的發現"]);
    for (const x of c.several_findings) {
      const tr = h("tr", {}, t);
      checkHostLink(h("td", {}, tr), x);
      checkFindingLinks(h("td", {}, tr), x.findings);
    }
    if (c.several_findings.length < c.several_findings_count) h("p", { class: "muted" }, box, `Only the first ${c.several_findings.length} are listed. / 僅列出前 ${c.several_findings.length} 項。`);
  }
  if (c.scope_findings.length) {
    const p = h("p", {}, box);
    h("span", {}, p, "Open for the whole scope: / 整個範圍未解決的發現：");
    p.append(" ");
    checkFindingLinks(p, c.scope_findings);
  }
}

function renderIntegrations() {
  const box = $("checksintegrations"), admin = principal && principal.role === "admin";
  box.replaceChildren();
  h("p", { class: "muted" }, box, "Connectors are set in the server's config file and read only. A test asks now, reads one page at most and creates no finding. / 連接器在伺服器設定檔中設定，且僅能讀取。測試會當場詢問，最多讀取一頁，不會產生發現。");
  for (const c of checksConnectors) {
    const card = h("div", { class: "subcard" }, box);
    const top = h("div", { class: "row", style: "margin-top:0" }, card);
    h("strong", {}, top, c.id);
    h("span", { class: "muted" }, top, c.kind);
    h("span", { class: "tag " + (c.enabled ? "ok" : "neutral") }, top, c.enabled ? "On / 啟用" : "Off / 停用");
    if (c.synthetic) h("span", { class: "tag neutral" }, top, "Made up / 虛構");
    if (!c.has_credentials) h("span", { class: "tag neutral" }, top, c.kind === "hids_mcp" ? "No token set / 未設定權杖" : "No stored keys / 未儲存金鑰");
    h("span", { class: "muted" }, top, `${c.requests_since_start} request(s) since the server started / 伺服器啟動後 ${c.requests_since_start} 次請求`);
    const t = tableHead(h("table", {}, h("div", { class: "table-wrap" }, card)), ["Account or project / 帳號或專案", "Region or group / 區域或群組", "Operations / 操作", "Covers / 涵蓋", ""]);
    const out = h("div", { role: "status" }, card);
    for (const s of c.scopes) {
      const tr = h("tr", {}, t);
      for (const v of [s.account, s.location, s.operations.join(", "), (s.covers || []).join(", ") || "—"]) h("td", {}, tr, v);
      const td = h("td", {}, tr);
      if (admin) td.append(btn("Test connection / 測試連線", async (e) => {
        const b = e.currentTarget;
        b.disabled = true;
        out.className = "muted";
        out.textContent = "Testing / 測試中";
        try {
          const r = await api("POST", "/connectors/" + encodeURIComponent(c.id) + "/test", { scope: s.id });
          out.className = r.ok ? "ok" : "err";
          out.replaceChildren();
          checkNamed(out, s.id, r.ok ? `Works (${r.elapsed_ms} ms) / 正常（${r.elapsed_ms} 毫秒）` : checkProblem(r.error));
          out.title = r.error ? r.error.detail : "";
          if (r.stages) {
            const list = h("ul", { class: "muted" }, out);
            for (const s of r.stages) h("li", {}, list).append(h("span", {}, null, CHECK_STAGES[s.stage]), " ", checkTag(CHECK_STAGE_STATES, s.state));
          }
        } catch (err) { out.className = "err"; out.textContent = err.message; }
        b.disabled = false;
      }, "secondary sm"));
    }
    if (admin) {
      const row = h("div", { class: "row" }, card);
      row.append(btn(c.enabled ? "Switch off / 停用" : "Switch on / 啟用", async (e) => {
        e.currentTarget.disabled = true;
        try { await api("PUT", "/connectors/" + encodeURIComponent(c.id), { enabled: !c.enabled }); } catch (err) { toast(err.message, "err"); }
        loadChecks("integrations");
      }, "secondary sm"));
    }
  }
}

for (const b of document.querySelectorAll("#checkstabs button")) b.onclick = () => { checksLimit = 200; openChecks(b.dataset.tab); };
$("checksrun").onclick = openRunDialog;
$("checksrefresh").onclick = () => loadChecks(checksTab + (checksSel ? "/" + checksSel : ""));
for (const id of ["cfstate", "cfcheck", "cfsearch"]) $(id).onchange = () => openChecks("findings");
for (const id of ["casscov", "cassscope", "casssearch"]) $(id).onchange = () => openChecks("assets");
