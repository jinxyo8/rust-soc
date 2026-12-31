// ---- Alerts & Responses / 告警與回應 ----
const DISPOSITIONS = [["true_positive", "True positive / 真實威脅"], ["benign", "Benign / 正常行為"], ["false_positive", "False positive / 誤報"]];
const RUN_STATUS = { pending: "awaiting approval / 待核准", running: "running / 執行中", done: "done / 完成", failed: "failed / 失敗", unknown: "result unknown / 結果不明", rejected: "rejected / 已拒絕", expired: "expired / 已過期" };

async function loadSummary() {
  try {
    const s = await api("GET", "/alerts/summary");
    $("newcount").textContent = s.new;
    show("newcount", s.new > 0);
    $("opencasecount").textContent = s.open_cases;
    show("opencasecount", s.open_cases > 0);
  } catch (_) {}
  try {
    const hs = await api("GET", "/hunts");
    const reviewN = hs.filter((x) => x.last_run && x.last_run.review).length;
    if ($("huntreviewcount")) {
      $("huntreviewcount").textContent = reviewN;
      show("huntreviewcount", reviewN > 0);
    }
  } catch (_) {}
}

function windowSql(a) {
  const q = (t) => "'" + new Date(t).toISOString() + "'";
  return a.sql.split("$window_start").join(q(a.window_from)).split("$window_end").join(q(a.window_to));
}

async function drawResponses(box, alertId) {
  let runs = [];
  try { runs = await api("GET", "/responses?alert_id=" + encodeURIComponent(alertId)); } catch (_) { return; }
  if (!runs.length && !(canWrite() && playbookList.length)) return;
  h("strong", { style: "display:block; margin-top:12px" }, box, "Responses / 回應");
  const ul = h("ul", { class: "timeline" }, box);
  clearTimeout(runPoll);
  if (runs.some((r) => r.status === "running")) {
    runPoll = setTimeout(() => { if (current === alertId && currentView === "alertsview") showAlert(alertId); }, 3000);
  }
  for (const r of runs) {
    const li = h("li", {}, ul);
    const meta = h("div", { class: "row", style: "margin:0 0 4px" }, li);
    meta.append(h("strong", {}, null, r.playbook), statusTag(RUN_STATUS[r.status] || r.status, r.status));
    h("div", { class: "muted" }, li, (r.proposed_by === "auto" ? "proposed automatically / 自動提議" : `proposed by ${r.proposed_by} / 提議人 ${r.proposed_by}`) + (r.decided_by ? " · " + r.decided_by : ""));
    const lines = r.results.length ? r.results.map((x) => (x.ok ? "✓ " : x.unknown ? "? " : "✗ ") + x.step + ": " + x.detail) : r.plan.map((p) => "• " + p);
    for (const f of r.enrichment || []) lines.push("ⓘ " + f.provider + " " + f.value + ": " + f.summary);
    if (r.reason) lines.push(I18N.join(": ", "Reason / 原因", r.reason));
    h("div", { style: "white-space:pre-wrap; margin-top:4px" }, li, lines.join("\n"));
    if (r.status === "pending" && canWrite()) {
      const row = h("div", { class: "row" }, li);
      row.append(
        btn("Approve and run / 核准並執行", () => decide(r.id, "approve", alertId), "sm"),
        btn("Reject / 拒絕", () => {
          openModal("Reject playbook run / 拒絕回應劇本", (mb, close) => {
            const form = h("form", {}, mb);
            const l = h("label", { class: "f" }, form, "Reason (optional) / 原因（選填）");
            const rIn = h("input", { placeholder: "Why rejected / 拒絕原因" }, l);
            const brow = h("div", { class: "row" }, form);
            brow.append(h("button", {}, null, "Reject / 拒絕"), btn("Cancel / 取消", close, "secondary"));
            rIn.focus();
            form.onsubmit = async (e) => {
              e.preventDefault();
              close();
              await decide(r.id, "reject", alertId, { reason: rIn.value.trim() || null });
            };
          });
        }, "secondary sm")
      );
    }
  }
  if (canWrite() && playbookList.length) {
    const row = h("div", { class: "row" }, box);
    const sel = h("select", { style: "flex:1", "aria-label": "Playbook / 回應劇本" }, row);
    for (const p of playbookList) h("option", { value: p.name }, sel, p.name + (p.description ? " — " + p.description : ""));
    const propose = async (playbook, afterUnknown) => {
      try { await api("POST", "/responses", { alert_id: alertId, playbook, after_unknown: afterUnknown }); showAlert(alertId); loadPending(); }
      catch (e) { $("aerror").textContent = e.message; }
    };
    row.append(btn("Propose / 提議", () => {
      const playbook = sel.value;
      // The newest that ran. If nobody knows what it did, doing it again needs a look first. / 最近一次執行的結果若不明，再次執行前須先查看。
      const last = runs.find((r) => r.playbook === playbook && ["done", "failed", "unknown"].includes(r.status));
      if (!last || last.status !== "unknown") return propose(playbook, false);
      openModal("Propose it again? / 要再次提議嗎？", (mb, close) => {
        h("p", {}, mb, `The last run of ${playbook} on this alert ended with an unknown result: it may have taken effect. Look up what it did before you do it again. / ${playbook} 上次在此警示的執行結果不明，可能已經生效。再次執行前，請先查看它做了什麼。`);
        for (const x of last.results.filter((x) => x.unknown)) h("div", { class: "muted", style: "white-space:pre-wrap" }, mb, "? " + x.step + ": " + x.detail);
        const brow = h("div", { class: "row", style: "margin-top:12px" }, mb);
        brow.append(btn("I checked, propose again / 我已查看，再次提議", () => { close(); propose(playbook, true); }), btn("Cancel / 取消", close, "secondary"));
      });
    }, "secondary sm"));
  }
}

async function decide(runId, what, alertId, body) {
  let refused = "";
  try { await api("POST", "/responses/" + encodeURIComponent(runId) + "/" + what, body || {}); }
  catch (e) { refused = e.message; toast(refused, "err"); }
  await showAlert(alertId);
  loadQueue();
  // Last, because loading the queue clears it.
  $("aerror").textContent = refused;
}

async function loadPending() {
  const box = $("pendingbox");
  let runs = [];
  try { runs = await api("GET", "/responses?status=pending&limit=20"); } catch (_) {}
  box.replaceChildren();
  show("pendingbox", runs.length > 0);
  if (!runs.length) return;
  h("b", {}, box, String(runs.length));
  h("span", {}, box, "responses awaiting approval / 項回應待核准:");
  for (const r of runs) {
    const a = h("a", { class: "tag pending" }, box, r.playbook + " · " + r.rule_name);
    a.onclick = () => showAlert(r.alert_id);
  }
}

function updateAlertBulkBar() {
  const n = picked.size;
  show("abulkbar", n > 0 && canWrite());
  $("abulkcount").textContent = n + " selected / 已選取 " + n + " 筆";
  $("newcase").disabled = !n;
}

function renderAlertChips() {
  const box = $("achips");
  if (!box) return;
  box.replaceChildren();
  const counts = { all: queueItems.length, decoy: 0, hunt: 0, linux: 0, network: 0, database: 0, cloud: 0 };
  for (const i of queueItems) {
    if (isDecoyAlert(i)) counts.decoy++;
    if (isHuntAlert(i)) counts.hunt++;
    const pk = itemPacks(i);
    if (pk.has("linux")) counts.linux++;
    if (pk.has("network")) counts.network++;
    if (pk.has("database")) counts.database++;
    if (pk.has("cloud")) counts.cloud++;
  }
  const defs = [
    ["", queueTotal !== null && queueTotal > counts.all
      ? `All (${counts.all} of ${queueTotal}) / 全部 (${counts.all}／${queueTotal})`
      : `All / 全部 (${counts.all})`],
    ["decoy", `Decoys / 誘餌 (${counts.decoy})`],
    ["hunt", `Hunt leads / 獵捕線索 (${counts.hunt})`],
    ["linux", `Linux (${counts.linux})`],
    ["network", `Network / 網路 (${counts.network})`],
    ["database", `Database / 資料庫 (${counts.database})`],
    ["cloud", `Cloud & Web / 雲端 (${counts.cloud})`],
  ];
  if (alertRule) {
    const c = btn("Rule filter / 規則篩選", () => { alertRule = null; loadQueue(); }, "chip on");
    c.append(": " + alertRule.name + " ✕");
    c.title = "Show all rules again / 改為顯示所有規則";
    box.append(c);
  }
  for (const [val, label] of defs) {
    const on = alertFilterCat === val;
    const c = btn(label, () => {
      alertFilterCat = on && val !== "" ? "" : val;
      if (alertFilterCat) alertFilterSource = "";
      if ($("fsource") && alertFilterSource === "") $("fsource").value = "";
      renderAlertChips();
      renderQueueTable();
    }, "chip" + (on ? " on" : ""));
    c.setAttribute("aria-pressed", String(on));
    box.append(c);
  }
}

function refreshAlertSourceOptions() {
  const sel = $("fsource");
  if (!sel) return;
  const keep = alertFilterSource || sel.value;
  const seen = new Set(KNOWN_SOURCES.map((s) => s.type));
  for (const i of queueItems) for (const st of itemSourceTypes(i)) seen.add(st);
  sel.replaceChildren();
  h("option", { value: "" }, sel, "All sources / 全部來源");
  for (const s of KNOWN_SOURCES) {
    h("option", { value: s.type }, sel, s.label + ` (${s.type})`);
  }
  for (const st of [...seen].sort()) {
    if (!KNOWN_SOURCES.some((k) => k.type === st)) {
      h("option", { value: st }, sel, st);
    }
  }
  sel.value = [...seen].includes(keep) ? keep : "";
  alertFilterSource = sel.value;
}

function alertMatchesFilters(i) {
  const q = $("fsearch").value.trim().toLowerCase();
  const sources = itemSourceTypes(i);
  if (q) {
    const hay = [i.alert.rule_name, i.alert.id, i.alert.rule_id || "", i.alert.entity || "", ...sources].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }
  if (alertFilterCat === "decoy" && !isDecoyAlert(i)) return false;
  if (alertFilterCat === "hunt" && !isHuntAlert(i)) return false;
  if (["linux", "network", "database", "cloud"].includes(alertFilterCat) && !itemPacks(i).has(alertFilterCat)) return false;
  if (alertFilterSource && !sources.includes(alertFilterSource)) return false;
  return true;
}

function renderQueueTable() {
  renderAlertChips();
  const t = $("queue");
  const items = queueItems.filter(alertMatchesFilters);
  const cbAll = h("input", { type: "checkbox", title: "Select all / 全選", "aria-label": "Select all alerts / 全選告警" });
  cbAll.checked = items.length > 0 && items.every((i) => picked.has(i.alert.id));
  cbAll.onchange = () => {
    for (const i of items) { if (cbAll.checked) picked.add(i.alert.id); else picked.delete(i.alert.id); }
    renderQueueTable();
    updateAlertBulkBar();
  };
  const body = tableHead(t, [cbAll, "Fired / 觸發時間", "Severity / 級別", "Rule & Source / 規則與來源", "Rows / 筆數", "Status & AI / 狀態與 AI", "Assignee / 負責人"]);
  for (const i of items) {
    const tr = makePickRow(body, current === i.alert.id, () => showAlert(i.alert.id), { "data-id": i.alert.id });
    const cb = h("input", { type: "checkbox", "aria-label": `Select ${i.alert.rule_name}` });
    cb.checked = picked.has(i.alert.id);
    cb.onclick = (e) => {
      e.stopPropagation();
      if (cb.checked) picked.add(i.alert.id); else picked.delete(i.alert.id);
      updateAlertBulkBar();
    };
    h("td", {}, tr).append(cb);
    h("td", {}, tr).append(timeCell(i.alert.fired_at));
    h("td", {}, tr).append(sev(i.alert.severity));

    const ruleCell = h("td", { title: i.alert.rule_name }, tr);
    const ruleLine = h("div", { style: "font-weight:500" }, ruleCell, i.alert.rule_name);
    const sources = itemSourceTypes(i);
    const metaRow = h("div", { class: "badge-row", style: "margin-top:2px" }, ruleCell);
    if (isDecoyAlert(i)) h("span", { class: "tag decoy" }, metaRow, "Decoy / 誘餌");
    if (isHuntAlert(i)) h("span", { class: "tag hunt" }, metaRow, "Hunt lead / 獵捕線索");
    if (i.alert.entity) h("span", { class: "tag accent", title: "What this alert is about / 告警對象" }, metaRow, i.alert.entity);
    if (i.alert.context && (i.alert.context.importance === "critical" || i.alert.context.importance === "high")) {
      h("span", { class: "tag " + (i.alert.context.importance === "critical" ? "err" : "warn"), title: i.alert.context.name + (i.alert.context.owner ? " · " + i.alert.context.owner : "") }, metaRow,
        i.alert.context.importance === "critical" ? "Critical asset / 關鍵資產" : "Important asset / 重要資產");
    }
    if (i.alert.summary_of) h("span", { class: "tag warn", title: "Over the per-run limit / 超過單次上限" }, metaRow, `Summary of ${i.alert.summary_of} / 彙整 ${i.alert.summary_of} 個`);
    for (const st of sources.slice(0, 2)) h("span", { class: "tag neutral" }, metaRow, sourceShort(st));
    if (sources.length > 2) h("span", { class: "muted" }, metaRow, `+${sources.length - 2}`);

    h("td", {}, tr, String(i.alert.row_count) + (i.alert.truncated ? "+" : ""));
    const stCell = h("td", {}, tr);
    const stRow = h("div", { class: "badge-row" }, stCell);
    stRow.append(statusTag(i.triage.status, i.triage.status));
    if (i.triage.disposition) stRow.append(statusTag(i.triage.disposition));
    if (i.triage.case_id) {
      const cLink = btn("Case / 案件", (e) => { e.stopPropagation(); navigate("casesview", i.triage.case_id); }, "secondary xs", "Open case / 開啟案件");
      stRow.append(cLink);
    }
    const ai = summarizeAlertAi(i);
    if (ai.escalated) h("span", { class: "tag err" }, stRow, "Escalated / 已升級");
    if (ai.verdict && VERDICT_META[ai.verdict]) {
      h("span", { class: "tag " + VERDICT_META[ai.verdict].cls }, stRow, "AI: " + VERDICT_META[ai.verdict].label);
    }
    if (ai.specs.has("identity")) h("span", { class: "tag hunt" }, stRow, "Identity / 身份");
    else if (ai.specs.has("main")) h("span", { class: "tag accent" }, stRow, "First look / 首次");
    else if (ai.specs.has("hunter")) h("span", { class: "tag hunt" }, stRow, "Hunter / 獵捕");

    h("td", {}, tr, i.triage.assignee || "");
  }
  if (!items.length) {
    const reset = (alertFilterCat || alertFilterSource || $("fsearch").value.trim())
      ? btn("Clear filters / 清除篩選", () => { alertFilterCat = ""; alertFilterSource = ""; $("fsource").value = ""; $("fsearch").value = ""; renderQueueTable(); }, "secondary xs")
      : null;
    renderEmptyRow(body, 7, "No matching alerts / 沒有符合的告警", reset);
  }
  updateAlertBulkBar();
}

let alertLimit = PAGE_STEP, queueTotal = null;

async function loadQueue() {
  loadPending();
  $("aerror").textContent = "";
  const t = $("queue");
  if (!queueItems.length) {
    const body = tableHead(t, ["", "Fired / 觸發時間", "Severity / 級別", "Rule & Source / 規則與來源", "Rows / 筆數", "Status & AI / 狀態與 AI", "Assignee / 負責人"]);
    renderEmptyRow(body, 7, "Loading alerts… / 載入告警中…");
  }
  const q = new URLSearchParams({ limit: String(alertLimit) });
  if ($("fstatus").value) q.set("status", $("fstatus").value);
  if (alertRule) q.set("rule_id", alertRule.id);
  if ($("fseverity").value) q.set("severity", $("fseverity").value);
  const a = $("fassignee").value;
  if (a) q.set("assignee", a === "me" ? principal.username : a);
  try {
    const [page, rules] = await Promise.all([
      apiPage("GET", "/alerts/fired?" + q),
      rulesCache.length ? Promise.resolve(rulesCache) : api("GET", "/alerts/rules").catch(() => []),
    ]);
    if (rules.length && !rulesCache.length) rulesCache = rules;
    if (rules.length) {
      ruleById = new Map(rules.map((r) => [r.id, r]));
    }
    const items = page.data;
    queueItems = items;
    queueTotal = page.total;
    truncBanner("atrunc", items.length, page.total, alertLimit, ["alerts", "告警"], (n) => { alertLimit = n; loadQueue(); });
    picked = new Set([...picked].filter((id) => queueItems.some((i) => i.alert.id === id)));
    refreshAlertSourceOptions();
    renderQueueTable();
  } catch (e) { $("aerror").textContent = e.message; }
  loadSummary();
}
for (const id of ["fstatus", "fseverity", "fassignee"]) $(id).onchange = () => { alertLimit = PAGE_STEP; loadQueue(); };
if ($("fsource")) $("fsource").onchange = () => { alertFilterSource = $("fsource").value; if (alertFilterSource) alertFilterCat = ""; renderQueueTable(); };
$("fsearch").oninput = renderQueueTable;
$("arefresh").onclick = loadQueue;

async function bulkTriage(body) {
  const ids = [...picked];
  if (!ids.length) return;
  $("aerror").textContent = "";
  try {
    await Promise.all(ids.map((id) => api("POST", "/alerts/fired/" + encodeURIComponent(id) + "/triage", body)));
    toast(`Updated ${ids.length} alerts / 已更新 ${ids.length} 筆告警`, "ok");
    if (current && picked.has(current)) await showAlert(current);
    picked.clear();
    await loadQueue();
  } catch (e) { $("aerror").textContent = e.message; }
}
$("bulkack").onclick = () => bulkTriage({ status: "acknowledged" });
$("bulktp").onclick = () => bulkTriage({ status: "closed", disposition: "true_positive" });
$("bulkbenign").onclick = () => bulkTriage({ status: "closed", disposition: "benign" });
$("bulkfp").onclick = () => bulkTriage({ status: "closed", disposition: "false_positive" });
$("bulkclear").onclick = () => { picked.clear(); renderQueueTable(); updateAlertBulkBar(); };

async function triage(id, body) {
  try {
    await api("POST", "/alerts/fired/" + encodeURIComponent(id) + "/triage", body);
    await showAlert(id);
    loadQueue();
  } catch (e) { $("aerror").textContent = e.message; }
}

function investigateButton(path, reload, errBox, liveKey) {
  const b = btn("Investigate with AI / AI 調查", async () => {
    b.disabled = true;
    b.textContent = "Investigating… / 調查中…";
    errBox.textContent = "";
    try {
      const res = await api("POST", path);
      if (liveKey && res && res.investigation) liveInvCache.set(liveKey, res.investigation);
      await reload();
      toast("AI investigation complete / AI 調查完成", "ok");
    } catch (e) {
      errBox.textContent = e.message;
      b.disabled = false;
      b.textContent = "Investigate with AI / AI 調查";
    }
  }, "secondary sm");
  b.title = "Runs read-only queries and adds a report; it never changes the status. / 僅執行唯讀查詢並新增報告，不會變更狀態。";
  return b;
}

function promptAssigneeModal(currentAssignee, onAssign) {
  openModal("Assign / 指派負責人", (body, close) => {
    const form = h("form", {}, body);
    const l = h("label", { class: "f" }, form, "Username / 使用者名稱");
    const inp = h("input", { value: currentAssignee || "", placeholder: "Leave empty to unassign / 留空則取消指派", list: "assigneelist" }, l);
    const dl = h("datalist", { id: "assigneelist" }, form);
    const names = new Set([principal.username]);
    for (const u of usersCache) if (!u.disabled) names.add(u.username);
    for (const i of queueItems) if (i.triage.assignee) names.add(i.triage.assignee);
    for (const c of casesCache) if (c.assignee) names.add(c.assignee);
    for (const n of names) h("option", { value: n }, dl);
    const brow = h("div", { class: "row" }, form);
    brow.append(h("button", {}, null, "Save / 儲存"), btn("Unassign / 取消指派", async () => { close(); await onAssign(null); }, "secondary"), btn("Cancel / 取消", close, "secondary"));
    inp.focus();
    form.onsubmit = async (e) => { e.preventDefault(); close(); await onAssign(inp.value.trim() || null); };
  });
}

async function showAlert(id) {
  current = id;
  if (currentView === "alertsview") setHash("alertsview", id);
  for (const tr of $("queue").querySelectorAll("tr.pick")) tr.classList.toggle("sel", tr.dataset.id === id);
  const box = $("alertdetail");
  box.replaceChildren(h("div", { class: "muted" }, null, "Loading alert… / 載入告警中…"));
  let i;
  try { i = await api("GET", "/alerts/fired/" + encodeURIComponent(id)); }
  catch (e) { if (current === id) box.textContent = e.message; return; }
  if (current !== id) return;
  if (!ruleById.size) {
    try {
      const rules = await api("GET", "/alerts/rules");
      rulesCache = rules;
      ruleById = new Map(rules.map((r) => [r.id, r]));
    } catch (_) {}
  }
  const a = i.alert, t = i.triage;
  const rMeta = a.rule_id ? ruleById.get(a.rule_id) : null;
  const sources = itemSourceTypes(i);
  box.replaceChildren();
  const titleRow = h("div", { class: "row", style: "margin-top:0" }, box);
  titleRow.append(sev(a.severity), statusTag(t.status, t.status));
  if (t.disposition) titleRow.append(statusTag(t.disposition));
  if (isDecoyAlert(i)) h("span", { class: "tag decoy" }, titleRow, "Decoy (Honeytoken) / 誘餌告警");
  if (isHuntAlert(i)) h("span", { class: "tag hunt" }, titleRow, "Hunt lead / 獵捕線索");
  if (t.escalation) h("span", { class: "tag err" }, titleRow, "Escalated / 已升級");
  for (const st of sources.slice(0, 3)) h("span", { class: "tag neutral" }, titleRow, sourceShort(st));
  h("h3", {}, box, a.rule_name);
  if (a.description) h("div", { class: "muted", style: "margin-bottom:6px; white-space:pre-wrap" }, box, a.description);

  const ruleLink = a.rule_id
    ? isHuntAlert(i)
      ? (() => {
          const lk = h("a", {}, null, `View hunt (${a.rule_id.slice(5)}) / 查看獵捕任務 (${a.rule_id.slice(5)})`);
          lk.onclick = () => navigate("huntingview", a.rule_id.slice(5));
          return lk;
        })()
      : isCheckAlert(i)
      ? (() => {
          const lk = h("a", {}, null, "View finding / 查看發現");
          lk.onclick = () => openChecks("findings", checkFindingId(a));
          return lk;
        })()
      : (() => {
          const lk = h("a", {}, null, "View rule / 查看規則");
          lk.onclick = () => navigate("rulesview", a.rule_id);
          return lk;
        })()
    : "—";
  const caseLink = t.case_id ? (() => {
    const lk = h("a", {}, null, t.case_id);
    lk.onclick = () => navigate("casesview", t.case_id);
    return lk;
  })() : "—";

  const pairs = [];
  if (a.entity) pairs.push(["About / 對象", renderEntityChip(a.entity)]);
  if (a.context) {
    const c = a.context;
    const bits = [c.name, c.importance + " " + c.kind];
    if (c.owner) bits.push("owner " + c.owner);
    if (c.role) bits.push("role " + c.role);
    pairs.push(["Inventory / 資產清冊", bits.join(" · ")]);
  }
  if (a.attack && a.attack.length) pairs.push(["ATT&CK", attackChips(a.attack)]);
  if (a.summary_of) pairs.push(["Summary / 彙整", `${a.summary_of} hosts, users or IPs / 個主機、使用者或 IP`]);
  pairs.push(
    ["Fired / 觸發", when(a.fired_at) + " (" + relTime(a.fired_at) + ")"],
    ["Window / 時間窗", when(a.window_from) + " – " + when(a.window_to)],
    ["Rows / 筆數", String(a.row_count) + (a.truncated ? "+" : "")],
    ["Sources / 日誌來源", sources.join(", ") || "—"],
    ["Rule / 規則", ruleLink]
  );
  if (rMeta && rMeta.origin) pairs.push(["Origin / 規則來源", rMeta.origin]);
  pairs.push(
    ["Assignee / 負責人", t.assignee || "—"],
    ["Case / 案件", caseLink],
    ["Updated / 更新", t.updated_by ? t.updated_by + " · " + when(t.updated) : "—"]
  );
  kv(box, pairs);

  renderAiInvestigationCard(box, collectAlertAiRuns(i), { escalation: t.escalation, title: "AI Investigation / AI 調查結果" });

  if (canWrite()) {
    const r = h("div", { class: "row" }, box);
    if (t.assignee !== principal.username) r.append(btn("Assign to me / 指派給我", () => triage(id, { assignee: principal.username }), "secondary sm"));
    r.append(btn("Assign… / 指派", () => promptAssigneeModal(t.assignee, (who) => triage(id, { assignee: who })), "secondary sm"));
    if (t.status === "new") r.append(btn("Acknowledge / 確認", () => triage(id, { status: "acknowledged" }), "secondary sm"));
    if (t.status === "closed") r.append(btn("Reopen / 重新開啟", () => triage(id, { status: "acknowledged" }), "secondary sm"));
    if (canInvestigate && !isCheckAlert(i)) r.append(investigateButton("/alerts/fired/" + encodeURIComponent(id) + "/investigate", () => showAlert(id), $("aerror"), "alert:" + id));
    if (t.status !== "closed") {
      const r2 = h("div", { class: "row" }, box);
      h("span", { class: "muted" }, r2, "Close as / 關閉為:");
      for (const [d, label] of DISPOSITIONS) r2.append(btn(label, () => triage(id, { status: "closed", disposition: d }), "secondary sm"));
    }
  }

  const open = btn("Open in search / 在搜尋中開啟", () => {
    setMode("sql");
    $("sql").value = windowSql(a);
    texts.sql = $("sql").value;
    navigate("app");
  }, "secondary sm");
  // A check's alert rests on an inventory, not on events. / 檢查告警的依據是清單，不是事件。
  if (!isCheckAlert(i)) h("div", { class: "row" }, box).append(open);

  if (a.columns.length) {
    const w = h("div", { class: "table-wrap", style: "max-height:240px" }, box);
    const tb = h("table", {}, w);
    const bd = tableHead(tb, a.columns);
    for (const row of a.rows) {
      const tr = bd.insertRow();
      row.forEach((v, ci) => {
        const txt = v === null ? "" : (typeof v === "object" ? JSON.stringify(v) : String(v));
        const td = h("td", { title: txt }, tr, txt);
        if (txt.length > 36 || typeof v === "object") {
          td.className = "cell-click";
          td.onclick = () => inspectCell(a.columns[ci], v);
        }
      });
    }
  }

  await drawResponses(box, id);

  h("strong", { style: "display:block; margin-top:12px" }, box, "Notes / 備註");
  const ul = h("ul", { class: "timeline" }, box);
  for (const n of t.notes || []) {
    const li = h("li", {}, ul);
    h("div", { class: "muted" }, li, n.by + " · " + when(n.at));
    renderMarkdown(li, n.text);
  }
  if (!(t.notes || []).length) h("li", { class: "muted" }, ul, "No notes yet / 暫無備註");
  if (canWrite()) {
    const ta = h("textarea", { "aria-label": "Add a note / 新增備註", placeholder: "Add a note / 新增備註", style: "min-height:64px; margin-top:8px" }, box);
    h("div", { class: "row" }, box).append(btn("Add note / 新增", () => ta.value.trim() && triage(id, { note: ta.value }), "sm"));
  }
}

function openCreateCaseModal(alertIds) {
  openModal("New case / 新建案件", (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Title / 標題");
    const tIn = h("input", { required: true, placeholder: "Incident title / 案件標題" }, l1);
    const l2 = h("label", { class: "f" }, form, "Description (optional) / 描述（選填）");
    const dIn = h("textarea", { style: "min-height:70px", placeholder: "Summary / 案件摘要" }, l2);
    const r = h("div", { class: "row" }, form);
    const l3 = h("label", { class: "f", style: "flex:1" }, r, "Severity / 級別");
    const sevSel = h("select", {}, l3);
    h("option", { value: "" }, sevSel, alertIds.length ? "Auto (from alerts) / 自動（依最高告警）" : "Medium / 中");
    for (const s of ["critical", "high", "medium", "low", "info"]) h("option", { value: s }, sevSel, SEV_LABELS[s] || s);
    const l4 = h("label", { class: "f", style: "flex:1" }, r, "Assignee / 負責人");
    const asgIn = h("input", { value: principal.username }, l4);
    if (alertIds.length) h("div", { class: "muted", style: "margin-top:8px" }, form, `Linking ${alertIds.length} alert(s) / 將關聯 ${alertIds.length} 筆告警`);
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, "Create case / 建立案件");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    tIn.focus();
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      msg.textContent = "";
      try {
        const c = await api("POST", "/cases", {
          title: tIn.value.trim(),
          description: dIn.value.trim(),
          severity: sevSel.value || null,
          assignee: asgIn.value.trim() || null,
          alert_ids: alertIds,
        });
        picked.clear();
        close();
        navigate("casesview", c.id);
        toast("Case created / 案件已建立", "ok");
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  });
}
$("newcase").onclick = () => openCreateCaseModal([...picked]);
$("cnew").onclick = () => openCreateCaseModal([]);

