// ---- Cases / 案件 ----
function caseOriginInfo(c) {
  const entities = c.entities || [];
  const tl = c.timeline || [];
  const autoCreated = c.created_by === "auto grouping";
  const autoJoined = tl.some((e) => e.by === "auto grouping" && e.event === "alerts_added");
  const autoRaised = tl.some((e) => e.by === "auto grouping" && e.event === "edited" && Array.isArray(e.fields) && e.fields.includes("severity"));
  const aiEscalated =
    c.created_by === "AI triage" ||
    tl.some((e) => e.by === "AI triage" || (e.event === "comment" && /^(AI escalation \/ |Escalated by AI triage)/.test(e.text || "")));
  const distinctRules = new Set((c.alerts || []).map((a) => a.rule_id || a.rule_name)).size;
  return {
    entities,
    autoCreated,
    autoJoined,
    isGrouped: autoCreated || autoJoined,
    autoRaised,
    aiEscalated,
    distinctRules,
  };
}

function caseMatchesFilters(c) {
  const q = $("csearch").value.trim().toLowerCase();
  const info = caseOriginInfo(c);
  if (q) {
    const hay = [c.title, c.assignee || "", c.id, c.created_by || "", ...info.entities].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }
  const orig = $("corigin") ? $("corigin").value : "";
  if (orig === "grouped" && !info.isGrouped) return false;
  if (orig === "escalated" && !info.aiEscalated) return false;
  if (orig === "manual" && (info.autoCreated || info.aiEscalated)) return false;
  return true;
}

// Priority 1 (act first) to 4, from severity and the inventory importance of what the case is about (ADR 0033).
// 優先級 1（最先處理）到 4，由嚴重級別與資產清冊中對象的重要性決定（ADR 0033）。
function priorityTag(c) {
  if (!c.priority) return "";
  const cls = { 1: "err", 2: "warn", 3: "accent", 4: "neutral" }[c.priority] || "neutral";
  const why = c.importance
    ? I18N.join(" ", "From severity and a / 依嚴重級別與", c.importance, "asset or identity / 重要性的資產或身份")
    : "From severity; not in the inventory / 依嚴重級別；不在資產清冊中";
  return h("span", { class: "tag " + cls, title: why }, null, "P" + c.priority);
}

function renderCaseTable() {
  const t = $("caselist");
  const items = casesCache.filter(caseMatchesFilters);
  const body = tableHead(t, ["Updated / 更新", "Severity / 級別", "Title & Grouping / 標題與歸組", "Status / 狀態", "Assignee / 負責人", "Alerts / 告警數"]);
  for (const c of items) {
    const info = caseOriginInfo(c);
    const tr = makePickRow(body, currentCaseId === c.id, () => showCase(c.id), { "data-id": c.id });
    h("td", {}, tr).append(timeCell(c.updated));
    h("td", {}, tr).append(sev(c.severity), " ", priorityTag(c));
    const titleCell = h("td", { title: c.title }, tr);
    h("div", { style: "font-weight:500" }, titleCell, c.title);
    if (info.isGrouped || info.aiEscalated || info.autoRaised || info.entities.length) {
      const brow = h("div", { class: "badge-row", style: "margin-top:2px" }, titleCell);
      if (info.autoCreated) h("span", { class: "tag accent" }, brow, "Auto-grouped / 自動歸組");
      else if (info.autoJoined) h("span", { class: "tag accent" }, brow, "Auto-joined / 自動歸併");
      if (info.aiEscalated) h("span", { class: "tag err" }, brow, "AI escalated / AI 升級");
      if (info.autoRaised) h("span", { class: "tag warn" }, brow, "Severity raised / 已升等");
      for (const ent of info.entities.slice(0, 2)) brow.append(renderEntityChip(ent));
      if (info.entities.length > 2) h("span", { class: "muted" }, brow, `+${info.entities.length - 2}`);
    }
    const st = h("td", {}, tr);
    st.append(statusTag(c.status, c.status));
    if (c.disposition) st.append(" ", statusTag(c.disposition));
    h("td", {}, tr, c.assignee || "");
    const alCell = h("td", {}, tr);
    const alBadge = h("span", { class: "tag neutral", title: `${c.alerts.length} alerts across ${info.distinctRules} rule(s) / 共 ${c.alerts.length} 筆告警、${info.distinctRules} 條規則` }, alCell, `${c.alerts.length}`);
    if (info.distinctRules > 1 || c.alerts.length > 1) {
      alCell.append(" ", h("span", { class: "muted" }, null, `${info.distinctRules} rules / ${info.distinctRules} 條規則`));
    } else if (!c.alerts.length) {
      alBadge.textContent = "0";
    }
  }
  if (!items.length) {
    const reset = (($("corigin") && $("corigin").value) || $("csearch").value.trim())
      ? btn("Clear filters / 清除篩選", () => { if ($("corigin")) $("corigin").value = ""; $("csearch").value = ""; renderCaseTable(); }, "secondary xs")
      : null;
    renderEmptyRow(body, 6, "No matching cases / 沒有符合的案件", reset);
  }
}

let caseLimit = PAGE_STEP;

async function loadCases() {
  $("cerror").textContent = "";
  if (!casesCache.length) {
    const body = tableHead($("caselist"), ["Updated / 更新", "Severity / 級別", "Title & Grouping / 標題與歸組", "Status / 狀態", "Assignee / 負責人", "Alerts / 告警數"]);
    renderEmptyRow(body, 6, "Loading cases… / 載入案件中…");
  }
  const q = new URLSearchParams({ limit: String(caseLimit) });
  const st = $("cstatus").value;
  if (st) q.set("status", st); else q.set("open", "true");
  const asg = $("cassignee").value;
  if (asg) q.set("assignee", asg === "me" ? principal.username : asg);
  try {
    const page = await apiPage("GET", "/cases?" + q);
    casesCache = page.data;
    truncBanner("ctrunc", page.data.length, page.total, caseLimit, ["cases", "案件"], (n) => { caseLimit = n; loadCases(); });
    renderCaseTable();
  } catch (e) { $("cerror").textContent = e.message; }
  loadSummary();
  loadCaseMetrics();
}
$("cstatus").onchange = () => { caseLimit = PAGE_STEP; loadCases(); };
$("cassignee").onchange = () => { caseLimit = PAGE_STEP; loadCases(); };
if ($("corigin")) $("corigin").onchange = renderCaseTable;
$("csearch").oninput = renderCaseTable;
$("crefresh").onclick = loadCases;

async function changeCase(id, path, method, body) {
  try {
    await api(method, "/cases/" + encodeURIComponent(id) + path, body);
    await showCase(id);
    loadCases();
  } catch (e) { $("cerror").textContent = e.message; }
}

function eventText(e) {
  switch (e.event) {
    case "created": return "opened the case / 建立了案件";
    case "comment": return e.text;
    case "status": return I18N.join(": ", "status / 狀態", I18N.join(" → ", STATUS_LABELS[e.from] || e.from, STATUS_LABELS[e.to] || e.to));
    case "assigned": return I18N.join(": ", "assigned to / 指派給", e.to || "nobody / 無人");
    case "edited": return I18N.join(": ", "edited / 已編輯", e.fields.join(", "));
    case "alerts_added": return I18N.join(": ", "added alerts / 新增告警", e.ids.length);
    case "alerts_removed": return I18N.join(": ", "removed alerts / 移除告警", e.ids.length);
    case "evidence_added": return I18N.join(": ", "alert kept matching, rows now / 告警持續命中，目前筆數", e.rows);
    case "template_applied": return I18N.join(": ", "response plan / 回應計畫", `${e.name} (${e.tasks})`);
    case "task": return I18N.join(": ", "task / 任務", `${e.task}. ${e.title} → ${(TASK_STATUS.find((x) => x[0] === e.status) || [e.status, e.status])[1]}${e.owner ? " (" + e.owner + ")" : ""}`);
    default: return e.event;
  }
}

function editCaseModal(c) {
  openModal("Edit case / 編輯案件", (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Title / 標題");
    const tIn = h("input", { value: c.title, required: true }, l1);
    const l2 = h("label", { class: "f" }, form, "Description / 描述");
    const dIn = h("textarea", { style: "min-height:80px" }, l2);
    dIn.value = c.description || "";
    const l3 = h("label", { class: "f" }, form, "Severity / 級別");
    const sSel = h("select", {}, l3);
    for (const s of ["critical", "high", "medium", "low", "info"]) h("option", { value: s }, sSel, SEV_LABELS[s] || s);
    sSel.value = c.severity;
    const l4 = h("label", { class: "f" }, form, "TLP (sharing) / TLP（分享）");
    const tlpSel = h("select", {}, l4);
    for (const v of TLP_LEVELS) h("option", { value: v }, tlpSel, "TLP:" + v.toUpperCase());
    tlpSel.value = c.tlp || "amber";
    const l5 = h("label", { class: "f" }, form, "PAP (actions) / PAP（行動）");
    const papSel = h("select", {}, l5);
    for (const v of PAP_LEVELS) h("option", { value: v }, papSel, "PAP:" + v.toUpperCase());
    papSel.value = c.pap || "amber";
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, "Save / 儲存");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    form.onsubmit = async (e) => {
      e.preventDefault();
      const patch = {};
      if (tIn.value.trim() !== c.title) patch.title = tIn.value.trim();
      if (dIn.value !== (c.description || "")) patch.description = dIn.value;
      if (sSel.value !== c.severity) patch.severity = sSel.value;
      if (tlpSel.value !== (c.tlp || "amber")) patch.tlp = tlpSel.value;
      if (papSel.value !== (c.pap || "amber")) patch.pap = papSel.value;
      if (!Object.keys(patch).length) { close(); return; }
      sub.disabled = true;
      try {
        await api("PATCH", "/cases/" + encodeURIComponent(c.id), patch);
        close();
        await showCase(c.id);
        loadCases();
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  });
}

async function addAlertToCaseModal(c) {
  let avail = [];
  try {
    const all = await api("GET", "/alerts/fired?limit=100");
    avail = all.filter((i) => !i.triage.case_id);
  } catch (_) {}
  openModal("Add alert to case / 新增告警至案件", (body, close) => {
    const form = h("form", {}, body);
    let sel = null;
    if (avail.length) {
      const l = h("label", { class: "f" }, form, "Unlinked recent alerts / 未關聯的最近告警");
      sel = h("select", {}, l);
      h("option", { value: "" }, sel, "Select an alert… / 選擇一筆告警…");
      for (const i of avail) h("option", { value: i.alert.id }, sel, `[${i.alert.severity}] ${i.alert.rule_name} (${when(i.alert.fired_at)})`);
    }
    const l2 = h("label", { class: "f" }, form, "Or paste alert ID / 或輸入告警 ID");
    const idIn = h("input", { placeholder: "alert id" }, l2);
    if (sel) sel.onchange = () => { if (sel.value) idIn.value = sel.value; };
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    brow.append(h("button", {}, null, "Add / 新增"), btn("Cancel / 取消", close, "secondary"));
    form.onsubmit = async (e) => {
      e.preventDefault();
      const aid = idIn.value.trim();
      if (!aid) return;
      try {
        await api("POST", "/cases/" + encodeURIComponent(c.id) + "/alerts", { add: [aid] });
        close();
        await showCase(c.id);
        loadCases();
      } catch (err) { msg.textContent = err.message; }
    };
  });
}

async function showCase(id) {
  currentCaseId = id;
  if (currentView === "casesview") setHash("casesview", id);
  for (const tr of $("caselist").querySelectorAll("tr.pick")) tr.classList.toggle("sel", tr.dataset.id === id);
  const box = $("casedetail");
  box.replaceChildren(h("div", { class: "muted" }, null, "Loading case… / 載入案件中…"));
  let c, caseAlertItems;
  try {
    [c, caseAlertItems] = await Promise.all([
      api("GET", "/cases/" + encodeURIComponent(id)),
      api("GET", "/alerts/fired?case_id=" + encodeURIComponent(id) + "&limit=200").catch(() => []),
    ]);
  } catch (e) { if (currentCaseId === id) box.textContent = e.message; return; }
  if (currentCaseId !== id) return;

  const info = caseOriginInfo(c);
  const alertItemById = new Map((caseAlertItems || []).map((x) => [x.alert.id, x]));
  box.replaceChildren();

  const top = h("div", { class: "row", style: "margin-top:0" }, box);
  top.append(sev(c.severity), priorityTag(c), statusTag(c.status, c.status), tlpTag("TLP", c.tlp), tlpTag("PAP", c.pap));
  if (c.disposition) top.append(statusTag(c.disposition));
  if (info.autoCreated) h("span", { class: "tag accent" }, top, "Auto-grouped / 自動歸組");
  else if (info.autoJoined) h("span", { class: "tag accent" }, top, "Auto-joined / 自動歸併");
  if (info.aiEscalated) h("span", { class: "tag err" }, top, "AI escalated / AI 升級");
  if (info.autoRaised) h("span", { class: "tag warn" }, top, "Severity raised / 自動升等");
  h("span", { class: "tag neutral" }, top, `${c.alerts.length} alert(s) / ${c.alerts.length} 筆告警 · ${info.distinctRules} rule(s) / ${info.distinctRules} 條規則`);

  h("h3", {}, box, c.title);
  if (c.description) h("div", { style: "white-space:pre-wrap; margin-bottom:6px" }, box, c.description);
  kv(box, [
    ["Assignee / 負責人", c.assignee || "—"],
    ["Opened / 建立", c.created_by + " · " + when(c.created)],
    ["Updated / 更新", when(c.updated) + " (" + relTime(c.updated) + ")"],
    ["Alert counts / 告警統計", `${c.alerts.length} alert(s) / ${c.alerts.length} 筆告警 · ${info.distinctRules} distinct rule(s) / ${info.distinctRules} 條規則`],
    ...(c.attack && c.attack.length ? [["ATT&CK", attackChips(c.attack)]] : []),
  ]);

  if (info.isGrouped || info.entities.length) {
    const gCard = h("div", { class: "subcard" }, box);
    const gHead = h("div", { class: "subcard-head" }, gCard);
    h("strong", {}, gHead, "Grouping & Key / 歸組原因與實體鍵");
    if (info.autoRaised) h("span", { class: "tag warn" }, gHead, "Severity raised by grouping / 多規則自動升等");
    const reasonParts = [];
    if (info.autoCreated) reasonParts.push("Automatically grouped related alerts sharing the same entity key within the grouping window. / 依相同實體鍵於時間窗內自動歸組建立。");
    else if (info.autoJoined) reasonParts.push("Additional alerts matching this case's entity key were automatically grouped here. / 後續相符實體鍵之告警已自動歸併至本案。");
    else if (info.aiEscalated) reasonParts.push("Opened via AI triage escalation with extracted entity keys for ongoing grouping. / 由 AI 研判升級建立並標記實體鍵以便後續歸組。");
    if (info.autoRaised) reasonParts.push("Multiple distinct detection rules fired; case severity was raised automatically. / 多條不同偵測規則命中，嚴重級別已自動提升。");
    if (reasonParts.length) h("div", { class: "muted" }, gCard, reasonParts.join(" "));
    if (info.entities.length) {
      const kRow = h("div", { class: "chip-bar", style: "margin-top:6px" }, gCard);
      h("span", { class: "muted" }, kRow, "Entities / 實體鍵:");
      for (const ent of info.entities) kRow.append(renderEntityChip(ent));
    }
  }

  // Collect structured AI investigation runs & escalation info across live run, case comments, and linked alerts
  const caseAiRuns = [];
  const liveCaseInv = liveInvCache.get("case:" + id);
  if (liveCaseInv) caseAiRuns.push(normalizeInvestigation(liveCaseInv));
  for (const e of c.timeline || []) {
    if (e.event === "comment") {
      const parsed = parseAiReportText(e.text, { at: e.at, by: e.by });
      if (parsed) {
        if (liveCaseInv && caseAiRuns[0] && Math.abs(Date.parse(e.at) - Date.parse(caseAiRuns[0].at)) < 15000 && parsed.specialist === caseAiRuns[0].specialist) {
          continue;
        }
        caseAiRuns.push(parsed);
      }
    }
  }
  let latestEsc = null;
  for (const item of caseAlertItems || []) {
    if (item.triage && item.triage.escalation) {
      if (!latestEsc || Date.parse(item.triage.escalation.at) > Date.parse(latestEsc.at)) {
        latestEsc = item.triage.escalation;
      }
    }
    for (const r of collectAlertAiRuns(item)) caseAiRuns.push(r);
  }
  renderAiInvestigationCard(box, caseAiRuns, { escalation: latestEsc, title: "AI Investigation & Escalation / AI 調查與升級結果" });
  caseWorkflow(box, c);

  if (canWrite()) {
    const r = h("div", { class: "row" }, box);
    if (c.assignee !== principal.username) r.append(btn("Assign to me / 指派給我", () => changeCase(id, "", "PATCH", { assignee: principal.username }), "secondary sm"));
    r.append(btn("Assign… / 指派", () => promptAssigneeModal(c.assignee, (who) => { if (who !== (c.assignee || null)) return changeCase(id, "", "PATCH", { assignee: who }); }), "secondary sm"));
    r.append(btn("Edit / 編輯", () => editCaseModal(c), "secondary sm"));
    r.append(btn("Report / 報告", () => downloadCaseReport(c), "secondary sm"));
    if (c.status === "open") r.append(btn("Start / 開始處理", () => changeCase(id, "", "PATCH", { status: "in_progress" }), "secondary sm"));
    if (canInvestigate) r.append(investigateButton("/cases/" + encodeURIComponent(id) + "/investigate", () => showCase(id), $("cerror"), "case:" + id));
    if (c.status === "closed") r.append(btn("Reopen / 重新開啟", () => changeCase(id, "", "PATCH", { status: "in_progress" }), "secondary sm"));
    else {
      const r2 = h("div", { class: "row" }, box);
      h("span", { class: "muted" }, r2, "Close as / 關閉為:");
      for (const [d, label] of DISPOSITIONS) r2.append(btn(label, () => changeCase(id, "", "PATCH", { status: "closed", disposition: d }), "secondary sm"));
    }
  }
  const alHead = h("div", { class: "row", style: "margin-top:12px" }, box);
  h("strong", {}, alHead, `Alerts / 告警 (${c.alerts.length})`);
  if (canWrite()) alHead.append(btn("+ Add / 新增", () => addAlertToCaseModal(c), "secondary xs"));
  const ul = h("ul", { class: "slist" }, box);
  for (const a of c.alerts) {
    const li = h("li", {}, ul);
    const left = h("div", { style: "min-width:0; flex:1" }, li);
    const link = h("a", { style: "display:block" }, left, a.rule_name + " · " + relTime(a.fired_at));
    link.onclick = () => { $("fstatus").value = ""; navigate("alertsview", a.id); };
    const matchedItem = alertItemById.get(a.id);
    const subTags = h("div", { class: "badge-row", style: "margin-top:2px" }, left);
    h("span", { class: "muted" }, subTags, `${a.row_count} row(s) / ${a.row_count} 筆`);
    if (matchedItem) {
      if (isDecoyAlert(matchedItem)) h("span", { class: "tag decoy" }, subTags, "Decoy / 誘餌");
      if (isHuntAlert(matchedItem)) h("span", { class: "tag hunt" }, subTags, "Hunt lead / 獵捕線索");
      const aiSum = summarizeAlertAi(matchedItem);
      if (aiSum.verdict && VERDICT_META[aiSum.verdict]) {
        h("span", { class: "tag " + VERDICT_META[aiSum.verdict].cls }, subTags, "AI: " + VERDICT_META[aiSum.verdict].label);
      }
      if (aiSum.escalated) h("span", { class: "tag err" }, subTags, "Escalated / 已升級");
    }
    const right = h("span", { style: "display:inline-flex; gap:4px; align-items:center; flex-shrink:0" }, li);
    right.append(sev(a.severity));
    if (canWrite()) right.append(btn("×", () => changeCase(id, "/alerts", "POST", { remove: [a.id] }), "secondary xs", `Remove ${a.rule_name} / 移除告警 ${a.rule_name}`));
  }
  if (!c.alerts.length) h("li", { class: "muted" }, ul, "None / 暫無");

  h("strong", { style: "display:block; margin-top:12px" }, box, "Timeline / 時間軸");
  const tl = h("ul", { class: "timeline" }, box);
  for (const e of c.timeline) {
    const li = h("li", {}, tl);
    h("div", { class: "muted" }, li, e.by + " · " + when(e.at));
    if (e.event === "comment") renderMarkdown(li, e.text);
    else h("div", {}, li, eventText(e));
  }
  if (canWrite()) {
    const ta = h("textarea", { "aria-label": "Comment / 新增評論", placeholder: "Comment / 評論", style: "min-height:64px; margin-top:8px" }, box);
    h("div", { class: "row" }, box).append(btn("Comment / 送出", () => ta.value.trim() && changeCase(id, "/comments", "POST", { text: ta.value }), "sm"));
  }
}

