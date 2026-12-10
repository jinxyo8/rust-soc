// ---- Threat Hunting / 威脅獵捕 ----
function collectHuntLeadsAndCases(alerts, cases, hunts) {
  huntLeadsByRule = new Map();
  huntCasesByRule = new Map();
  const alertById = new Map();
  for (const i of alerts || []) {
    if (i && i.alert) {
      alertById.set(i.alert.id, i);
      if (typeof i.alert.rule_id === "string" && i.alert.rule_id.startsWith("hunt:")) {
        const name = i.alert.rule_id.slice(5);
        if (!huntLeadsByRule.has(name)) huntLeadsByRule.set(name, []);
        huntLeadsByRule.get(name).push(i);
      }
    }
  }
  for (const c of cases || []) {
    const linkedHunts = new Set();
    for (const a of c.alerts || []) {
      if (typeof a.rule_id === "string" && a.rule_id.startsWith("hunt:")) {
        linkedHunts.add(a.rule_id.slice(5));
      }
    }
    for (const name of linkedHunts) {
      if (!huntCasesByRule.has(name)) huntCasesByRule.set(name, []);
      huntCasesByRule.get(name).push(c);
    }
  }
  return alertById;
}

function huntCasesFor(name) {
  const map = new Map();
  for (const c of huntCasesByRule.get(name) || []) map.set(c.id, c);
  for (const lead of huntLeadsByRule.get(name) || []) {
    const cid = lead && lead.triage ? lead.triage.case_id : null;
    if (cid && !map.has(cid)) map.set(cid, { id: cid, title: "Case " + cid.slice(0, 8), severity: lead.alert.severity, status: "open" });
  }
  return [...map.values()];
}

function renderHuntTable() {
  const t = $("huntlist");
  if (!t) return;
  const q = $("hsearch").value.trim().toLowerCase();
  const filt = $("hfilter").value;
  const items = huntsCache.filter((entry) => {
    const hObj = entry.hunt, lr = entry.last_run;
    const leads = huntLeadsByRule.get(hObj.name) || [];
    const hasLead = leads.length > 0 || Boolean(lr && lr.lead);
    if (q && !hObj.name.toLowerCase().includes(q) && !(hObj.hypothesis || "").toLowerCase().includes(q)) return false;
    if (filt === "scheduled" && !(hObj.every_hours > 0)) return false;
    if (filt === "manual" && hObj.every_hours > 0) return false;
    if (filt === "with_leads" && !hasLead) return false;
    if (filt === "review" && !(lr && lr.review)) return false;
    return true;
  });

  const schedCount = huntsCache.filter((e) => e.hunt.every_hours > 0).length;
  const reviewCount = huntsCache.filter((e) => e.last_run && e.last_run.review).length;
  const totalLeads = huntsCache.reduce((acc, e) => {
    const n = (huntLeadsByRule.get(e.hunt.name) || []).length;
    return acc + (n || (e.last_run && e.last_run.lead ? 1 : 0));
  }, 0);
  $("hstats").textContent = `${huntsCache.length} hunt(s) / ${huntsCache.length} 項任務 · ${schedCount} scheduled / ${schedCount} 已排程 · ${totalLeads} lead(s) / ${totalLeads} 線索` + (reviewCount ? ` · ${reviewCount} need review / ${reviewCount} 待審閱` : "");
  if ($("huntreviewcount")) {
    $("huntreviewcount").textContent = reviewCount;
    show("huntreviewcount", reviewCount > 0);
  }

  const body = tableHead(t, ["Hunt & Schedule / 任務與排程", "Severity / 級別", "Hypothesis / 獵捕假設", "Last run / 上次執行", "Leads & Cases / 線索與案件", "Action / 操作"]);
  for (const entry of items) {
    const hObj = entry.hunt, lr = entry.last_run;
    const leads = huntLeadsByRule.get(hObj.name) || [];
    const cases = huntCasesFor(hObj.name);
    const running = huntRunsInFlight.has(hObj.name);
    const tr = makePickRow(body, currentHuntName === hObj.name, () => showHunt(hObj.name), { "data-name": hObj.name });

    const nameCell = h("td", {}, tr);
    h("div", { style: "font-weight:600" }, nameCell, hObj.name);
    const schRow = h("div", { class: "badge-row", style: "margin-top:2px" }, nameCell);
    h("span", { class: "tag " + (hObj.every_hours > 0 ? "accent" : "neutral") }, schRow,
      hObj.every_hours > 0 ? `Every ${hObj.every_hours}h / 每 ${hObj.every_hours} 小時` : "On request / 僅手動");
    h("span", { class: "muted" }, schRow, `${hObj.lookback_hours}h lookback / 回溯 ${hObj.lookback_hours}h`);

    h("td", {}, tr).append(sev(hObj.severity));
    h("td", { title: hObj.hypothesis, style: "white-space:normal; min-width:180px; max-width:340px" }, tr, hObj.hypothesis);

    const lrCell = h("td", {}, tr);
    if (running) {
      lrCell.append(statusTag("running", "running"));
    } else if (!lr) {
      h("span", { class: "muted" }, lrCell, "Never run / 尚未執行");
    } else {
      const lrTop = h("div", { class: "badge-row" }, lrCell);
      lrTop.append(timeCell(lr.at));
      if (lr.verdict && VERDICT_META[lr.verdict]) h("span", { class: "tag " + VERDICT_META[lr.verdict].cls }, lrTop, VERDICT_META[lr.verdict].label);
      if (lr.review) h("span", { class: "tag warn" }, lrTop, "Review / 需審閱");
      if (lr.error) h("span", { class: "tag err", title: lr.error }, lrTop, "Error / 錯誤");
      if (!lr.finished) h("span", { class: "tag warn" }, lrTop, "Incomplete / 未完成");
      if (lr.by) h("div", { class: "muted" }, lrCell, lr.by);
    }

    const leadCell = h("td", {}, tr);
    const leadRow = h("div", { class: "badge-row" }, leadCell);
    const leadCount = leads.length || (lr && lr.lead ? 1 : 0);
    if (leadCount) {
      const newestLeadId = leads[0] ? leads[0].alert.id : (lr ? lr.lead : null);
      leadRow.append(btn(`${leadCount} lead(s) / ${leadCount} 條線索`, (e) => {
        e.stopPropagation();
        if (newestLeadId) { $("fstatus").value = ""; navigate("alertsview", newestLeadId); }
      }, "secondary xs", `Open latest lead for ${hObj.name} / 開啟 ${hObj.name} 最新線索`));
      for (const cs of cases.slice(0, 2)) {
        leadRow.append(btn("Case / 案件", (e) => {
          e.stopPropagation();
          navigate("casesview", cs.id);
        }, "secondary xs", `Open case ${cs.id} / 開啟案件 ${cs.id}`));
      }
      if (cases.length > 2) h("span", { class: "muted" }, leadRow, `+${cases.length - 2}`);
    } else {
      h("span", { class: "muted" }, leadCell, "0 leads / 無線索");
    }

    const actCell = h("td", {}, tr);
    if (canWrite()) {
      const rb = btn(running ? "Running… / 執行中…" : "Run / 執行", (e) => {
        e.stopPropagation();
        runHuntNow(hObj.name);
      }, "secondary xs", `Run hunt ${hObj.name} / 執行獵捕 ${hObj.name}`);
      rb.disabled = running || (catalog !== null && !canInvestigate);
      if (catalog !== null && !canInvestigate) rb.title = "Enable AI under Settings first / 請先在設定啟用 AI";
      actCell.append(rb);
    } else {
      h("span", { class: "muted" }, actCell, "—");
    }
  }
  if (!items.length) {
    const reset = (q || filt)
      ? btn("Clear filters / 清除篩選", () => { $("hsearch").value = ""; $("hfilter").value = ""; renderHuntTable(); }, "secondary xs")
      : null;
    renderEmptyRow(body, 6, huntsCache.length ? "No matching hunts / 沒有符合的獵捕任務" : "No hunts configured / 尚未設定任何獵捕任務", reset);
  }
}

async function loadHunts() {
  if (!$("huntingview")) return;
  $("herror").textContent = "";
  show("haioff", catalog !== null && !canInvestigate);
  if (!huntsCache.length) {
    const body = tableHead($("huntlist"), ["Hunt & Schedule / 任務與排程", "Severity / 級別", "Hypothesis / 獵捕假設", "Last run / 上次執行", "Leads & Cases / 線索與案件", "Action / 操作"]);
    renderEmptyRow(body, 6, "Loading hunts… / 載入獵捕任務中…");
  }
  try {
    const [hunts, alerts, cases] = await Promise.all([
      api("GET", "/hunts"),
      api("GET", "/alerts/fired?limit=1000").catch(() => []),
      api("GET", "/cases?limit=200").catch(() => []),
    ]);
    huntsCache = hunts;
    const alertById = collectHuntLeadsAndCases(alerts, cases, hunts);
    const missingLeadIds = hunts
      .map((e) => e.last_run && e.last_run.lead)
      .filter((id) => id && !alertById.has(id));
    if (missingLeadIds.length) {
      const extra = await Promise.all(missingLeadIds.slice(0, 20).map((id) => api("GET", "/alerts/fired/" + encodeURIComponent(id)).catch(() => null)));
      for (const item of extra) {
        if (item && item.alert && typeof item.alert.rule_id === "string" && item.alert.rule_id.startsWith("hunt:")) {
          const name = item.alert.rule_id.slice(5);
          if (!huntLeadsByRule.has(name)) huntLeadsByRule.set(name, []);
          huntLeadsByRule.get(name).push(item);
        }
      }
    }
    renderHuntTable();
  } catch (e) { $("herror").textContent = e.message; }
}

async function runHuntNow(name) {
  if (huntRunsInFlight.has(name)) return;
  $("herror").textContent = "";
  huntRunsInFlight.add(name);
  renderHuntTable();
  if (currentHuntName === name) showHunt(name);
  try {
    const res = await api("POST", "/hunts/" + encodeURIComponent(name) + "/run");
    if (res && res.investigation) huntLastInv.set(name, res.investigation);
    if (res && res.run && res.run.lead) {
      toast(`Hunt "${name}" finished and filed lead / 獵捕「${name}」完成並建立線索`, "ok");
    } else {
      toast(`Hunt "${name}" finished / 獵捕「${name}」執行完成`, "ok");
    }
  } catch (e) {
    $("herror").textContent = e.message;
  } finally {
    huntRunsInFlight.delete(name);
  }
  await loadHunts();
  if (currentHuntName === name) await showHunt(name);
  loadSummary();
}

async function showHunt(name) {
  currentHuntName = name;
  if (currentView === "huntingview") setHash("huntingview", name);
  for (const tr of $("huntlist").querySelectorAll("tr.pick")) tr.classList.toggle("sel", tr.dataset.name === name);
  const box = $("huntdetail");
  if (!huntsCache.length) {
    box.replaceChildren(h("div", { class: "muted" }, null, "Loading hunt… / 載入獵捕任務中…"));
    return;
  }
  const entry = huntsCache.find((e) => e.hunt.name === name);
  if (!entry) {
    box.replaceChildren(h("span", { class: "muted" }, null, "Hunt not found / 找不到指定的獵捕任務"));
    return;
  }
  const hObj = entry.hunt, lr = entry.last_run;
  const running = huntRunsInFlight.has(name);
  box.replaceChildren(h("div", { class: "muted" }, null, "Loading hunt leads… / 載入線索中…"));

  const [ruleLeads, allCases] = await Promise.all([
    api("GET", "/alerts/fired?rule_id=" + encodeURIComponent("hunt:" + name) + "&limit=100").catch(() => huntLeadsByRule.get(name) || []),
    casesCache.length ? Promise.resolve(casesCache) : api("GET", "/cases?limit=200").catch(() => []),
  ]);
  if (currentHuntName !== name) return;

  const leadsMap = new Map();
  for (const l of ruleLeads) leadsMap.set(l.alert.id, l);
  if (lr && lr.lead && !leadsMap.has(lr.lead)) {
    const one = await api("GET", "/alerts/fired/" + encodeURIComponent(lr.lead)).catch(() => null);
    if (one && one.alert) leadsMap.set(one.alert.id, one);
  }
  if (currentHuntName !== name) return;
  const leads = [...leadsMap.values()].sort((a, b) => Date.parse(b.alert.fired_at) - Date.parse(a.alert.fired_at));

  const caseMap = new Map();
  for (const cs of allCases || []) {
    if ((cs.alerts || []).some((a) => a.rule_id === "hunt:" + name)) caseMap.set(cs.id, cs);
  }
  for (const l of leads) {
    const cid = l.triage && l.triage.case_id;
    if (cid && !caseMap.has(cid)) {
      caseMap.set(cid, { id: cid, title: "Case " + cid.slice(0, 8), severity: l.alert.severity, status: "open" });
    }
  }
  const cases = [...caseMap.values()];

  box.replaceChildren();
  const top = h("div", { class: "row", style: "margin-top:0" }, box);
  top.append(sev(hObj.severity));
  h("span", { class: "tag " + (hObj.every_hours > 0 ? "accent" : "neutral") }, top,
    hObj.every_hours > 0 ? `Scheduled · Every ${hObj.every_hours}h / 排程 · 每 ${hObj.every_hours} 小時` : "On request / 僅手動");
  if (running) top.append(statusTag("running", "running"));
  if (lr && lr.review) h("span", { class: "tag warn" }, top, "Needs review / 需審閱");
  if (lr && lr.verdict && VERDICT_META[lr.verdict]) h("span", { class: "tag " + VERDICT_META[lr.verdict].cls }, top, VERDICT_META[lr.verdict].label);

  h("h3", {}, box, hObj.name);
  h("div", { class: "subcard" }, box, hObj.hypothesis);

  const pairs = [
    ["Schedule / 排程", hObj.every_hours > 0 ? `Every ${hObj.every_hours} hours / 每 ${hObj.every_hours} 小時` : "On request only / 僅手動執行"],
    ["Lookback / 回溯視窗", `${hObj.lookback_hours} hours / ${hObj.lookback_hours} 小時`],
    ["Last run / 上次執行", lr ? when(lr.at) + " (" + relTime(lr.at) + ")" : "Never run / 尚未執行"],
    ["Run by / 執行者", lr ? lr.by : "—"],
    ["Verdict / 結論", lr && lr.verdict && VERDICT_META[lr.verdict] ? VERDICT_META[lr.verdict].label : (lr ? "None / 無" : "—")],
    ["Leads filed / 已建立線索", String(leads.length)],
  ];
  if (lr && lr.lead) {
    const lk = h("a", {}, null, lr.lead);
    lk.onclick = () => { $("fstatus").value = ""; navigate("alertsview", lr.lead); };
    pairs.push(["Latest lead / 最新線索", lk]);
  }
  kv(box, pairs);

  if (lr && lr.error) {
    h("div", { class: "banner err" }, box, I18N.join(": ", "Last run error / 上次執行錯誤", lr.error));
  }
  if (lr && lr.review) {
    h("div", { class: "banner warn" }, box, "Flagged for human review / 已標記為需人工審閱");
  }

  if (canWrite()) {
    const r = h("div", { class: "row" }, box);
    const rb = btn(running ? "Running hunt… / 獵捕執行中…" : "Run hunt now / 立即執行獵捕", () => runHuntNow(hObj.name), "sm");
    rb.disabled = running || (catalog !== null && !canInvestigate);
    if (catalog !== null && !canInvestigate) rb.title = "Enable AI under Settings first / 請先在設定啟用 AI";
    r.append(rb);
  }

  const inv = huntLastInv.get(name);
  if (inv) {
    renderAiInvestigationCard(box, [normalizeInvestigation(inv, { at: lr ? lr.at : inv.ended, by: lr ? lr.by : inv.provider })], {
      title: "Latest Hunt Investigation / 本次獵捕 AI 調查報告",
    });
  }

  h("strong", { style: "display:block; margin-top:12px" }, box, `Leads created by this hunt / 由此獵捕建立的線索 (${leads.length})`);
  const leadUl = h("ul", { class: "slist" }, box);
  for (const lead of leads) {
    const li = h("li", {}, leadUl);
    const left = h("div", { style: "min-width:0; flex:1" }, li);
    const link = h("a", { style: "display:block" }, left, lead.alert.rule_name + " · " + when(lead.alert.fired_at));
    link.onclick = () => { $("fstatus").value = ""; navigate("alertsview", lead.alert.id); };
    const sub = h("div", { class: "badge-row", style: "margin-top:2px" }, left);
    sub.append(statusTag(lead.triage.status, lead.triage.status));
    if (lead.triage.case_id) {
      sub.append(btn("Case / 案件", () => navigate("casesview", lead.triage.case_id), "secondary xs"));
    }
    const aiS = summarizeAlertAi(lead);
    if (aiS.verdict && VERDICT_META[aiS.verdict]) {
      h("span", { class: "tag " + VERDICT_META[aiS.verdict].cls }, sub, VERDICT_META[aiS.verdict].label);
    }
    const right = h("span", { style: "display:inline-flex; gap:4px; align-items:center; flex-shrink:0" }, li);
    right.append(sev(lead.alert.severity));
  }
  if (!leads.length) h("li", { class: "muted" }, leadUl, "No leads filed yet / 尚未建立線索");

  h("strong", { style: "display:block; margin-top:12px" }, box, `Linked Cases / 關聯案件 (${cases.length})`);
  const caseUl = h("ul", { class: "slist" }, box);
  for (const cs of cases) {
    const li = h("li", {}, caseUl);
    const link = h("a", {}, li, cs.title || cs.id);
    link.onclick = () => navigate("casesview", cs.id);
    const right = h("span", { style: "display:inline-flex; gap:4px; align-items:center; flex-shrink:0" }, li);
    if (cs.severity) right.append(sev(cs.severity));
    if (cs.status) right.append(statusTag(cs.status, cs.status));
  }
  if (!cases.length) h("li", { class: "muted" }, caseUl, "No linked cases / 暫無關聯案件");
}

if ($("hsearch")) $("hsearch").oninput = renderHuntTable;
if ($("hfilter")) $("hfilter").onchange = renderHuntTable;
if ($("hrefresh")) $("hrefresh").onclick = loadHunts;

