// Rule lifecycle on the Rules page (ADR 0037): test or live mode, versions with a diff and restore, and retrohunts.
// 規則生命週期（ADR 0037）：測試或正式模式、版本（差異與還原）、回溯搜尋。

// The rule a retrohunt is offered for after it was saved. / 儲存後提議回溯的規則。
let retroOffer = null;
// Polls a running retrohunt. / 輪詢執行中的回溯。
let retroTimer = null;

const DEF_FIELDS = ["name", "description", "sql", "interval_secs", "threshold", "severity", "channels", "throttle_secs", "group_by", "attack", "tags", "source_types", "mode", "correlation"];

function modeTag(r) {
  return r.mode === "test"
    ? h("span", { class: "tag warn", title: "Test mode: alerts are kept, nobody is notified / 測試模式：保留告警，不發通知" }, null, "Test / 測試")
    : h("span", { class: "tag ok" }, null, "Live / 正式");
}

async function ruleAction(r, path, body, done) {
  try {
    await api("POST", "/alerts/rules/" + encodeURIComponent(r.id) + path, body);
    await loadRules();
    showRule(r.id);
    if (done) toast(done, "ok");
  } catch (e) { $("rerror").textContent = e.message; }
}

// Mode, versions and retrohunts below a rule's details. / 規則詳情下方的模式、版本與回溯。
function ruleLifecycle(box, r) {
  const card = h("div", { class: "subcard" }, box);
  const head = h("div", { class: "subcard-head" }, card);
  h("strong", {}, head, "Mode / 模式");
  head.append(modeTag(r));
  const vol = typeof volumeByRule !== "undefined" ? volumeByRule.get(r.id) : null;
  const testCount = vol ? vol.test || 0 : 0;
  const days = volumeData ? volumeData.days.length : 0;
  if (r.mode === "test" || testCount) {
    const p = h("div", { class: "muted" }, card);
    p.append(`${testCount} test alerts in ${days} days / ${days} 天內 ${testCount} 則測試告警`, " ");
    p.append(btn("Show test alerts / 查看測試告警", () => {
      alertRuleNext = { id: r.id, name: r.name };
      for (const id of ["fstatus", "fseverity", "fassignee", "fsearch"]) $(id).value = "";
      navigate("alertsview");
    }, "secondary xs"));
  }
  if (canWrite()) {
    const row = h("div", { class: "row" }, card);
    if (r.mode === "test") {
      row.append(btn("Promote to live / 轉為正式", () => ruleAction(r, "/mode", { mode: "live" }, "Rule is live / 規則已轉為正式"), "sm"));
    } else {
      row.append(btn("Switch to test / 轉為測試", () => ruleAction(r, "/mode", { mode: "test" }, "Rule is in test mode / 規則已轉為測試"), "secondary sm"));
    }
  }
  drawVersions(h("div", { class: "subcard" }, box), r);
  drawRetrohunts(h("div", { class: "subcard", id: "ruleretro" }, box), r);
}

function defValue(v) {
  if (v === null || v === undefined) return "—";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

// What changed between two versions, field by field. / 兩個版本間逐欄位的差異。
function versionDiff(prev, cur) {
  const out = h("div", { class: "vdiff" });
  let n = 0;
  for (const f of DEF_FIELDS) {
    const a = defValue(prev && prev.definition[f]);
    const b = defValue(cur.definition[f]);
    if (a === b) continue;
    n++;
    h("div", { class: "vdiff-field" }, out, f);
    h("pre", { class: "vdiff-old" }, out, a);
    h("pre", { class: "vdiff-new" }, out, b);
  }
  if (!n) h("div", { class: "muted" }, out, "No change / 沒有變更");
  return out;
}

async function drawVersions(card, r) {
  const head = h("div", { class: "subcard-head" }, card);
  h("strong", {}, head, "Versions / 版本");
  h("span", { class: "muted" }, head, "v" + (r.version || 1));
  let vs;
  try { vs = await api("GET", "/alerts/rules/" + encodeURIComponent(r.id) + "/versions"); }
  catch (e) { h("div", { class: "err" }, card, e.message); return; }
  const t = h("table", {}, h("div", { class: "table-wrap", style: "max-height:220px" }, card));
  const body = tableHead(t, ["Version / 版本", "Change / 變更", "By / 修改者", "When / 時間", ""]);
  const diffBox = h("div", {}, card);
  for (const v of [...vs].reverse()) {
    const tr = body.insertRow();
    h("td", {}, tr, "v" + v.version + (v.restored_from ? ` (← v${v.restored_from})` : ""));
    h("td", {}, tr, v.change);
    h("td", {}, tr, v.by);
    h("td", {}, tr).append(timeCell(v.at));
    const acts = h("td", {}, tr);
    const prev = vs.find((x) => x.version < v.version && vs.every((y) => !(y.version < v.version && y.version > x.version)));
    acts.append(btn("Diff / 差異", () => {
      diffBox.replaceChildren(h("div", { class: "muted" }, null, `v${prev ? prev.version : 0} → v${v.version}`), versionDiff(prev, v));
    }, "secondary xs"));
    if (canWrite() && !r.origin && v.version !== r.version) {
      acts.append(" ", btn("Restore / 還原", () => {
        confirmModal("Restore version / 還原版本", `Bring back v${v.version} as a new version? / 以 v${v.version} 建立新版本？`, async () => {
          await ruleAction(r, "/versions/" + v.version + "/restore", null, "Version restored / 版本已還原");
        });
      }, "secondary xs"));
    }
  }
}

function isoDaysAgo(n) { return new Date(Date.now() - n * 86400e3).toISOString(); }

async function startRetrohunt(r, days) {
  try {
    await api("POST", "/alerts/rules/" + encodeURIComponent(r.id) + "/retrohunt", { from: isoDaysAgo(days), to: new Date().toISOString() });
    retroOffer = null;
    drawRetrohunts($("ruleretro"), r);
  } catch (e) { toast(e.message, "err"); }
}

async function drawRetrohunts(card, r) {
  if (!card) return;
  clearTimeout(retroTimer);
  card.replaceChildren();
  const head = h("div", { class: "subcard-head" }, card);
  h("strong", {}, head, "Retrohunt / 回溯搜尋");
  if (canWrite()) {
    if (retroOffer === r.id) {
      const b = h("div", { class: "banner ok" }, card, "Saved. Run it over the last 7 days? / 已儲存，要回溯最近 7 天嗎？");
      b.append(" ", btn("Run / 執行", () => startRetrohunt(r, 7), "sm"));
    }
    head.append(btn("Last 7 days / 回溯最近 7 天", () => startRetrohunt(r, 7), "secondary xs"));
  }
  let runs;
  try { runs = await api("GET", "/retrohunts"); }
  catch (e) { h("div", { class: "err" }, card, e.message); return; }
  const mine = runs.find((x) => x.rule_id === r.id);
  if (!mine) {
    h("div", { class: "muted" }, card, "No retrohunt yet. Alerts it finds notify no one. / 尚無回溯，結果不會發出通知。");
    return;
  }
  const run = await api("GET", "/retrohunts/" + encodeURIComponent(mine.id)).catch(() => mine);
  if (currentRuleId !== r.id) return;
  const pct = run.windows_total ? Math.round((100 * run.windows_done) / run.windows_total) : 0;
  kv(card, [
    ["State / 狀態", run.state === "running" ? `${run.state} ${pct}%` : run.state],
    ["Range / 範圍", `${when(run.from)} → ${when(run.to)}`],
    ["Rule version / 規則版本", run.rule_version ? "v" + run.rule_version : "—"],
    ["Alerts / 告警", String(run.alert_count)],
  ]);
  if (run.error) h("div", { class: "err" }, card, run.error);
  if (run.state === "running") {
    if (canWrite()) card.append(btn("Cancel / 取消", async () => {
      try { await api("POST", "/retrohunts/" + encodeURIComponent(run.id) + "/cancel"); } catch (_) {}
    }, "secondary xs"));
    retroTimer = setTimeout(() => { if (currentRuleId === r.id) drawRetrohunts($("ruleretro"), r); }, 1000);
    return;
  }
  if ((run.alerts || []).length) {
    const t = h("table", {}, h("div", { class: "table-wrap", style: "max-height:220px" }, card));
    const body = tableHead(t, ["Fired / 觸發時間", "Entity / 實體", "Rows / 筆數"]);
    for (const a of run.alerts) {
      const tr = body.insertRow();
      h("td", {}, tr).append(timeCell(a.fired_at));
      h("td", {}, tr, a.entity || "—");
      h("td", {}, tr, String(a.row_count));
    }
  }
}

// A first-seen rule's key, history and memory (ADR 0038). / 首次出現規則的鍵、歷史與記憶。
function firstSeenText(r) {
  const nt = r.new_terms;
  const keys = r.first_seen_keys ?? 0;
  const days = nt.history_days;
  const box = h("span");
  box.append(nt.fields.join(" + "), " ");
  box.append(`(${days} days, ${keys} keys) / （${days} 天，${keys} 個鍵）`);
  if (!r.state.terms_from) box.append(" ", h("span", { class: "tag warn" }, null, "Warming up / 學習中"));
  return box;
}
