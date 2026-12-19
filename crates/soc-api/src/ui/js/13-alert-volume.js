// ---- Alert volume / 告警量 ----
// The zone for day boundaries follows the chart time-zone preference (chartTz). / 日期邊界的時區沿用圖表時區偏好。
function volumeZone() {
  if (chartTz !== "local") return "UTC";
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch (_) { return "UTC"; }
}
function syncTzButtons() {
  const t = "TZ: " + (chartTz === "local" ? "Local" : "UTC");
  $("charttz").textContent = t;
  $("rvtz").textContent = t;
}
$("charttz").addEventListener("click", () => { syncTzButtons(); if (!$("rulesview").hidden) reloadVolume(); });
$("rvtz").onclick = () => $("charttz").click();
syncTzButtons();
$("rdays").value = String(rdays);
$("rdays").onchange = () => { rdays = +$("rdays").value; savePref("soc_rdays", String(rdays)); reloadVolume(); };
$("rsort").value = rsort;
$("rsort").onchange = () => { rsort = $("rsort").value; savePref("soc_rsort", rsort); renderRulesTable(); };

// Never throws: a failure is kept as a message for the volume card. / 不會拋出例外；失敗訊息顯示於告警量卡片。
async function fetchVolume() {
  const seq = ++volumeSeq;
  let v = null, err = "";
  try { v = await api("GET", `/alerts/volume?days=${rdays}&tz=${encodeURIComponent(volumeZone())}`); }
  catch (e) { err = e.message; }
  if (seq !== volumeSeq) return;
  volumeData = v;
  volumeError = err;
  volumeByRule = new Map(v ? v.rules.map((r) => [r.rule_id, r]) : []);
}

async function reloadVolume() {
  await fetchVolume();
  renderVolume();
  renderRulesTable();
  const r = ruleById.get(currentRuleId);
  if (r) drawRuleVolume(r);
}

// Whole percent of closed alerts that were benign or false positives; null when none is closed. / 已結案告警中正常或誤報的百分比；無結案時為 null。
function noisePct(c) {
  const closed = c.true_positive + c.benign + c.false_positive;
  return closed ? Math.round((c.benign + c.false_positive) * 100 / closed) : null;
}

function localDate(t, zone) {
  const p = {};
  for (const x of new Intl.DateTimeFormat("en-CA", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(new Date(t))) p[x.type] = x.value;
  return { date: `${p.year}-${p.month}-${p.day}`, time: `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}` };
}

// When the history was rotated inside the window: the first local day that is fully kept, and when it starts. / 歷史已輪替時：完整保留的第一天及保留起點。
function volumeKept(v) {
  if (!v.kept_since || Date.parse(v.kept_since) <= Date.parse(v.from)) return null;
  return localDate(v.kept_since, v.tz);
}

const plural = (n, one, many) => n === 1 ? one : many;

function volumeChart(box, days, counts, opts) {
  const W = opts.w, H = opts.h, m = { l: 30, r: 6, t: 8, b: 20 };
  const n = days.length, max = Math.max(1, ...counts);
  const ticks = niceTicks(max, 3), top = ticks[ticks.length - 1];
  const y = (v) => m.t + (H - m.t - m.b) * (1 - v / top);
  const slot = (W - m.l - m.r) / n, bw = Math.max(2, slot * 0.7);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Alerts per day / 每日告警數" });
  for (const t of ticks) {
    svgEl("line", { x1: m.l, x2: W - m.r, y1: y(t), y2: y(t), stroke: "var(--grid)" }, svg);
    svgEl("text", { x: m.l - 6, y: y(t) + 4, "text-anchor": "end" }, svg, fmtNum(t));
  }
  days.forEach((d, i) => {
    const v = counts[i], x = m.l + i * slot, low = opts.incomplete && opts.incomplete(d);
    const g = svgEl("g", {}, svg);
    const hit = svgEl("rect", { x, y: m.t, width: slot, height: H - m.t - m.b, fill: "transparent" }, g);
    const noun = plural(v, "alert", "alerts");
    svgEl("title", {}, hit, low
      ? `${d}: ${v} ${noun} (history incomplete) / ${d}: ${v} 個告警（歷史不完整）`
      : `${d}: ${v} ${noun} / ${d}: ${v} 個告警`);
    if (!v) return;
    const a = { x: x + (slot - bw) / 2, y: y(v), width: bw, height: y(0) - y(v), rx: 2, fill: "var(--c1)", "pointer-events": "none" };
    if (low) Object.assign(a, { "fill-opacity": 0.3, stroke: "var(--c1)", "stroke-dasharray": "3 2" });
    svgEl("rect", a, g);
  });
  svgEl("text", { x: m.l, y: H - 5, "text-anchor": "start" }, svg, days[0]);
  if (n > 1) svgEl("text", { x: W - m.r, y: H - 5, "text-anchor": "end" }, svg, days[n - 1]);
  box.appendChild(svg);
}

// Alerts, average per day and busiest day, then how they were closed. Each part is its own bilingual label. / 各項各自為雙語標籤。
function volumeSummary(box, c, days) {
  const d = h("div", { class: "vsum" }, box);
  const item = (t) => h("span", {}, d, t);
  const avg = (c.alerts / Math.max(c.active_days, 1)).toFixed(1);
  const top = Math.max(0, ...c.per_day), at = days[c.per_day.indexOf(top)];
  item(`${c.alerts} ${plural(c.alerts, "alert", "alerts")} in ${days.length} days / ${days.length} 天內 ${c.alerts} 個告警`);
  item(`${avg} per day / 平均每日 ${avg} 個`);
  item(top ? `Busiest ${at} (${top}) / 最多 ${at}（${top}）` : "Busiest day: none / 最忙的一天：無");
  item(`${c.open} open / ${c.open} 未結`);
  item(`${c.true_positive} true positive / ${c.true_positive} 真實威脅`);
  item(`${c.benign} benign / ${c.benign} 正常`);
  item(`${c.false_positive} false positive / ${c.false_positive} 誤報`);
}

function renderVolume() {
  const box = $("rvbody");
  box.replaceChildren();
  const v = volumeData;
  if (!v) {
    if (volumeError) h("div", { class: "err" }, box, volumeError);
    else h("div", { class: "muted" }, box, "Loading… / 載入中…");
    return;
  }
  const kept = volumeKept(v);
  const wrap = h("div", { class: "vchart" }, box);
  volumeChart(wrap, v.days, v.total.per_day, { w: 800, h: 150, incomplete: kept && ((d) => d < kept.date) });
  volumeSummary(box, v.total, v.days);
  h("div", { class: "muted", style: "margin-top:4px" }, box, `Days are in ${v.tz} time. / 日期以 ${v.tz} 時區計算。`);
  if (kept) h("div", { class: "muted" }, box, `Alerts before ${kept.time} are no longer kept, so earlier days may be low. / ${kept.time} 之前的告警已不再保留，較早的日期可能偏低。`);
}

// A tiny bar per day; days without alerts are a thin line. At most 84 px wide, so 30 days fit the table too.
// 每天一根小柱；沒有告警的日子為細線。寬度最多 84 px，30 天也放得進表格。
function sparkline(perDay) {
  const n = perDay.length, gap = 1, H = 18, W = Math.min(84, n * 6), max = Math.max(1, ...perDay);
  const bw = (W - gap * (n - 1)) / n;
  const svg = svgEl("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, "aria-hidden": "true" });
  perDay.forEach((v, i) => {
    const bh = v ? Math.max(2, Math.round(v / max * (H - 2))) : 1;
    svgEl("rect", { x: i * (bw + gap), y: H - bh, width: bw, height: bh, fill: v ? "var(--c1)" : "var(--line)" }, svg);
  });
  return svg;
}

function noiseTitle(c) {
  return `TP ${c.true_positive} · benign ${c.benign} · FP ${c.false_positive} · open ${c.open} / 真實威脅 ${c.true_positive} · 正常 ${c.benign} · 誤報 ${c.false_positive} · 未結 ${c.open} 個`;
}

function ruleHeads() {
  const n = volumeData ? volumeData.days.length : rdays;
  const noise = h("span", { title: "Share of closed alerts that were benign or false positives / 已結案告警中屬於正常活動或誤報的比例" }, null, "Noise / 雜訊");
  return ["On / 啟用", "Severity / 級別", "Name / 規則名稱", "Origin & Pack / 來源與規則包", `Alerts, ${n} days / 近 ${n} 天告警`, noise, "Last run / 上次執行"];
}

// A rule's bars and counts in its detail pane. / 規則詳情中的每日柱狀圖與數量。
function drawRuleVolume(r) {
  const box = $("rulevol");
  if (!box) return;
  box.replaceChildren();
  const head = h("div", { class: "subcard-head" }, box);
  h("strong", {}, head, "Alerts per day / 每日告警數");
  head.append(btn("Show these alerts / 查看這些告警", () => {
    alertRuleNext = { id: r.id, name: r.name };
    for (const id of ["fstatus", "fseverity", "fassignee", "fsearch"]) $(id).value = "";
    alertFilterCat = ""; alertFilterSource = ""; $("fsource").value = "";
    navigate("alertsview");
  }, "secondary sm"));
  const v = volumeData;
  if (!v) {
    h("div", { class: volumeError ? "err" : "muted" }, box, volumeError || "Loading… / 載入中…");
    return;
  }
  const c = volumeByRule.get(r.id) || { alerts: 0, per_day: v.days.map(() => 0), open: 0, true_positive: 0, benign: 0, false_positive: 0, active_days: v.total.active_days };
  const kept = volumeKept(v);
  volumeChart(h("div", { class: "vchart" }, box), v.days, c.per_day, { w: 360, h: 110, incomplete: kept && ((d) => d < kept.date) });
  volumeSummary(box, c, v.days);
}

function renderRulesTable() {
  const t = $("rulelist");
  const items = rulesCache.filter(ruleMatchesFilters);
  const vol = (r) => volumeByRule.get(r.id);
  const count = (r) => (vol(r) ? vol(r).alerts : 0);
  const noise = (r) => (vol(r) ? noisePct(vol(r)) : null) ?? -1;
  if (rsort === "name") items.sort((a, b) => a.name.localeCompare(b.name));
  else if (rsort === "noise") items.sort((a, b) => noise(b) - noise(a) || count(b) - count(a) || a.name.localeCompare(b.name));
  else items.sort((a, b) => count(b) - count(a) || a.name.localeCompare(b.name));
  const enabledCount = rulesCache.filter((r) => r.enabled).length;
  const failCount = rulesCache.filter((r) => r.enabled && r.state.last_error).length;
  const decoyCount = rulesCache.filter(isDecoyRule).length;
  $("rstats").textContent =
    `${rulesCache.length} rules / ${rulesCache.length} 條規則 · ${enabledCount} enabled / ${enabledCount} 已啟用` +
    (decoyCount ? ` · ${decoyCount} decoy / ${decoyCount} 誘餌` : "") +
    (failCount ? ` · ${failCount} failing / ${failCount} 錯誤` : "");

  const body = tableHead(t, ruleHeads());
  for (const r of items) {
    const tr = makePickRow(body, currentRuleId === r.id, () => showRule(r.id), { "data-id": r.id });
    const dotCell = h("td", {}, tr);
    dotCell.append(statusTag(r.enabled ? "on" : "off", r.enabled ? "ok" : ""));
    h("td", {}, tr).append(sev(r.severity));
    const nameCell = h("td", { title: r.name, style: "font-weight:500" }, tr, r.name);
    if (r.mode === "test") nameCell.append(" ", modeTag(r));
    const origCell = h("td", { title: r.origin || "" }, tr);
    const ob = ruleOriginBadge(r);
    const origRow = h("div", { class: "badge-row" }, origCell);
    h("span", { class: "tag " + ob.cls }, origRow, ob.label);
    for (const pk of rulePacks(r)) {
      if (PACK_BADGES[pk]) h("span", { class: "tag " + PACK_BADGES[pk][1] }, origRow, PACK_BADGES[pk][0]);
    }
    const rv = vol(r);
    const alertCell = h("td", {}, tr);
    if (!volumeData) alertCell.textContent = "—";
    else if (!rv) alertCell.textContent = "0";
    else {
      const sp = h("span", { class: "spark" }, alertCell);
      sp.append(sparkline(rv.per_day));
      h("span", {}, sp, String(rv.alerts));
    }
    const pct = rv ? noisePct(rv) : null;
    const noiseCell = h("td", rv ? { title: noiseTitle(rv) } : {}, tr, pct === null ? "—" : pct + "%");
    const lastCell = h("td", {}, tr);
    if (r.state.last_error) lastCell.append(statusTag("error", "err"));
    else if (r.state.last_run) lastCell.append(timeCell(r.state.last_run));
    else lastCell.textContent = "—";
  }
  if (!items.length) {
    const hasFilter = $("rsearch").value.trim() || $("rorigin").value || $("rstate").value || $("rsev").value;
    const reset = hasFilter
      ? btn("Clear filters / 清除篩選", () => { $("rsearch").value = ""; $("rorigin").value = ""; $("rstate").value = ""; $("rsev").value = ""; renderRulesTable(); }, "secondary xs")
      : null;
    renderEmptyRow(body, 7, "No matching rules / 沒有符合的規則", reset);
  }
}

async function loadRules() {
  $("rerror").textContent = "";
  if (!rulesCache.length) {
    const body = tableHead($("rulelist"), ruleHeads());
    renderEmptyRow(body, 7, "Loading rules… / 載入規則中…");
    renderVolume();
  }
  try {
    const [rules, chans] = await Promise.all([
      api("GET", "/alerts/rules"),
      api("GET", "/alerts/channels").catch(() => []),
      fetchVolume(),
    ]);
    rulesCache = rules;
    ruleById = new Map(rules.map((r) => [r.id, r]));
    channelsCache = chans;
    renderVolume();
    renderRulesTable();
    if (ruleById.has(currentRuleId)) drawRuleVolume(ruleById.get(currentRuleId));
  } catch (e) { $("rerror").textContent = e.message; }
}
for (const id of ["rsearch", "rorigin", "rstate", "rsev"]) $(id).oninput = $(id).onchange = renderRulesTable;
$("rrefresh").onclick = loadRules;

function ruleModal(existing) {
  openModal(existing ? "Edit rule / 編輯規則" : "New alert rule / 新建告警規則", (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Name / 名稱");
    const nameIn = h("input", { required: true, value: existing ? existing.name : "" }, l1);
    const l2 = h("label", { class: "f" }, form, "Description (optional) / 說明（選填）");
    const descIn = h("input", { value: (existing && existing.description) || "" }, l2);
    const l3 = h("label", { class: "f" }, form, "SQL (can use $window_start and $window_end) / SQL（可使用 $window_start 與 $window_end）");
    const sqlIn = h("textarea", { required: true, style: "min-height:110px" }, l3);
    sqlIn.value = existing ? existing.sql : "SELECT time, actor_user_name, src_endpoint_ip, message\nFROM events\nWHERE time > now() - INTERVAL '1 day'\n  AND received_time >= $window_start AND received_time < $window_end\n  AND status = 'Failure'";
    const r = h("div", { class: "row" }, form);
    const l4 = h("label", { class: "f", style: "flex:1" }, r, "Severity / 級別");
    const sevSel = h("select", {}, l4);
    for (const s of ["critical", "high", "medium", "low", "info"]) h("option", { value: s }, sevSel, SEV_LABELS[s] || s);
    sevSel.value = existing ? existing.severity : "medium";
    const l5 = h("label", { class: "f", style: "flex:1" }, r, "Interval (s, 60-86400) / 週期（秒）");
    const intIn = h("input", { type: "number", min: 60, max: 86400, value: existing ? existing.interval_secs : 300 }, l5);
    const l6 = h("label", { class: "f", style: "flex:1" }, r, "Threshold (> rows) / 閾值（筆數）");
    const thrIn = h("input", { type: "number", min: 0, value: existing ? existing.threshold : 0 }, l6);
    const l7 = h("label", { class: "f", style: "flex:1" }, r, "Throttle (s) / 抑制（秒）");
    const throtIn = h("input", { type: "number", min: 0, max: 604800, value: existing ? existing.throttle_secs : 0 }, l7);

    const chSelected = new Set(existing ? existing.channels : []);
    if (channelsCache.length) {
      h("div", { class: "muted", style: "margin-top:10px; font-weight:500" }, form, "Notification channels / 通知管道");
      const crow = h("div", { class: "row" }, form);
      for (const ch of channelsCache) {
        const lbl = h("label", { class: "c", style: "margin:0" }, crow);
        const cb = h("input", { type: "checkbox", value: ch.name }, lbl);
        cb.checked = chSelected.has(ch.name);
        cb.onchange = () => cb.checked ? chSelected.add(ch.name) : chSelected.delete(ch.name);
        h("span", {}, lbl, `${ch.name} (${ch.type})`);
      }
    }
    const ntRow = h("div", { class: "row" }, form);
    const ntL1 = h("label", { class: "f", style: "flex:2" }, ntRow, "First-seen key columns (optional, comma-separated) / 首次出現鍵欄位（選填，以逗號分隔）");
    const ntFields = h("input", { value: existing && existing.new_terms ? existing.new_terms.fields.join(", ") : "", placeholder: "actor_user_name, api_operation" }, ntL1);
    const ntL2 = h("label", { class: "f", style: "flex:1" }, ntRow, "History (days) / 歷史天數");
    const ntDays = h("input", { type: "number", min: 1, max: 90, value: existing && existing.new_terms ? existing.new_terms.history_days : 30 }, ntL2);
    const enLbl = h("label", { class: "c" }, form);
    const enCb = h("input", { type: "checkbox" }, enLbl);
    enCb.checked = existing ? existing.enabled : true;
    h("span", {}, enLbl, "Enabled / 啟用");
    const modeLbl = h("label", { class: "c" }, form);
    const modeCb = h("input", { type: "checkbox" }, modeLbl);
    modeCb.checked = existing ? existing.mode === "test" : false;
    h("span", {}, modeLbl, "Test mode: keep alerts, notify no one / 測試模式：保留告警，不發通知");

    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, existing ? "Save / 儲存" : "Create / 建立");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      msg.textContent = "";
      const payload = {
        name: nameIn.value.trim(),
        description: descIn.value.trim() || null,
        sql: sqlIn.value,
        interval_secs: +intIn.value,
        threshold: +thrIn.value,
        severity: sevSel.value,
        channels: [...chSelected],
        throttle_secs: +throtIn.value,
        enabled: enCb.checked,
        mode: modeCb.checked ? "test" : "live",
        new_terms: ntFields.value.trim()
          ? { fields: ntFields.value.split(",").map((s) => s.trim()).filter(Boolean), history_days: +ntDays.value }
          : null,
        // Kept as they are: the form does not edit them. / 表單不編輯這些欄位，原樣保留。
        attack: existing ? existing.attack || [] : [],
        tags: existing ? existing.tags || [] : [],
        source_types: existing ? existing.source_types || [] : [],
      };
      try {
        const saved = existing
          ? await api("PUT", "/alerts/rules/" + encodeURIComponent(existing.id), payload)
          : await api("POST", "/alerts/rules", payload);
        close();
        await loadRules();
        retroOffer = saved.id;
        showRule(saved.id);
        toast(existing ? "Rule updated / 規則已更新" : "Rule created / 規則已建立", "ok");
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  }, true);
}
$("rnew").onclick = () => ruleModal(null);

async function showRule(id) {
  currentRuleId = id;
  if (currentView === "rulesview") setHash("rulesview", id);
  for (const tr of $("rulelist").querySelectorAll("tr.pick")) tr.classList.toggle("sel", tr.dataset.id === id);
  const box = $("ruledetail");
  box.replaceChildren(h("div", { class: "muted" }, null, "Loading rule… / 載入規則中…"));
  let r;
  try { r = await api("GET", "/alerts/rules/" + encodeURIComponent(id)); }
  catch (e) { if (currentRuleId === id) box.textContent = e.message; return; }
  if (currentRuleId !== id) return;
  box.replaceChildren();
  const top = h("div", { class: "row", style: "margin-top:0" }, box);
  top.append(sev(r.severity), statusTag(r.enabled ? "enabled" : "disabled", r.enabled ? "ok" : ""));
  const ob = ruleOriginBadge(r);
  h("span", { class: "tag " + ob.cls }, top, ob.label);
  for (const pk of rulePacks(r)) {
    if (PACK_BADGES[pk]) h("span", { class: "tag " + PACK_BADGES[pk][1] }, top, PACK_BADGES[pk][0]);
  }
  h("h3", {}, box, r.name);
  if (r.description) h("div", { class: "muted", style: "white-space:pre-wrap; margin-bottom:6px" }, box, r.description);
  if (r.state.last_error) h("div", { class: "banner err" }, box, I18N.join(": ", "Last error / 最近錯誤", r.state.last_error));

  // The time and the row count are separate text nodes: a long local time such as "12/10/2026, 11:47:12 PM"
  // in front of " / " would push the Chinese past the 24 characters the splitter looks ahead, and the raw
  // two-language text (with the key) would show. / 時間與筆數分成兩個文字節點：像「12/10/2026, 11:47:12 PM」
  // 這樣的長時間若放在「 / 」前，中文會超出拆分器向前檢查的 24 字元，畫面便顯示帶金鑰的原始雙語文字。
  const lastRunCell = (time, n) => { const c = h("span"); c.append(time, " ", `(${n} rows) / (${n} 筆)`); return c; };
  const sources = extractSqlSources(r.sql);
  // A short name keeps the Chinese within the 24 characters the label marker looks ahead. / 短名稱讓中文落在標記器向前檢查的 24 字元內。
  const lastRows = r.state.last_row_count ?? 0;
  const pairs = [
    ["Interval / 週期", r.interval_secs + "s"],
    ["Threshold / 閾值", "> " + r.threshold + " row(s) / > " + r.threshold + " 筆"],
    ["Throttle / 抑制", r.throttle_secs + "s"],
    ["Channels / 通知管道", (r.channels || []).join(", ") || "—"],
    ["Sources / 日誌來源", sources.join(", ") || "—"],
    ["Origin / 來源", r.origin || "Custom / 自訂"],
    ...(r.attack && r.attack.length ? [["ATT&CK", attackChips(r.attack)]] : []),
    ...(r.new_terms ? [["First seen / 首次出現", firstSeenText(r)]] : []),
    ["Runs / 執行次數", `${r.state.runs} (fires ${r.state.fires}, suppressed ${r.state.suppressed}) / ${r.state.runs}（觸發 ${r.state.fires}，抑制 ${r.state.suppressed}）`],
    ["Last run / 上次執行", r.state.last_run ? lastRunCell(when(r.state.last_run), lastRows) : "—"],
    ["Last fired / 上次觸發", r.state.last_fired ? when(r.state.last_fired) : "—"],
  ];
  kv(box, pairs);
  h("div", { class: "subcard", id: "rulevol" }, box);
  drawRuleVolume(r);
  ruleLifecycle(box, r);

  if (r.correlation) {
    const corr = r.correlation;
    const cCard = h("div", { class: "subcard" }, box);
    h("div", { class: "subcard-head" }, cCard).append(h("strong", {}, null, "Sigma Correlation / Sigma 關聯設定"), h("span", { class: "tag hunt" }, null, corr.kind));
    const cPairs = [
      ["Window / 時間窗", (corr.timespan_secs || 0) + "s"],
      ["Group by / 分組欄位", (corr.group_by || []).join(", ") || "—"],
    ];
    if (corr.field) cPairs.push(["Field / 比對欄位", corr.field]);
    if (corr.condition) cPairs.push(["Condition / 條件", corr.condition]);
    kv(cCard, cPairs);
    if (corr.rules && corr.rules.length) {
      const rRow = h("div", { class: "badge-row" }, cCard);
      h("span", { class: "muted" }, rRow, "Rules / 關聯規則:");
      for (const rid of corr.rules) {
        const lr = ruleById.get(rid);
        rRow.append(btn(lr ? lr.name : rid, () => showRule(rid), "secondary xs"));
      }
    }
  }

  if (isDecoyRule(r)) {
    h("div", { class: "banner warn", style: "margin:6px 0" }, box, "Decoy (honeytoken) rule: managed from [decoys] config and kept enabled; cannot be disabled in the UI. / 誘餌（Honeytoken）規則：由 [decoys] 設定檔管理且維持啟用，無法在此停用。");
  } else if (r.origin) {
    h("div", { class: "muted", style: "margin:4px 0" }, box, "Managed rule (from Sigma/config): toggle on/off or dry-run here; edit the source file to change its logic. / 託管規則（來自 Sigma 或設定檔）：可在此啟停或測試；規則邏輯須於來源檔案修改。");
  }

  const acts = h("div", { class: "row" }, box);
  const testOut = h("div", {}, box);
  if (canWrite()) {
    if (!isDecoyRule(r) || !r.enabled) {
      acts.append(btn(r.enabled ? "Disable / 停用" : "Enable / 啟用", async () => {
        try {
          await api("POST", "/alerts/rules/" + encodeURIComponent(r.id) + "/" + (r.enabled ? "disable" : "enable"));
          await loadRules();
          showRule(r.id);
        } catch (e) { $("rerror").textContent = e.message; }
      }, "secondary sm"));
    }
    acts.append(btn("Test now / 立即測試", async () => {
      testOut.replaceChildren(h("div", { class: "muted" }, null, "Testing… / 測試中…"));
      try {
        const res = await api("POST", "/alerts/rules/" + encodeURIComponent(r.id) + "/test");
        testOut.replaceChildren();
        h("div", { class: "banner " + (res.would_fire ? "warn" : "ok") }, testOut,
          (res.would_fire ? "Would fire / 會觸發" : "No match / 未命中") + ` · ${res.row_count}${res.truncated ? "+" : ""} rows · ${res.elapsed_ms} ms`);
        if (res.columns && res.columns.length && res.rows.length) {
          const w = h("div", { class: "table-wrap", style: "max-height:200px" }, testOut);
          const tb = h("table", {}, w);
          const bd = tableHead(tb, res.columns);
          for (const row of res.rows) {
            const tr = bd.insertRow();
            for (const v of row) h("td", { title: String(v ?? "") }, tr, v === null ? "" : (typeof v === "object" ? JSON.stringify(v) : String(v)));
          }
        }
      } catch (e) { testOut.replaceChildren(h("div", { class: "err" }, null, e.message)); }
    }, "sm"));
    if (!r.origin) {
      acts.append(btn("Edit / 編輯", () => ruleModal(r), "secondary sm"));
      acts.append(btn("Delete / 刪除", () => {
        confirmModal("Delete rule / 刪除規則", `Delete rule "${r.name}"? / 刪除規則「${r.name}」？`, async () => {
          await api("DELETE", "/alerts/rules/" + encodeURIComponent(r.id));
          currentRuleId = null;
          box.replaceChildren(h("span", { class: "muted" }, null, "Pick a rule / 選擇一條規則"));
          loadRules();
        }, true);
      }, "danger sm"));
    }
  }
  acts.append(btn("Open in search / 在搜尋中開啟", () => {
    const now = new Date(), from = new Date(now.getTime() - 86400e3);
    setMode("sql");
    $("sql").value = r.sql.split("$window_start").join("'" + from.toISOString() + "'").split("$window_end").join("'" + now.toISOString() + "'");
    texts.sql = $("sql").value;
    navigate("app");
  }, "secondary sm"));
  if (sources.length === 1) {
    acts.append(btn("Open in Discover / 在日誌瀏覽中開啟", () => {
      dfilters = [{ field: "source_type", value: sources[0], negate: false, disabled: false }];
      $("dquery").value = "";
      drawPills();
      if (typeof renderDiscoverSourceChips === "function") renderDiscoverSourceChips();
      navigate("discoverview");
    }, "secondary sm"));
  }

  h("strong", { style: "display:block; margin-top:10px" }, box, "SQL");
  h("pre", { class: "sql" }, box, r.sql);
}

