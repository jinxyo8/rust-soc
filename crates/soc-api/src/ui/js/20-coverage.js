// ---- ATT&CK coverage / ATT&CK 覆蓋率 ----
// Tactics are columns and techniques cells, coloured by level: covered, blind (rules exist but are off or their log
// source is silent) or none. A technique's cell takes the best level of itself and its sub-techniques.
// 戰術為欄、技術為格，依等級著色：已覆蓋、盲點（有規則但停用或日誌來源無事件）、無規則；技術格取其本身與子技術的最佳等級。
let coverageData = null, coverageById = new Map(), coverageSubs = new Map(), coveragePick = null, coverageSeq = 0;

const LEVEL_LABELS = {
  covered: "Covered / 已覆蓋",
  blind: "Blind / 盲點",
  none: "No rule / 無規則",
};
const BLIND_LABELS = {
  disabled: "Disabled / 已停用",
  no_events: "No events from its log source in 7 days / 日誌來源 7 天內無事件",
};

function attackUrl(id) {
  return "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/";
}

async function loadCoverage(pick) {
  if (pick) coveragePick = pick;
  const seq = ++coverageSeq;
  $("cverror").textContent = "";
  if (!coverageData) $("cvmatrix").replaceChildren(h("div", { class: "muted" }, null, "Loading coverage… / 載入覆蓋率中…"));
  let c;
  try { c = await api("GET", "/coverage?days=" + encodeURIComponent($("cvdays").value)); }
  catch (e) { if (seq === coverageSeq) $("cverror").textContent = e.message; return; }
  if (seq !== coverageSeq) return;
  coverageData = c;
  coverageById = new Map(c.techniques.map((t) => [t.id, t]));
  coverageSubs = new Map();
  for (const t of c.techniques) {
    if (!t.parent) continue;
    if (!coverageSubs.has(t.parent)) coverageSubs.set(t.parent, []);
    coverageSubs.get(t.parent).push(t);
  }
  // An id MITRE has since replaced opens the technique that replaced it. / MITRE 已取代的編號開啟取代它的技術。
  if (coveragePick && !coverageById.has(coveragePick)) {
    const moved = c.techniques.find((t) => (t.rules || []).some((r) => r.tagged_as === coveragePick));
    coveragePick = moved ? moved.id : null;
  }
  renderCoverage();
  if (coveragePick) showTechnique(coveragePick);
}

function coverageMatches(t) {
  const show = $("cvshow").value;
  const subs = coverageSubs.get(t.id) || [];
  if (show === "rules" && t.rollup === "none") return false;
  if (show === "blind" && t.rollup !== "blind") return false;
  const q = $("cvsearch").value.trim().toLowerCase();
  if (!q) return true;
  const hay = [t, ...subs].flatMap((x) => [x.id, x.name, ...(x.rules || []).map((r) => r.name)]).join(" ").toLowerCase();
  return hay.includes(q);
}

function renderCoverage() {
  const c = coverageData;
  if (!c) return;
  const s = c.summary;
  $("cvstats").textContent = I18N.t(
    `${s.covered} of ${s.techniques} techniques covered, ${s.blind} blind, ${s.none} without a rule · ` +
    `${s.rules} rules, ${s.rules_without_technique} without a technique · ATT&CK v${c.attack_version}` +
    ` / ${s.techniques} 項技術中 ${s.covered} 項已覆蓋、${s.blind} 項盲點、${s.none} 項無規則 · ` +
    `${s.rules} 條規則，${s.rules_without_technique} 條未標技術 · ATT&CK v${c.attack_version}`);
  $("cvattr").textContent = c.attribution;
  const grid = h("div", { class: "cvgrid", style: `grid-template-columns: repeat(${c.tactics.length}, 172px)` });
  for (const tac of c.tactics) {
    const col = h("div", { class: "cvcol" }, grid);
    const head = h("div", { class: "cvhead", title: tac.id }, col);
    h("strong", {}, head, tac.name);
    // The counts and the blind label are separate nodes, so the label splitter never swallows the counts. / 數字與盲點標籤分成不同節點，避免標籤拆分時吞掉數字。
    const counts = h("div", { class: "muted" }, head);
    h("span", { title: I18N.t("Covered of all techniques / 已覆蓋／全部技術") }, counts, `${tac.covered}/${tac.techniques}`);
    if (tac.blind) { counts.append(" · "); h("span", {}, counts, `${tac.blind} blind / ${tac.blind} 盲點`); }
    const techs = c.techniques
      .filter((t) => !t.parent && t.tactics.includes(tac.short) && coverageMatches(t))
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const t of techs) {
      const cell = h("button", { type: "button", class: "cvcell " + t.rollup, "data-id": t.id, title: t.id + " · " + t.name + " · " + I18N.t(LEVEL_LABELS[t.rollup]) }, col);
      h("span", { class: "cvid" }, cell, t.id);
      h("span", { class: "cvname" }, cell, t.name);
      const subs = (coverageSubs.get(t.id) || []).filter((x) => x.level !== "none").length;
      const n = (t.rules || []).length;
      // "R": an emulation replay ran this technique (or a sub-technique) and an alert caught it. / 「R」：模擬重播測試過此技術並被告警偵測到。
      const tested = [t, ...(coverageSubs.get(t.id) || [])].some((x) => x.replay && x.replay.detected > 0);
      if (tested) h("span", { class: "cvreplay", title: I18N.t("Detected in a replay / 重播測試已偵測") }, cell, "R");
      if (n || subs) h("span", { class: "cvcount" }, cell, n + subs);
      cell.onclick = () => showTechnique(t.id);
      if (t.id === coveragePick) cell.classList.add("sel");
    }
    if (!techs.length) h("div", { class: "muted cvempty" }, col, "—");
  }
  $("cvmatrix").replaceChildren(grid);
}

function showTechnique(id) {
  const t = coverageById.get(id);
  if (!t) return;
  coveragePick = id;
  if (currentView === "coverageview") setHash("coverageview", id);
  for (const el of $("cvmatrix").querySelectorAll(".cvcell")) el.classList.toggle("sel", el.dataset.id === (t.parent || id));
  const box = $("cvdetail");
  box.replaceChildren();
  const top = h("div", { class: "row", style: "margin-top:0" }, box);
  h("span", { class: "tag " + ({ covered: "ok", blind: "warn", none: "neutral" })[t.level] }, top, LEVEL_LABELS[t.level]);
  const ext = h("a", { href: attackUrl(t.id), target: "_blank", rel: "noopener noreferrer" }, top, t.id + " ↗");
  ext.title = "Open on attack.mitre.org / 在 MITRE ATT&CK 網站開啟";
  h("h3", {}, box, t.name);
  const tacNames = t.tactics.map((s) => (coverageData.tactics.find((x) => x.short === s) || { name: s }).name);
  const pairs = [
    ["Tactics / 戰術", tacNames.join(", ")],
    ["Rules / 規則", String((t.rules || []).length)],
    [`Alerts (${coverageData.days} d) / 告警（${coverageData.days} 天）`, String(t.alerts)],
    ["True positives / 確認為真", String(t.true_positives)],
  ];
  if (t.replay) {
    const r = t.replay;
    pairs.push(["Replay / 重播測試", `${r.detected} of ${r.steps} steps detected (${r.source}, ${when(r.at)}) / ${r.steps} 個步驟中偵測到 ${r.detected} 個（${r.source}，${when(r.at)}）`]);
  }
  if (t.parent) {
    const p = coverageById.get(t.parent);
    const lk = h("a", {}, null, t.parent + (p ? " " + p.name : ""));
    lk.onclick = () => showTechnique(t.parent);
    pairs.unshift(["Technique / 技術", lk]);
  }
  kv(box, pairs);

  const card = h("div", { class: "subcard" }, box);
  h("div", { class: "subcard-head" }, card).append(h("strong", {}, null, "Rules / 規則"));
  if (!(t.rules || []).length) {
    h("div", { class: "muted" }, card, "No rule names this technique. / 沒有規則標記此技術。");
  }
  for (const r of t.rules || []) {
    const row = h("div", { class: "cvrule" }, card);
    const name = h("a", {}, row, r.name);
    name.onclick = () => navigate("rulesview", r.id);
    const tags = h("div", { class: "badge-row", style: "margin-top:2px" }, row);
    h("span", { class: "tag " + (r.blind ? "warn" : "ok") }, tags, r.blind ? BLIND_LABELS[r.blind] : "Live / 運作中");
    if (r.tagged_as) h("span", { class: "tag neutral", title: "MITRE replaced this id / MITRE 已取代此編號" }, tags, r.tagged_as + " → " + t.id);
    const facts = [
      ["Sources / 日誌來源", (r.source_types || []).join(", ") || "Any / 任何"],
      ["Last event / 最新事件", r.last_event ? when(r.last_event) + " (" + relTime(r.last_event) + ")" : "—"],
    ];
    const al = h("a", {}, null, `${r.alerts} (${r.true_positives} true positive) / ${r.alerts}（${r.true_positives} 筆為真）`);
    al.onclick = () => { alertRuleNext = r.id; navigate("alertsview"); };
    facts.push(["Alerts / 告警", r.alerts ? al : "0"]);
    kv(row, facts);
  }

  const subs = t.parent ? [] : (coverageSubs.get(t.id) || []);
  if (subs.length) {
    const sc = h("div", { class: "subcard" }, box);
    h("div", { class: "subcard-head" }, sc).append(h("strong", {}, null, `Sub-techniques (${subs.length}) / 子技術（${subs.length}）`));
    const ul = h("ul", { class: "slist" }, sc);
    for (const s of subs) {
      const li = h("li", {}, ul);
      const lk = h("a", { style: "flex:1; min-width:0" }, li, s.id + " " + s.name);
      lk.onclick = () => showTechnique(s.id);
      h("span", { class: "cvdot " + s.level, title: I18N.t(LEVEL_LABELS[s.level]) }, li);
    }
  }
}

$("cvdays").onchange = () => loadCoverage();
$("cvrefresh").onclick = () => loadCoverage();
$("cvshow").onchange = () => renderCoverage();
$("cvsearch").oninput = () => renderCoverage();
$("cvnav").onclick = async () => {
  try {
    const layer = await api("GET", "/coverage/navigator?days=" + encodeURIComponent($("cvdays").value));
    const url = URL.createObjectURL(new Blob([JSON.stringify(layer, null, 2)], { type: "application/json" }));
    const a = h("a", { href: url, download: `rust-soc-attack-coverage-${new Date().toISOString().slice(0, 10)}.json` }, document.body);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e) { $("cverror").textContent = e.message; }
};
