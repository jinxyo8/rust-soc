// ---- ATT&CK coverage / ATT&CK 覆蓋 (ADR 0036) ----
// Tactics are columns and techniques cells, coloured by level: covered (an enabled rule whose log source sent events
// in the last 7 days), blind (a rule exists but is off or its log source is silent), none (no rule). A cell folds its
// sub-techniques in unless they are shown. / 以戰術為欄、技術為格並依覆蓋等級上色；未展開子技術時，格子會合併子技術的等級。
let coverageData = null, coverageSel = null, coverageSeq = 0;
let covDays = +loadPref("soc_covdays", "30");
if (![7, 30, 90].includes(covDays)) covDays = 30;

const COV_LEVELS = {
  covered: ["Covered / 已覆蓋", "ok"],
  blind: ["Blind / 盲點", "warn"],
  none: ["No rule / 無規則", "neutral"],
};
const COV_RULE_STATUS = {
  live: ["Live / 運作中", "ok"],
  unknown_source: ["Source unknown / 來源未知", "accent"],
  no_data: ["No events / 無事件", "warn"],
  disabled: ["Disabled / 已停用", "neutral"],
};
const TECH_ID = /^T\d{4}(\.\d{3})?$/;

// Chips for a rule's, alert's or case's ATT&CK ids; a technique opens its coverage cell. / ATT&CK 標籤；點技術開啟其覆蓋格。
function attackChips(ids) {
  const bar = h("span", { class: "chip-bar", style: "margin:0" });
  for (const id of ids || []) {
    if (TECH_ID.test(id)) {
      bar.append(btn(id, (e) => { if (e && e.stopPropagation) e.stopPropagation(); navigate("coverageview", id); }, "chip", `Coverage of ${id} / ${id} 的覆蓋`));
    } else {
      h("span", { class: "tag neutral" }, bar, id);
    }
  }
  return bar;
}

function attackUrl(id) {
  return "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/";
}

async function loadCoverage(subId) {
  const seq = ++coverageSeq;
  $("coverror").textContent = "";
  $("covdays").value = String(covDays);
  try {
    const r = await api("GET", "/coverage?days=" + covDays);
    if (seq !== coverageSeq) return;
    coverageData = r;
  } catch (e) {
    if (e instanceof AuthError) return;
    $("coverror").textContent = e.message;
    return;
  }
  if (subId) coverageSel = subId;
  renderCoverage();
  if (coverageSel) showTechnique(coverageSel);
}

function renderCoverage() {
  const d = coverageData;
  if (!d) return;
  const s = d.summary;
  const stats = $("covstats");
  stats.replaceChildren();
  stats.append(
    h("span", { class: "tag ok" }, null, `${s.covered} covered / ${s.covered} 已覆蓋`), " ",
    h("span", { class: "tag warn" }, null, `${s.blind} blind / ${s.blind} 盲點`), " ",
    h("span", { class: "tag neutral" }, null, `${s.none} no rule / ${s.none} 無規則`), " ",
    h("span", { class: "muted" }, null, `of ${s.techniques} techniques and sub-techniques, ATT&CK v${d.attack_version} / 共 ${s.techniques} 個技術與子技術`), " ",
  );
  if (s.tested_by_replay) stats.append(h("span", { class: "tag accent" }, null, `${s.tested_by_replay} tested by replay / ${s.tested_by_replay} 經重播驗證`));
  $("covnotice").textContent = d.notice;

  const extra = $("covextra");
  extra.replaceChildren();
  const nUntagged = d.untagged_rules.length;
  if (nUntagged) {
    const c = h("details", { class: "subcard" }, extra);
    h("summary", {}, c, `${nUntagged} rule(s) name no technique / ${nUntagged} 條規則未標註技術`);
    const ul = h("ul", { class: "cov-list" }, c);
    for (const r of d.untagged_rules) {
      const li = h("li", {}, ul);
      const a = h("a", {}, li, r.name);
      a.onclick = () => navigate("rulesview", r.id);
    }
  }
  const unknown = Object.keys(d.unknown || {});
  if (unknown.length) {
    h("div", { class: "banner warn" }, extra, I18N.join(": ", `Ids not in ATT&CK v${d.attack_version} / 不在 ATT&CK v${d.attack_version} 中的編號`, unknown.join(", ")));
  }

  const subs = $("covsubs").checked, hideNone = $("covhide").checked;
  const byParent = new Map();
  for (const t of d.techniques) if (t.parent) {
    if (!byParent.has(t.parent)) byParent.set(t.parent, []);
    byParent.get(t.parent).push(t);
  }
  const grid = $("covmatrix");
  grid.replaceChildren();
  grid.style.setProperty("--cov-cols", String(d.tactics.length));
  for (const tac of d.tactics) {
    const col = h("div", { class: "cov-col" }, grid);
    const techs = d.techniques.filter((t) => !t.parent && t.tactics.includes(tac.short_name));
    const shown = techs.filter((t) => !hideNone || t.rollup !== "none");
    const nCov = techs.filter((t) => t.rollup === "covered").length;
    const head = h("div", { class: "cov-head", title: `${tac.id} ${tac.name}` }, col);
    h("strong", {}, head, tac.name);
    h("div", { class: "muted" }, head, `${nCov}/${techs.length}`);
    if (tac.tactic_only_rules.length) h("div", { class: "muted", title: "Rules that name this tactic but no technique / 只標註戰術未標註技術的規則" }, head, `+${tac.tactic_only_rules.length} tactic-only / 僅戰術`);
    for (const t of shown) {
      col.append(techCell(t, subs ? t.level : t.rollup, false));
      if (subs) for (const st of byParent.get(t.id) || []) {
        if (hideNone && st.level === "none") continue;
        col.append(techCell(st, st.level, true));
      }
    }
  }
}

function techCell(t, level, isSub) {
  const replayed = t.replay && t.replay.detected > 0;
  const c = h("button", {
    type: "button",
    class: "cov-cell lvl-" + level + (isSub ? " sub" : "") + (coverageSel === t.id ? " sel" : ""),
    "data-id": t.id,
    title: `${t.id} ${t.name}`,
  });
  h("span", { class: "cov-id" }, c, t.id);
  h("span", { class: "cov-name" }, c, t.name);
  if (replayed) h("span", { class: "cov-replay", title: "Detected in a replay / 重播中已偵測" }, c, "R");
  c.onclick = () => { coverageSel = t.id; setHash("coverageview", t.id); showTechnique(t.id); };
  return c;
}

function showTechnique(id) {
  const d = coverageData;
  const box = $("covdetail");
  for (const c of document.querySelectorAll("#covmatrix .cov-cell")) c.classList.toggle("sel", c.dataset.id === id);
  const t = d && d.techniques.find((x) => x.id === id);
  box.replaceChildren();
  if (!t) { h("span", { class: "muted" }, box, `${id}: not in this ATT&CK version / ${id}：不在此 ATT&CK 版本中`); return; }
  const top = h("div", { class: "row", style: "margin-top:0" }, box);
  const [lbl, cls] = COV_LEVELS[t.level];
  h("span", { class: "tag " + cls }, top, lbl);
  if (t.rollup !== t.level) h("span", { class: "tag " + COV_LEVELS[t.rollup][1] }, top, `Sub-techniques: ${t.rollup} / 子技術：${t.rollup}`);
  const a = h("a", { href: attackUrl(t.id), target: "_blank", rel: "noopener" }, top, "MITRE ATT&CK ↗");
  a.title = attackUrl(t.id);
  h("h3", {}, box, `${t.id} ${t.name}`);
  const pairs = [
    ["Tactics / 戰術", t.tactics.join(", ")],
    ["Alerts / 告警", `${t.alerts} in ${d.days} days / ${d.days} 天內 ${t.alerts} 筆`],
    ["True positives / 真陽性", String(t.true_positives)],
  ];
  if (t.parent) {
    const p = h("a", {}, null, t.parent);
    p.onclick = () => { coverageSel = t.parent; setHash("coverageview", t.parent); showTechnique(t.parent); };
    pairs.unshift(["Parent / 上層技術", p]);
  }
  if (t.replay) pairs.push(["Replay / 重播", `${t.replay.detected} of ${t.replay.steps} steps detected (${t.replay.source}) / ${t.replay.steps} 步中偵測到 ${t.replay.detected} 步（${t.replay.source}）`]);
  kv(box, pairs);

  const subs = d.techniques.filter((x) => x.parent === t.id);
  if (subs.length) {
    const bar = h("div", { class: "chip-bar" }, box);
    h("span", { class: "muted" }, bar, "Sub-techniques / 子技術:");
    for (const st of subs) {
      const b = btn(st.id, () => { coverageSel = st.id; setHash("coverageview", st.id); showTechnique(st.id); }, "chip cov-chip lvl-" + st.level, `${st.id} ${st.name}`);
      bar.append(b);
    }
  }

  h("strong", {}, box, "Rules / 規則");
  if (!t.rules.length) {
    h("div", { class: "muted" }, box, "No rule names this technique. / 沒有規則標註此技術。");
    return;
  }
  // One block per rule: the panel is too narrow for a three-column table. / 每條規則一區塊：側欄太窄放不下三欄表格。
  const list = h("div", { class: "cov-rules" }, box);
  for (const r of t.rules) {
    const item = h("div", { class: "cov-rule" }, list);
    const head = h("div", { class: "row", style: "margin:0" }, item);
    const [sl, sc] = COV_RULE_STATUS[r.status] || [r.status, "neutral"];
    h("span", { class: "tag " + sc }, head, sl);
    const lk = h("a", {}, head, r.name);
    lk.onclick = () => navigate("rulesview", r.id);
    const src = h("div", { class: "muted" }, item);
    if (!r.source_types.length) src.textContent = "Log sources not known / 日誌來源未知";
    for (const st of r.source_types) {
      const seen = r.sources_seen[st];
      const n = d.data_days;
      h("div", {}, src, seen ? `${st}: last event ${relTime(seen)} / ${st}：最後事件 ${relTime(seen)}` : `${st}: none in ${n} d / ${st}：${n} 天內無事件`);
    }
  }
}

async function downloadNavigator() {
  try {
    const layer = await api("GET", "/coverage/navigator?days=" + covDays);
    const blob = new Blob([JSON.stringify(layer, null, 1)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "rust-soc-coverage-" + new Date().toISOString().slice(0, 10) + ".json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  } catch (e) {
    if (!(e instanceof AuthError)) toast(e.message, "err");
  }
}

$("covdays").onchange = () => { covDays = +$("covdays").value; savePref("soc_covdays", String(covDays)); loadCoverage(); };
$("covsubs").onchange = renderCoverage;
$("covhide").onchange = renderCoverage;
$("covrefresh").onclick = () => loadCoverage();
$("covnav").onclick = downloadNavigator;
