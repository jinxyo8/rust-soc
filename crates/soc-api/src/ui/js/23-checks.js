// ---- On-demand checks / 按需檢查 (ADR 0048) ----
// Everything here reads local state. Only "Start" in the run dialog and "Test connection" make the server contact a
// provider. / 此頁一律讀取本機狀態；只有執行對話框的「開始」與「測試連線」會讓伺服器連線服務商。
let checksTab = "overview", checksSel = null, checksOverview = null, checksConnectors = [], checksAll = { checks: [], refused: [] }, checksSeq = 0, checksTimer = null;
let checksLimit = 200;
const CHECK_TABS = ["overview", "findings", "assets", "list", "integrations"];

const CHECK_TITLES = {
  "HIDS-001": "Linux instance without a HIDS agent / Linux 主機沒有 HIDS 代理",
  "HIDS-002": "HIDS agent offline or silent / HIDS 代理離線或無回報",
  "HIDS-003": "Agents cannot be matched by cloud id / 代理無法以雲端 ID 比對",
  "HIDS-004": "Agents with conflicting cloud identities / 代理的雲端身分互相矛盾",
  "HIDS-005": "Agents whose state cannot be confirmed / 無法確認狀態的代理",
  "CLOUD-001": "Instance appeared after the baseline / 基準之後出現的主機",
  "CLOUD-002": "Instance gained a public address / 主機新增公開位址",
  "CLOUD-004": "Instance without an owner / 沒有負責單位的主機",
  "CLOUD-005": "Instance without an environment tag / 沒有環境標籤的主機",
  "CLOUD-007": "Instance outside the approved locations / 位於核准區域之外的主機",
};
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
const CHECK_REASONS = {
  no_agent: "No covering agent inventory lists its cloud id / 涵蓋它的代理清單都沒有它的雲端 ID",
  agent_installed: "An agent reports its cloud id / 有代理回報它的雲端 ID",
  agent_confirmed: "An analyst confirmed which agent runs on it / 分析師已確認其代理",
  likely_match: "One agent has its network card and private address, and no other instance has; likely, not proven / 恰有一個代理的網路卡與私有位址都相符，且沒有其他主機相同：可能是它，但未經證明",
  agent_online: "Agent online, heartbeat recent / 代理在線且心跳正常",
  agent_offline: "The HIDS says the agent is offline / HIDS 回報代理離線",
  heartbeat_stale: "The last heartbeat is too old / 最後心跳過舊",
  heartbeat_missing: "No heartbeat given / 沒有提供心跳時間",
  heartbeat_in_future: "Heartbeat in the future: a clock is wrong / 心跳時間在未來，時鐘有誤",
  agent_state_unknown: "The HIDS does not say if it is online / HIDS 未說明是否在線",
  several_agents: "Several agents claim this instance / 多個代理宣稱是此主機",
  agent_id_reused: "One agent id claims several instances / 同一代理 ID 宣稱多台主機",
  identity_disagrees: "The agent's cloud identity contradicts the inventory / 代理的雲端身分與清單矛盾",
  identity_ambiguous: "Two instances have this id and the agent names no account / 兩台主機有相同 ID，代理未提供帳號",
  hint_only: "Only a hostname or address matches; the cloud id is missing / 只有主機名稱或位址相符，缺少雲端 ID",
  mapping_unproven: "No agent maps to any instance, so absence proves nothing / 沒有任何代理對應到主機，無法據此判定缺少",
  too_many_unmapped: "Too many agents have no cloud id / 過多代理沒有雲端 ID",
  hids_incomplete: "An agent inventory was not read in full / 代理清單未完整讀取",
  sources_apart: "The inventories were read too far apart / 兩份清單讀取時間相差過大",
  not_running: "Not running / 未在執行",
  not_linux: "Not Linux / 不是 Linux",
  other_environment: "Another environment / 其他環境",
  in_grace: "Within the time it has to get an agent / 仍在安裝寬限期內",
  state_unknown: "Its state is not known / 執行狀態不明",
  os_unknown: "Its operating system is not known / 作業系統不明",
  environment_unknown: "It has no environment tag / 沒有環境標籤",
  new_instance: "Not in the baseline and not accepted / 不在基準中且尚未接受",
  in_baseline: "In the baseline / 在基準中",
  accepted: "Accepted by an analyst / 已由分析師接受",
  terminated: "Terminated / 已終止",
  public_address_added: "More public addresses than before / 公開位址比先前多",
  no_new_address: "No new public address / 沒有新增公開位址",
  first_seen: "First time seen running / 首次看到它執行",
  agents_unmatched: "The agents do not give the cloud ids of some instances, so nobody can tell whether those are covered / 代理沒有提供部分主機的雲端 ID，因此無法得知這些主機是否受到保護",
  agents_conflicting: "Agents of some instances give cloud identities that contradict each other or the inventory; cloned machines and leftover agents are the usual causes / 部分主機的代理所回報的雲端身分互相矛盾或與清單不符，常見原因是複製的主機與殘留的代理",
  agents_unconfirmed: "Some agents give no usable heartbeat or state, so one that stopped would not be noticed / 部分代理沒有可用的心跳或狀態，停止運作時不會被發現",
  owner_missing: "Neither its owner tag nor the assets list names anybody / 負責單位標籤與資產清單都沒有指明任何人",
  owner_known: "Somebody is named for it / 已指明負責單位",
  environment_missing: "It has no environment tag, so it may or may not be production / 沒有環境標籤，無法得知是否為正式環境",
  environment_known: "It has an environment tag / 有環境標籤",
  location_not_approved: "Its region or zone is not on the approved list / 其區域不在核准清單中",
  location_approved: "It is in an approved location / 位於核准的區域",
  tag_missing: "It lacks the tag / 缺少所需標籤",
  tag_not_allowed: "Its tag has a value that is not allowed / 標籤的值不在允許範圍",
  tag_given: "It has the tag / 有所需標籤",
  not_asked_about: "The check does not ask about instances like this one / 此檢查不針對這類主機",
  none_affected: "No instance of the scope is affected / 此範圍沒有受影響的主機",
  none_to_check: "The scope has no instance this check asks about / 此範圍沒有此檢查所針對的主機",
  asset_gone: "No longer listed; that proves neither a fix nor removal / 已不在清單中，但不代表已修復或移除",
};
const CHECK_ERRORS = {
  denied: "Access denied / 存取被拒",
  credentials: "Credentials missing or expired / 憑證缺少或過期",
  rate_limited: "Rate limited / 請求過於頻繁",
  timeout: "Timed out / 逾時",
  unreachable: "Not reachable (network, VPN or TLS) / 無法連線（網路、VPN 或 TLS）",
  provider: "The provider failed / 服務商發生錯誤",
  bad_response: "Unexpected answer / 非預期的回應",
  wrong_account: "Credentials of another account / 憑證屬於其他帳號",
  limit: "Larger than the limit / 超過上限",
  deadline: "Out of time / 超過時限",
  canceled: "Canceled / 已取消",
  interrupted: "The server stopped / 伺服器曾停止",
  config: "Setup problem / 設定問題",
  internal: "Internal error / 內部錯誤",
};
const CHECK_NOTES = {
  never_read: "This source was never read / 此來源從未讀取",
  evidence_expired: "The evidence is older than the freshness limit / 證據已超過有效時間",
  source_failed: "The last try did not finish / 上次讀取未完成",
  cloud_not_current: "The cloud inventory is missing, incomplete or old / 雲端清單缺少、不完整或過期",
  hids_not_current: "The agent inventory is off, missing, incomplete or old / 代理清單已停用、缺少、不完整或過期",
  no_hids: "No agent inventory covers it, so agents are not checked / 沒有代理清單涵蓋它，因此不檢查代理",
  not_compared: "The latest cloud inventory was not compared with the agents / 最新的雲端清單尚未與代理比對",
  identity_unresolved: "Agents point at some instances, but no cloud identity proves it / 有代理指向部分主機，但沒有雲端身分可證明",
  absence_unproven: "Some instances have no known agent, and the agent inventory does not prove they have none / 部分主機沒有已知代理，但代理清單無法證明它們沒有",
  hids_not_selected: "No agent inventory that covers it is selected, so agents are not checked / 未選取涵蓋它的代理清單，因此不檢查代理",
  hids_partly_selected: "Another agent inventory covers it too; without it agent checks end as unknown / 另有代理清單涵蓋它；未選取時代理檢查結果為未知",
  baseline: "First complete reading: it becomes the baseline and reports no changes / 首次完整讀取：作為基準，不回報變更",
  nothing_to_compare: "No cloud scope it covers is selected / 未選取它所涵蓋的雲端範圍",
};
const CHECK_FACTS = {
  affected: "Affected instances / 受影響的主機",
  name: "Name / 名稱",
  instance_id: "Instance id / 主機 ID",
  instance_state: "State / 狀態",
  os: "Operating system / 作業系統",
  first_seen: "First seen / 首次看到",
  launched_at: "Launched / 啟動時間",
  agent: "Agent / 代理",
  confirmed_by: "Confirmed by / 確認者",
  confirmed_until: "Confirmed until / 確認有效至",
  location: "Region or zone / 區域",
  tag: "Tag / 標籤",
  public_addresses: "Public addresses / 公開位址",
  known_public_addresses: "Known public addresses / 已知公開位址",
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
const CHECK_CLOSED = {
  passed: "A later run passed / 後續執行已通過",
  accepted: "Accepted by an analyst / 已由分析師接受",
  terminated: "The provider says it is terminated / 服務商回報已終止",
  confirmed_gone: "An analyst confirmed it was removed / 分析師確認已移除",
  check_changed: "The check changed, and its new version passes; not proven fixed / 檢查已變更且新版本通過，不代表已修復",
  check_removed: "This server no longer runs the check; not proven fixed / 此伺服器已不再執行這項檢查，不代表已修復",
  scope_removed: "The scope or its agent inventory is no longer set up; not proven fixed / 此範圍或其代理清單已不在設定中，不代表已修復",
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

function openChecks(tab, id) {
  navigate("checksview", tab + (id ? "/" + id : ""));
}

// Shows the page's button only on servers with [checks] on. / 僅在啟用 [checks] 的伺服器上顯示此頁。
async function probeChecks() {
  try {
    const c = await api("GET", "/connectors");
    checksConnectors = c.connectors;
    show("navchecks", c.enabled);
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
        statBox(stats, c[k], CHECK_BUCKETS[k][0], () => { $("casscov").value = k; openChecks("assets"); });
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
    h("td", { title: e ? e.detail : null }, tr, e ? CHECK_ERRORS[e.kind] || e.kind : "");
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
      h("td", { title: s.error ? s.error.detail : null }, tr, s.error ? CHECK_ERRORS[s.error.kind] || s.error.kind : "");
    }
    if (r.outcomes.length) {
      const c = tableHead(h("table", {}, h("div", { class: "table-wrap" }, body)), ["Check / 檢查", "Pass / 通過", "Fail / 未通過", "Unknown / 未知", "Not applicable / 不適用"]);
      for (const x of r.outcomes) {
        const tr = h("tr", {}, c);
        h("td", { title: CHECK_TITLES[x.check] }, tr, `${x.check} v${x.version}`);
        for (const n of [x.pass, x.fail, x.unknown, x.not_applicable]) h("td", {}, tr, String(n));
      }
    }
  }, true);
}

// Pick scopes, see exactly what would be read, then start. / 選擇範圍、查看將讀取的內容，再開始。
function openRunDialog() {
  openModal("Run checks / 執行檢查", (body, close) => {
    const scopes = checksConnectors.filter((c) => c.enabled).flatMap((c) => c.scopes);
    if (!scopes.length) { h("p", {}, body, "No connector is switched on. / 沒有啟用的連接器。"); return; }
    const chosen = new Set(scopes.map((s) => s.id));
    const list = h("div", { class: "check-scopes" }, body);
    const plan = h("div", {}, body);
    const msg = h("div", { class: "err", role: "alert" }, body);
    const row = h("div", { class: "row" }, body);
    const go = btn("Start / 開始", async () => {
      go.disabled = true;
      try { await api("POST", "/runs", { scopes: [...chosen] }); close(); openChecks("overview"); } catch (e) { msg.textContent = e.message; go.disabled = false; }
    });
    row.append(go, btn("Close / 關閉", close, "secondary"));
    let seq = 0;
    const preview = async () => {
      const mine = ++seq;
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
    for (const b of new Set(f.latest.facts.map((x) => CHECK_REASON_BUCKETS[x.name]).filter(Boolean))) row.append(btn(I18N.join(": ", "Show instances / 顯示主機", CHECK_BUCKETS[b][0]), () => { $("casscov").value = b; openChecks("assets"); }, "secondary sm"));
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
  const c = a.confirmation, mine = c && !c.ended && c.connector === g.connector && c.agent_id === g.agent_id;
  if (!canWrite() || !by.length || by.includes("cloud_id") || mine) return;
  h("div", { class: "row" }, d).append(btn("This is its agent / 這是它的代理", () => confirmAgent(a, g), "secondary sm"));
}

function checkConfirmation(box, a) {
  const c = a.confirmation;
  h("strong", {}, box, "An analyst's word / 分析師的確認");
  const pairs = [["Agent / 代理", `${c.agent_id} · ${c.connector}`], ["By / 由", c.by], ["Reason / 理由", c.reason], ["At / 時間", when(c.at)]];
  if (c.ended) pairs.push(["Ended / 失效時間", when(c.ended.at)], ["Why / 原因", CHECK_ENDED[c.ended.why] || c.ended.why]);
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

function renderIntegrations() {
  const box = $("checksintegrations"), admin = principal && principal.role === "admin";
  box.replaceChildren();
  h("p", { class: "muted" }, box, "Connectors are set in the server's config file and read only. A test makes one request and creates no finding. / 連接器在伺服器設定檔中設定，且僅能讀取。測試只會送出一次請求，不會產生發現。");
  for (const c of checksConnectors) {
    const card = h("div", { class: "subcard" }, box);
    const top = h("div", { class: "row", style: "margin-top:0" }, card);
    h("strong", {}, top, c.id);
    h("span", { class: "muted" }, top, c.kind);
    h("span", { class: "tag " + (c.enabled ? "ok" : "neutral") }, top, c.enabled ? "On / 啟用" : "Off / 停用");
    if (c.synthetic) h("span", { class: "tag neutral" }, top, "Made up / 虛構");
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
          checkNamed(out, s.id, r.ok ? `Works (${r.elapsed_ms} ms) / 正常（${r.elapsed_ms} 毫秒）` : CHECK_ERRORS[r.error.kind] || r.error.kind);
          out.title = r.error ? r.error.detail : "";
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
for (const id of ["casscov", "casssearch"]) $(id).onchange = () => openChecks("assets");
