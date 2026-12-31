// ---- Search, SQL, Pipe, Catalog / 搜尋、SQL、管線、目錄 ----
const STARTERS = [
  { label: "Recent events (1h) / 最近 1 小時事件", mode: "sql", text: "SELECT time, source_type, actor_user_name, api_operation, src_endpoint_ip, message\nFROM events\nWHERE time > now() - INTERVAL '1 hour'\nORDER BY time DESC\nLIMIT 100" },
  { label: "Events over time (24h) / 最近 24 小時事件趨勢", mode: "sql", text: "SELECT date_bin(INTERVAL '30 minutes', time) AS bucket, source_type, count(*) AS events\nFROM events\nWHERE time > now() - INTERVAL '24 hours'\nGROUP BY 1, 2\nORDER BY 1" },
  { label: "Top source IPs (24h) / 來源 IP 排行", mode: "sql", text: "SELECT src_endpoint_ip, count(*) AS events\nFROM events\nWHERE time > now() - INTERVAL '24 hours' AND src_endpoint_ip IS NOT NULL\nGROUP BY 1\nORDER BY 2 DESC\nLIMIT 20" },
  { label: "Failed auth / 登入或驗證失敗", mode: "sql", text: "SELECT time, source_type, actor_user_name, src_endpoint_ip, device_hostname, message\nFROM events\nWHERE time > now() - INTERVAL '24 hours' AND (status = 'Failure' OR lower(message) LIKE '%failed%')\nORDER BY time DESC\nLIMIT 100" },
  { label: "Linux auditd commands / Linux auditd 指令", mode: "sql", text: "SELECT time, device_hostname, actor_user_name, message, raw_data\nFROM events\nWHERE source_type = 'linux:auditd' AND time > now() - INTERVAL '24 hours'\nORDER BY time DESC\nLIMIT 100" },
  { label: "Network logs (VPC Flow / Zeek / netfilter) / 網路日誌", mode: "sql", text: "SELECT time, source_type, src_endpoint_ip, src_endpoint_port, dst_endpoint_ip, dst_endpoint_port, action, message\nFROM events\nWHERE source_type IN ('aws:vpcflow', 'zeek', 'linux:netfilter') AND time > now() - INTERVAL '24 hours'\nORDER BY time DESC\nLIMIT 100" },
  { label: "Database audit (pgaudit / MySQL) / 資料庫稽核", mode: "sql", text: "SELECT time, source_type, actor_user_name, src_endpoint_ip, api_operation, message\nFROM events\nWHERE source_type IN ('postgresql:pgaudit', 'mysql:audit') AND time > now() - INTERVAL '24 hours'\nORDER BY time DESC\nLIMIT 100" },
  { label: "Pipe: Top CloudTrail ops / 管線：雲端 API 排行", mode: "pipe", text: "sourcetype=aws:cloudtrail earliest=-24h | stats count dc(src) as ips by api_operation | sort -count | head 10" },
  { label: "Pipe: HTTP 4xx/5xx / 管線：HTTP 錯誤", mode: "pipe", text: "status>=400 earliest=-24h | top limit=10 src" },
];
for (let i = 0; i < STARTERS.length; i++) {
  h("option", { value: String(i) }, $("starters"), STARTERS[i].label);
}
$("starters").onchange = () => {
  const v = $("starters").value;
  if (v === "") return;
  const s = STARTERS[Number(v)];
  setMode(s.mode);
  $("sql").value = s.text;
  texts[s.mode] = s.text;
  $("starters").value = "";
};

function updateAskHint() {
  const hint = $("askhint");
  if (!aiEnabled) {
    hint.textContent = "AI ask mode is off (configure under Settings, or write SQL or a pipe directly). / AI 提問未啟用（可在設定中配置，或直接編寫 SQL 或管線）。";
  } else {
    hint.textContent = "The AI writes SQL. Review or edit it, then run it. / AI 產生 SQL，請檢查或修改後再執行。";
  }
}

const texts = {
  sql: $("sql").value,
  pipe: "sourcetype=aws:cloudtrail earliest=-24h | stats count by api_operation | sort -count | head 10",
};

function setMode(m) {
  if (m === mode) return;
  texts[mode] = $("sql").value;
  mode = m;
  $("sql").value = texts[m];
  $("modesql").classList.toggle("on", m === "sql");
  $("modepipe").classList.toggle("on", m === "pipe");
  $("modehelp").textContent = m === "pipe" ? "search | where | eval | stats | timechart | top | rare | sort | head | fields | table | rename | dedup" : "";
  show("compiled", false);
}
$("modesql").onclick = () => setMode("sql");
$("modepipe").onclick = () => setMode("pipe");
$("editsql").onclick = () => {
  const q = $("compiledsql").textContent;
  setMode("sql");
  $("sql").value = q;
  texts.sql = q;
};

function insertAtCursor(snippet) {
  const ta = $("sql");
  const start = ta.selectionStart ?? ta.value.length;
  const end = ta.selectionEnd ?? ta.value.length;
  const before = ta.value.slice(0, start);
  const after = ta.value.slice(end);
  const space = before && !/[\s(,.]$/.test(before) ? " " : "";
  ta.value = before + space + snippet + after;
  const pos = start + space.length + snippet.length;
  ta.focus();
  ta.setSelectionRange(pos, pos);
}

for (const b of document.querySelectorAll("#asidetabs button")) {
  b.onclick = () => {
    for (const x of document.querySelectorAll("#asidetabs button")) x.classList.toggle("on", x === b);
    show("panesaved", b.dataset.pane === "saved");
    show("paneschema", b.dataset.pane === "schema");
    show("panepipe", b.dataset.pane === "pipe");
  };
}

function renderCatalogSidebars() {
  if (!catalog) return;
  renderSchemaList();
  const pl = $("pipelist");
  pl.replaceChildren();
  for (const c of catalog.pipe_commands || []) {
    const d = h("div", { class: "cat-item" }, pl);
    const a = h("a", { href: "#" }, d, c.usage);
    a.onclick = (e) => { e.preventDefault(); setMode("pipe"); insertAtCursor("| " + c.usage.split(" ")[0]); };
    h("div", { class: "desc" }, d, c.description);
  }
  const aliases = h("div", { class: "cat-item" }, pl);
  h("strong", { style: "font-size:12px" }, aliases, "Aliases / 欄位別名");
  h("div", { class: "desc" }, aliases, "sourcetype, source, user, src, dest, host, status, uri/url, method, user_agent, _time, _raw");
}

function renderSchemaList() {
  if (!catalog) return;
  const q = $("schemafilter").value.trim().toLowerCase();
  const box = $("schemalist");
  box.replaceChildren();
  const fields = ((catalog.tables && catalog.tables[0] && catalog.tables[0].fields) || [])
    .filter((f) => !q || f.name.toLowerCase().includes(q) || (f.description || "").toLowerCase().includes(q));
  const fns = (catalog.functions || [])
    .filter((f) => !q || f.name.toLowerCase().includes(q) || (f.usage || "").toLowerCase().includes(q));
  if (fns.length) {
    h("div", { class: "muted", style: "margin:4px 0; font-weight:600" }, box, "Backend functions / 後端函式");
    for (const f of fns) {
      const d = h("div", { class: "cat-item" }, box);
      const a = h("a", { href: "#" }, d, f.name + "()");
      a.onclick = (e) => { e.preventDefault(); insertAtCursor(f.name + "("); };
      h("div", { class: "desc" }, d, f.usage);
    }
  }
  h("div", { class: "muted", style: "margin:6px 0 4px; font-weight:600" }, box, "Events fields / 事件欄位 (" + fields.length + ")");
  for (const f of fields) {
    const d = h("div", { class: "cat-item" }, box);
    const top = h("div", { style: "display:flex; justify-content:space-between; gap:6px" }, d);
    const a = h("a", { href: "#" }, top, f.name);
    a.onclick = (e) => { e.preventDefault(); insertAtCursor(f.name); };
    h("span", { class: "muted" }, top, f.kind);
    h("div", { class: "desc" }, d, f.description + (f.ocsf_path ? " · " + f.ocsf_path : ""));
  }
  if (!fields.length && !fns.length) {
    h("div", { class: "empty-state" }, box, "No matching fields or functions / 無符合的欄位或函式");
  }
}
$("schemafilter").oninput = renderSchemaList;

function showError(e) { $("error").textContent = e ? String(e.message || e) : ""; }

async function currentSql() {
  if (mode === "sql") return $("sql").value;
  return (await api("POST", "/query/pipe/check", { pipe: $("sql").value })).sql;
}

$("ask").onclick = async () => {
  const q = $("question").value.trim();
  if (!q) return;
  showError();
  $("ask").disabled = true;
  $("status").textContent = "Asking… / 生成中…";
  try {
    const r = await api("POST", "/ask", { question: q });
    setMode("sql");
    $("sql").value = r.sql;
    texts.sql = r.sql;
    $("status").textContent = "SQL ready, review and run / SQL 已生成";
  } catch (e) {
    showError(e);
    $("status").textContent = "";
  } finally {
    $("ask").disabled = false;
  }
};
$("question").addEventListener("keydown", (e) => { if (e.key === "Enter") $("ask").click(); });

$("sql").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); $("run").click(); }
});

$("run").onclick = async () => {
  showError();
  $("run").disabled = true;
  $("status").textContent = "Running… / 執行中…";
  try {
    const archive = $("witharchive").checked;
    const out = mode === "pipe"
      ? await api("POST", "/query/pipe", { pipe: $("sql").value, archive })
      : await api("POST", "/query", { sql: $("sql").value, archive });
    if (mode === "pipe") { $("compiledsql").textContent = out.query.sql; show("compiled", true); }
    sortCol = -1;
    $("tfilter").value = "";
    $("tfilter2").value = "";
    render(out);
  } catch (e) {
    showError(e);
    $("status").textContent = "";
  } finally {
    $("run").disabled = false;
  }
};

function filteredRows(out) {
  const q = ($("tabs").hidden ? $("tfilter2").value : $("tfilter").value).trim().toLowerCase();
  let rows = out.rows;
  if (q) {
    rows = rows.filter((r) => r.some((v) => v !== null && (typeof v === "object" ? JSON.stringify(v) : String(v)).toLowerCase().includes(q)));
  }
  if (sortCol >= 0 && sortCol < out.columns.length) {
    rows = [...rows].sort((a, b) => {
      const av = a[sortCol], bv = b[sortCol];
      if (av === bv) return 0;
      if (av === null || av === undefined) return 1;
      if (bv === null || bv === undefined) return -1;
      if (typeof av === "number" && typeof bv === "number") return sortAsc ? av - bv : bv - av;
      return sortAsc ? String(av).localeCompare(String(bv)) : String(bv).localeCompare(String(av));
    });
  }
  return rows;
}

function drawResultTable(out) {
  const t = $("results");
  t.replaceChildren();
  const thead = t.createTHead();
  const head = thead.insertRow();
  out.columns.forEach((c, ci) => {
    const th = h("th", { class: "sortable", title: c.data_type || "" }, head, c.name + (sortCol === ci ? (sortAsc ? " ▲" : " ▼") : ""));
    th.onclick = () => {
      if (sortCol === ci) sortAsc = !sortAsc; else { sortCol = ci; sortAsc = true; }
      drawResultTable(out);
    };
  });
  const body = t.createTBody();
  const rows = filteredRows(out);
  for (const row of rows) {
    const tr = body.insertRow();
    row.forEach((v, ci) => {
      const td = tr.insertCell();
      const txt = v === null ? "" : (typeof v === "object" ? JSON.stringify(v) : String(v));
      td.textContent = txt;
      td.title = txt;
      if (txt.length > 48 || typeof v === "object" || (txt.startsWith("{") && txt.endsWith("}"))) {
        td.className = "cell-click";
        td.onclick = () => inspectCell(out.columns[ci].name, v);
      }
    });
  }
  if (!rows.length) {
    const tr = body.insertRow();
    h("td", { colspan: String(Math.max(1, out.columns.length)), class: "muted" }, tr, "No matching rows / 無符合的資料列");
  }
}

function render(out) {
  lastOut = out;
  drawResultTable(out);
  const archEn = out.archive ? ` · ${out.archive.archived_days} archived days` : "";
  const archZh = out.archive ? ` · ${out.archive.archived_days} 天封存` : "";
  $("status").textContent = `${out.rows.length} rows${out.truncated ? " (truncated)" : ""} · ${out.elapsed_ms} ms${archEn} / ${out.rows.length} 列${out.truncated ? "（已截斷）" : ""} · ${out.elapsed_ms} ms${archZh}`;
  archiveWarning(out.archive && out.archive.note);
  drawChart(out);
}

// Archive search (ADR 0042): the switch shows only when [archive] is set.
let archiveInfo = null;
function showArchiveSwitch(a) {
  archiveInfo = a && a.configured ? a : null;
  $("archwrap").hidden = !archiveInfo;
  if (!archiveInfo) $("witharchive").checked = false;
}
function archiveWarning(note) {
  const on = $("witharchive").checked;
  const days = archiveInfo ? archiveInfo.max_range_days : 0;
  const lines = [];
  if (on) {
    lines.push(`Archive search reads object storage: it is slower and can cost money per request. Ranges up to ${days} days. / 封存搜尋會讀取物件儲存，速度較慢，且每次請求可能產生費用。範圍最多 ${days} 天。`);
  }
  if (note) lines.push(note);
  $("archwarn").textContent = lines.join("\n");
  $("archwarn").hidden = lines.length === 0;
}
$("witharchive").onchange = () => archiveWarning(null);

for (const id of ["tfilter", "tfilter2"]) {
  $(id).oninput = () => {
    $("tfilter").value = $(id).value;
    $("tfilter2").value = $(id).value;
    if (lastOut) drawResultTable(lastOut);
  };
}

function downloadBlob(name, mime, text) {
  const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: mime })), download: name }, document.body);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}
function exportCsv() {
  if (!lastOut) return;
  const esc = (v) => {
    let s = v === null || v === undefined ? "" : (typeof v === "object" ? JSON.stringify(v) : String(v));
    // Log text is attacker-controlled: a cell starting with = + - @ (or a tab or CR)
    // would run as a formula in a spreadsheet, so prefix it with ' (numbers stay as they are).
    // 日誌文字可能來自攻擊者：以 = + - @（或 Tab、CR）開頭的儲存格在試算表中可能會被當作公式執行，因此加上 ' 前綴（數字維持不變）。
    if (typeof v === "string" && /^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  const lines = [lastOut.columns.map((c) => esc(c.name)).join(",")];
  for (const r of filteredRows(lastOut)) lines.push(r.map(esc).join(","));
  downloadBlob("soc-query.csv", "text/csv;charset=utf-8", lines.join("\n"));
}
function exportJson() {
  if (!lastOut) return;
  const cols = lastOut.columns.map((c) => c.name);
  const objs = filteredRows(lastOut).map((r) => Object.fromEntries(cols.map((c, i) => [c, r[i]])));
  downloadBlob("soc-query.json", "application/json", JSON.stringify(objs, null, 2));
}
$("expcsv").onclick = $("expcsv2").onclick = exportCsv;
$("expjson").onclick = $("expjson2").onclick = exportJson;

// Save search modal / 儲存搜尋視窗
$("save").onclick = async () => {
  showError();
  let sql;
  try { sql = await currentSql(); } catch (e) { showError(e); return; }
  openModal("Save search / 儲存搜尋", (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Name / 名稱");
    const nameIn = h("input", { required: true, placeholder: "e.g. Root access keys / 例如：Root 建立金鑰" }, l1);
    const l2 = h("label", { class: "f" }, form, "Description (optional) / 說明（選填）");
    const descIn = h("input", { placeholder: "Optional note / 選填說明" }, l2);
    const l3 = h("label", { class: "f" }, form, "Checked SQL / 已檢查的 SQL");
    h("pre", { class: "sql" }, l3, sql);
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const row = h("div", { class: "row" }, form);
    const sub = h("button", {}, row, "Save / 儲存");
    row.append(btn("Cancel / 取消", close, "secondary"));
    nameIn.focus();
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      msg.textContent = "";
      try {
        await api("POST", "/saved-searches", { name: nameIn.value.trim(), sql, description: descIn.value.trim() || null });
        close();
        loadSaved();
        toast("Saved search created / 已儲存搜尋", "ok");
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  });
};

async function loadSaved() {
  const ul = $("saved");
  ul.replaceChildren();
  h("li", { class: "muted" }, ul, "Loading… / 載入中…");
  try {
    savedCache = await api("GET", "/saved-searches");
    renderSaved();
  } catch (_) { $("saved").replaceChildren(); }
}
function renderSaved() {
  const ul = $("saved");
  const q = $("savedfilter").value.trim().toLowerCase();
  const items = savedCache.filter((s) => !q || s.name.toLowerCase().includes(q) || s.sql.toLowerCase().includes(q));
  ul.replaceChildren();
  for (const s of items) {
    const li = h("li", {}, ul);
    const info = h("div", { style: "min-width:0; flex:1" }, li);
    const a = h("a", { title: s.sql, style: "display:block" }, info, s.name);
    a.onclick = () => { setMode("sql"); $("sql").value = s.sql; texts.sql = s.sql; };
    if (s.description) h("div", { class: "muted", style: "overflow:hidden; text-overflow:ellipsis; white-space:nowrap" }, info, s.description);
    const acts = h("span", { style: "display:inline-flex; gap:4px; flex-shrink:0" }, li);
    acts.append(btn("▶", () => { setMode("sql"); $("sql").value = s.sql; texts.sql = s.sql; $("run").click(); }, "secondary xs", `Run ${s.name} / 執行 ${s.name}`));
    if (canWrite()) {
      acts.append(btn("×", () => {
        confirmModal("Delete saved search / 刪除已儲存搜尋", `Delete "${s.name}"? / 刪除「${s.name}」？`, async () => {
          await api("DELETE", "/saved-searches/" + encodeURIComponent(s.id)).catch(showError);
          loadSaved();
        }, true);
      }, "secondary xs", `Delete ${s.name} / 刪除 ${s.name}`));
    }
  }
  if (!items.length) h("li", { class: "muted" }, ul, "None yet / 暫無");
}
$("savedfilter").oninput = renderSaved;

