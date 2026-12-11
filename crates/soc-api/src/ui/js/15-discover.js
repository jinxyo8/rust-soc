// ---- Discover / 日誌瀏覽 ----
const DEFAULT_DCOLS = ["time", "source_type", "actor_user_name", "src_endpoint_ip", "api_operation", "http_request_url", "http_response_code", "message"];
let dcols = [...DEFAULT_DCOLS];
const DISC_PACK_KQLS = {
  linux: 'source_type:("linux:auditd" or syslog or "linux:netfilter")',
  network: 'source_type:("aws:vpcflow" or zeek or "linux:netfilter")',
  database: 'source_type:("postgresql:pgaudit" or "mysql:audit")',
};

function drange() {
  const to = new Date(), from = new Date(to.getTime() - Number($("drange").value) * 1000);
  return { from: from.toISOString(), to: to.toISOString() };
}
function dbody(extra) { return Object.assign({ query: $("dquery").value, filters: dfilters }, drange(), extra || {}); }

function renderDiscoverSourceChips() {
  const box = $("dsourcechips");
  if (!box) return;
  box.replaceChildren();
  const activeSrc = dfilters.find((f) => !f.disabled && !f.negate && f.field === "source_type");
  const curQ = $("dquery").value.trim();
  const activePack = Object.entries(DISC_PACK_KQLS).find(([, q]) => q === curQ)?.[0] || "";
  const allOn = !activeSrc && !activePack;

  const stripPackQ = () => {
    const t = $("dquery").value.trim();
    if (Object.values(DISC_PACK_KQLS).includes(t)) $("dquery").value = "";
  };

  const addChip = (label, on, onClick) => {
    const b = btn(label, onClick, "chip" + (on ? " on" : ""));
    b.setAttribute("aria-pressed", String(on));
    box.append(b);
  };

  addChip("All sources / 全部來源", allOn, () => {
    dfilters = dfilters.filter((f) => !(f.field === "source_type" && !f.negate));
    stripPackQ();
    renderDiscoverSourceChips();
    drawPills();
    dsearch();
  });

  for (const [pk, lbl] of [["linux", "Linux"], ["network", "Network / 網路"], ["database", "Database / 資料庫"]]) {
    const kql = DISC_PACK_KQLS[pk];
    const on = activePack === pk && !activeSrc;
    addChip(lbl, on, () => {
      dfilters = dfilters.filter((f) => !(f.field === "source_type" && !f.negate));
      $("dquery").value = on ? "" : kql;
      renderDiscoverSourceChips();
      drawPills();
      dsearch();
    });
  }

  for (const ks of KNOWN_SOURCES.slice(0, 7)) {
    const on = Boolean(activeSrc && activeSrc.value === ks.type);
    addChip(ks.short, on, () => {
      stripPackQ();
      dfilters = dfilters.filter((f) => !(f.field === "source_type" && !f.negate));
      if (!on) dfilters.push({ field: "source_type", value: ks.type, negate: false, disabled: false });
      renderDiscoverSourceChips();
      drawPills();
      dsearch();
    });
  }
}

function renderDiscoverFields() {
  const q = $("dfieldfilter").value.trim().toLowerCase();
  const ul = $("dfields");
  ul.replaceChildren();
  for (const name of dfields) {
    if (q && !name.toLowerCase().includes(q)) continue;
    const li = h("li", {}, ul);
    const head = h("div", { class: "fhead" }, li);
    const cb = h("input", { type: "checkbox", title: "Show column / 顯示欄位", "aria-label": `Toggle column ${name}` }, head);
    cb.checked = dcols.includes(name);
    cb.onchange = () => {
      if (cb.checked && !dcols.includes(name)) dcols.push(name);
      else if (!cb.checked && dcols.length > 1) dcols = dcols.filter((c) => c !== name);
      else cb.checked = true;
      if (lastDiscResult) renderDiscoverHits(lastDiscResult);
    };
    const a = h("a", { tabindex: "0" }, head, name);
    a.onclick = () => toggleField(li, name);
    a.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleField(li, name); } };
  }
}

$("dfieldfilter").oninput = renderDiscoverFields;
$("dresetcols").onclick = () => {
  dcols = [...DEFAULT_DCOLS];
  renderDiscoverFields();
  if (lastDiscResult) renderDiscoverHits(lastDiscResult);
};

async function openDiscover() {
  renderDiscoverSourceChips();
  if (!dfields.length) {
    try {
      const c = catalog || await api("GET", "/catalog");
      catalog = c;
      dfields = c.tables[0].fields.map((f) => f.name).filter((n) => !["unmapped", "raw_data", "uid"].includes(n));
      renderDiscoverFields();
    } catch (_) {}
  }
  dsearch();
}

async function toggleField(li, name) {
  const old = li.querySelector(".vals");
  if (old) { old.remove(); return; }
  const box = h("div", { class: "vals muted" }, li, "Loading… / 載入中…");
  if (name === "time" || name === "received_time") { box.textContent = "Use the histogram / 請查看直方圖"; return; }
  try {
    const r = await api("POST", "/discover/values", dbody({ field: name }));
    box.replaceChildren();
    if (!r.values.length) { box.textContent = "No values / 無資料值"; return; }
    for (const v of r.values) {
      const row = h("div", {}, box);
      const pct = r.present ? Math.round((v.count / r.present) * 100) : 0;
      h("span", { class: "v", title: `${v.value} (${v.count})` }, row, String(v.value));
      h("span", { class: "muted" }, row, pct + "%");
      row.append(btn("+", () => addFilter(name, String(v.value), false), "secondary xs", `Include ${name}: ${v.value}`));
      row.append(btn("−", () => addFilter(name, String(v.value), true), "secondary xs", `Exclude ${name}: ${v.value}`));
    }
    h("div", { class: "muted", style: "margin-top:3px" }, box, "in " + r.present + " event(s) / 在 " + r.present + " 筆事件中出現");
  } catch (e) { box.textContent = e.message; }
}

function addFilter(field, value, negate) {
  if (field === "source_type" && !negate) {
    dfilters = dfilters.filter((f) => !(f.field === "source_type" && !f.negate));
  }
  if (!dfilters.some((f) => f.field === field && f.value === value && f.negate === negate)) {
    dfilters.push({ field, value, negate, disabled: false });
  }
  drawPills();
  renderDiscoverSourceChips();
  dsearch();
}

function drawPills() {
  const box = $("dpills"); box.replaceChildren();
  dfilters.forEach((f, i) => {
    const pill = h("span", { class: "pill" + (f.negate ? " neg" : "") + (f.disabled ? " off" : "") }, box);
    const label = h("a", { title: "Click to turn off or on / 點擊停用或啟用" }, pill, (f.negate ? "NOT " : "") + f.field + ": " + f.value);
    label.onclick = () => { f.disabled = !f.disabled; drawPills(); renderDiscoverSourceChips(); dsearch(); };
    pill.append(btn("!", () => { f.negate = !f.negate; drawPills(); renderDiscoverSourceChips(); dsearch(); }, "secondary xs", "Invert filter / 反轉篩選"));
    pill.append(btn("×", () => { dfilters.splice(i, 1); drawPills(); renderDiscoverSourceChips(); dsearch(); }, "secondary xs", "Remove filter / 移除篩選"));
  });
  if (dfilters.length > 1) {
    box.append(btn("Clear all / 清除全部", () => { dfilters = []; drawPills(); renderDiscoverSourceChips(); dsearch(); }, "secondary xs"));
  }
}

function renderDiscoverHits(r) {
  const cols = r.hits.columns.map((c) => c.name);
  const idx = dcols.map((c) => cols.indexOf(c)).filter((i) => i >= 0);
  const t = $("dhits");
  const body = tableHead(t, idx.map((i) => cols[i]));
  r.hits.rows.forEach((row, n) => {
    const key = (row[cols.indexOf("uid")] || n) + "";
    const detail = h("tr", { class: "doc" }, null);
    detail.hidden = !dopen.has(key);
    const td = h("td", { colspan: String(Math.max(1, idx.length)) }, detail);
    const toggle = () => {
      if (dopen.has(key)) dopen.delete(key); else dopen.add(key);
      tr.classList.toggle("sel", dopen.has(key));
      tr.setAttribute("aria-expanded", String(dopen.has(key)));
      detail.hidden = !dopen.has(key);
      if (!detail.hidden && !td.childNodes.length) drawDoc(td, cols, row);
    };
    const tr = makePickRow(body, dopen.has(key), toggle, { "aria-expanded": String(dopen.has(key)) });
    for (const i of idx) {
      const txt = row[i] === null ? "" : (typeof row[i] === "object" ? JSON.stringify(row[i]) : String(row[i]));
      h("td", { title: txt }, tr, txt);
    }
    body.appendChild(detail);
    if (!detail.hidden) drawDoc(td, cols, row);
  });
  if (!r.hits.rows.length) {
    const hasFilter = dfilters.length > 0 || $("dquery").value.trim().length > 0;
    const reset = hasFilter
      ? btn("Clear filters / 清除篩選", () => { dfilters = []; $("dquery").value = ""; drawPills(); renderDiscoverSourceChips(); dsearch(); }, "secondary xs")
      : null;
    renderEmptyRow(body, Math.max(1, idx.length), "No matching events / 沒有符合的事件", reset);
  }
}

async function dsearch() {
  $("derror").textContent = "";
  $("dstatus").textContent = "Searching… / 搜尋中…";
  $("dsearch").disabled = true;
  if (!lastDiscResult) {
    const bd = tableHead($("dhits"), dcols);
    renderEmptyRow(bd, dcols.length, "Searching events… / 搜尋事件中…");
  }
  for (const v of document.querySelectorAll("#dfields .vals")) v.remove();
  let r;
  try { r = await api("POST", "/discover/search", dbody({ limit: 200 })); }
  catch (e) { $("derror").textContent = e.message; $("dstatus").textContent = ""; $("dsearch").disabled = false; return; }
  $("dsearch").disabled = false;
  lastDiscResult = r;
  lastDiscSql = r.sql || "";
  lastDiscHist = r.histogram;
  show("dopensql", !!lastDiscSql);
  // Short names keep the Chinese within the 24 characters the label marker looks ahead. / 短名稱讓中文落在標記器向前檢查的 24 字元內。
  const tot = r.total, shown = r.hits.rows.length;
  $("dstatus").textContent = tot + " event(s) / " + tot + " 筆事件 · " + shown + " shown / " + shown + " 筆顯示 · " + r.elapsed_ms + " ms · interval " + r.interval + " / 間隔 " + r.interval;
  const hist = $("dhist"); hist.replaceChildren();
  const spec = chartSpec(r.histogram);
  if (spec) lineChart(hist, r.histogram, spec);
  renderDiscoverHits(r);
}

function drawDoc(td, cols, row) {
  const obj = {};
  cols.forEach((c, i) => { if (row[i] !== null && row[i] !== "") obj[c] = row[i]; });
  const bar = h("div", { class: "row", style: "margin:0 0 6px" }, td);
  bar.append(btn("Copy JSON / 複製 JSON", () => copyText(JSON.stringify(obj, null, 2)), "secondary xs"));
  const kvBox = h("div", { class: "kv" }, td);
  cols.forEach((c, i) => {
    const v = row[i];
    if (v === null || v === "") return;
    const btns = h("span", {}, kvBox);
    if (dfields.includes(c) && c !== "time" && c !== "received_time") {
      btns.append(
        btn("+", (e) => { e.stopPropagation(); addFilter(c, String(v), false); }, "secondary xs", `Include ${c}`),
        btn("−", (e) => { e.stopPropagation(); addFilter(c, String(v), true); }, "secondary xs", `Exclude ${c}`)
      );
    }
    h("span", {}, kvBox, c);
    const val = h("span", { style: "white-space:pre-wrap; overflow-wrap:anywhere" }, kvBox, typeof v === "object" ? JSON.stringify(v, null, 2) : String(v));
    if (c === "raw_data" && typeof v === "string") { try { val.textContent = JSON.stringify(JSON.parse(v), null, 2); } catch (_) {} }
  });
}

$("dopensql").onclick = () => {
  if (!lastDiscSql) return;
  setMode("sql");
  $("sql").value = lastDiscSql;
  texts.sql = lastDiscSql;
  navigate("app");
};
$("dsearch").onclick = dsearch;
$("drange").onchange = dsearch;
$("dquery").oninput = renderDiscoverSourceChips;
$("dquery").addEventListener("keydown", (e) => { if (e.key === "Enter") dsearch(); });

