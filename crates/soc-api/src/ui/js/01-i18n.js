// ---- Language switch / 語言切換 ----
// Labels are written "English / 中文". Only one language is shown at a time; the choice is kept in localStorage
// (soc_lang) and defaults to the browser language. / 標籤以「English / 中文」撰寫；一次只顯示一種語言，選擇存於 localStorage（soc_lang），預設依瀏覽器語言。
const I18N = (() => {
  const CJK = /[⺀-鿿＀-￯　-〿]/;
  const NOCJK_TAIL = /[^⺀-鿿＀-￯]*$/;
  // The server marks every UI label separator with this per-response random key, so only text the UI itself wrote is
// translated; event data (which cannot know the key) is never rewritten. / 伺服器為每次回應的介面標籤分隔符加上隨機金鑰，因此只翻譯介面自己寫的文字，事件資料（無從得知金鑰）絕不會被改寫。
  const KEY = "__I18N_KEY__", SEP = " /" + KEY + " ", DOT = " · ";
  const cache = new Map();
  // A " / " starts a Chinese part when Chinese follows it directly and Latin text precedes it. / 「 / 」後緊接中文且前面有英文時，才視為語言分隔。
  const isStart = (s, pos, i) => {
    const r = s.slice(i + SEP.length, i + SEP.length + 24), m = r.search(CJK);
    return m >= 0 && r.slice(0, m).indexOf(SEP) < 0 && /[A-Za-z]/.test(s.slice(pos, i));
  };
  // Split "EN / ZH" (pairs may be chained with " · ") into {en, zh}; null when the text is not bilingual. / 拆成 {en, zh}；非雙語文字回傳 null。
  function split(s) {
    if (s.indexOf(SEP) < 0 || !CJK.test(s)) return null;
    if (cache.has(s)) return cache.get(s);
    const cands = [];
    for (let i = s.indexOf(SEP); i >= 0; i = s.indexOf(SEP, i + 1)) cands.push(i);
    let pos = 0, en = "", zh = "", found = false;
    for (;;) {
      const b = cands.find((c) => c >= pos && isStart(s, pos, c));
      if (b === undefined) { en += s.slice(pos); break; }
      found = true;
      en += s.slice(pos, b);
      const z = b + SEP.length;
      let end = -1;
      for (const c of cands) {
        if (c <= z) continue;
        const st = s.slice(z, c), k = st.lastIndexOf(DOT);
        if (k >= 0 && CJK.test(st.slice(0, k)) && !CJK.test(st.slice(k + 3)) && isStart(s, z + k + 3, c)) { end = z + k; break; }
      }
      if (end >= 0) { zh += s.slice(z, end) + DOT; en += DOT; pos = end + DOT.length; continue; }
      // Last pair. A value after "label: " or a trailing "(3)" is shared by both languages. / 最後一組：「標籤: 值」的值與尾端「(3)」兩種語言共用。
      // Only when the English part has no value of its own: "Search Host: x in Discover / 搜尋 主機: x" must not
      // gain a second ": x", and "All (200 of 315) / 全部 (200／315)" must not gain "315)". / 僅在英文部分本身沒有該值時共用：
      // 「Search Host: x in Discover / 搜尋 主機: x」不可再多一個「: x」，「All (200 of 315) / 全部 (200／315)」不可多出「315)」。
      const head = s.slice(pos, b), rest = s.slice(z), ci = rest.search(/[:：]\s+[^⺀-鿿＀-￯]+$/);
      const tail = rest.match(NOCJK_TAIL)[0];
      if (ci > 0 && ci <= 14 && CJK.test(rest.slice(0, ci)) && !/[:：]/.test(head)) { const sh = rest.slice(ci + 1); en += ":" + sh; zh += rest.slice(0, ci + 1) + sh; }
      else if (/^\s*\(\d[\d\s]*\)\s*$|^\s+\d[\d\s]*$/.test(tail) && CJK.test(rest.slice(0, rest.length - tail.length)) && !/\d\)?\s*$/.test(head)) { en += tail; zh += rest; }
      else zh += rest;
      break;
    }
    const out = found ? { en, zh } : null;
    cache.set(s, out);
    return out;
  }
  let lang = "en";
  try {
    const saved = localStorage.getItem("soc_lang");
    lang = saved === "zh" || saved === "en" ? saved : /^zh/i.test((navigator.languages && navigator.languages[0]) || navigator.language || "") ? "zh" : "en";
  } catch (_) {}
  const t = (s) => { if (typeof s !== "string") return s; const p = split(s); return p ? p[lang] : s; };
  // Join bilingual parts: join(": ", "Verdict / 結論", label) -> "Verdict: X / 結論: Y". / 合併雙語片段。
  function join(sep, ...parts) {
    const ps = parts.map((x) => split(String(x)) || { en: String(x), zh: String(x) });
    const en = ps.map((p) => p.en).join(sep), zh = ps.map((p) => p.zh).join(sep);
    return en === zh ? en : en + SEP + zh;
  }
  return {
    split, t, join,
    get lang() { return lang; },
    set lang(v) { lang = v; try { localStorage.setItem("soc_lang", v); } catch (_) {} },
  };
})();

// Rewrite the page in place: text nodes and title / aria-label / placeholder attributes. The original bilingual text is
// remembered so the language can be switched back and forth. Only text that carries the server's key is touched; log data never does.
// 就地改寫頁面文字與 title / aria-label / placeholder 屬性，並記住原始雙語文字；只有帶有伺服器金鑰的文字會被改動，日誌資料不會。
const i18nTexts = new WeakMap(), i18nAttrs = new WeakMap();
const I18N_ATTR = ["title", "aria-label", "placeholder"];
const I18N_SKIP = "script,style,textarea,pre,code,.mono,[data-raw]";
function i18nText(n) {
  const el = n.parentElement;
  if (!el || el.closest(I18N_SKIP)) return;
  const rec = i18nTexts.get(n), cur = n.nodeValue, orig = rec && cur === rec.shown ? rec.orig : cur, shown = I18N.t(orig);
  if (shown !== cur) n.nodeValue = shown;
  if (shown !== orig) i18nTexts.set(n, { orig, shown }); else i18nTexts.delete(n);
}
function i18nAttr(el, a) {
  const v = el.getAttribute(a);
  if (v === null) return;
  const recs = i18nAttrs.get(el) || {}, rec = recs[a], orig = rec && v === rec.shown ? rec.orig : v, shown = I18N.t(orig);
  if (shown !== v) el.setAttribute(a, shown);
  if (shown !== orig) recs[a] = { orig, shown }; else delete recs[a];
  i18nAttrs.set(el, recs);
}
function i18nApply(root) {
  if (root.nodeType === 3) { i18nText(root); return; }
  if (root.nodeType !== 1) return;
  const els = [root, ...root.querySelectorAll("[title],[aria-label],[placeholder]")];
  for (const el of els) for (const a of I18N_ATTR) if (el.hasAttribute(a)) i18nAttr(el, a);
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = w.nextNode(); n; n = w.nextNode()) i18nText(n);
}
function i18nTitle() { document.title = I18N.t(document.title); }

const $ = (id) => document.getElementById(id);
const show = (id, on) => { $(id).hidden = !on; };

class AuthError extends Error {}
const canWrite = () => !!principal && principal.role !== "viewer";

// Shared application state (declared upfront to avoid any temporal dead zone on boot).
let principal = null, canInvestigate = false, aiEnabled = false, catalog = null;
let playbookList = [], alertPollTimer = null, currentView = "app", challenge = null;
let savedCache = [], lastOut = null, sortCol = -1, sortAsc = true, view = "chart", mode = "sql";
let picked = new Set(), current = null, runPoll = null, queueItems = [];
let alertFilterCat = "", alertFilterSource = "";
// A rule picked from the Rules page; `Next` is applied when the alerts page opens. / 從規則頁選定的規則；`Next` 於開啟告警頁時套用。
let alertRule = null, alertRuleNext = null;
let casesCache = [], currentCaseId = null;
let rulesCache = [], ruleById = new Map(), channelsCache = [], currentRuleId = null;
let volumeData = null, volumeError = "", volumeByRule = new Map(), volumeSeq = 0;
let rdays = +loadPref("soc_rdays", "14"), rsort = loadPref("soc_rsort", "alerts");
if (![7, 14, 30].includes(rdays)) rdays = 14;
if (!["alerts", "noise", "name"].includes(rsort)) rsort = "alerts";
let huntsCache = [], huntLeadsByRule = new Map(), huntCasesByRule = new Map(), currentHuntName = null;
let huntRunsInFlight = new Set(), huntLastInv = new Map(), liveInvCache = new Map();
let dashboards = [], dashTimer = null, dashRun = 0, drawn = [];
let dfilters = [], dfields = [], dopen = new Set(), lastDiscSql = "", lastDiscHist = null, lastDiscResult = null;
let aiKeyEnv = "SOC_AI_API_KEY", aiDirty = false, usersCache = [];

const SEV_LABELS = {
  critical: "Critical / 嚴重",
  high: "High / 高",
  medium: "Medium / 中",
  low: "Low / 低",
  info: "Info / 資訊",
};
const STATUS_LABELS = {
  new: "New / 新",
  acknowledged: "Acknowledged / 已確認",
  closed: "Closed / 已關閉",
  open: "Open / 新建",
  in_progress: "In progress / 處理中",
};
const DISP_LABELS = {
  true_positive: "True positive / 真實威脅",
  benign: "Benign / 正常行為",
  false_positive: "False positive / 誤報",
};
const VERDICT_META = {
  true_positive: { label: "True positive / 真實威脅", cls: "err" },
  benign: { label: "Benign / 正常行為", cls: "ok" },
  false_positive: { label: "False positive / 誤報", cls: "warn" },
  unknown: { label: "Unknown / 無法判斷", cls: "neutral" },
};
const CONF_LABELS = { high: "High / 高", medium: "Medium / 中", low: "Low / 低" };
const SPEC_META = {
  main: { label: "First look (Main) / 首次調查（主調查）", cls: "accent" },
  identity: { label: "Identity & business / 身份與業務調查", cls: "hunt" },
  hunter: { label: "Threat hunter / 威脅獵捕", cls: "hunt" },
};
const ENTITY_KIND_LABELS = {
  agent: "AI agent / AI 代理",
  asset: "Cloud instance / 雲端主機",
  host: "Host / 主機",
  user: "User / 使用者",
  session: "Session / 工作階段",
  ip: "Source IP / 來源 IP",
  subject: "Subject / 對象",
};
const KNOWN_SOURCES = [
  { type: "linux:auditd", label: "Linux auditd", short: "auditd", pack: "linux" },
  { type: "linux:netfilter", label: "Linux netfilter", short: "netfilter", pack: "network" },
  { type: "syslog", label: "Linux syslog / auth", short: "syslog", pack: "linux" },
  { type: "aws:vpcflow", label: "AWS VPC Flow", short: "VPC Flow", pack: "network" },
  { type: "zeek", label: "Zeek (conn/dns/http/ssl)", short: "Zeek", pack: "network" },
  { type: "postgresql:pgaudit", label: "PostgreSQL pgaudit", short: "pgaudit", pack: "database" },
  { type: "mysql:audit", label: "MySQL audit_log", short: "MySQL Audit", pack: "database" },
  { type: "aws:cloudtrail", label: "AWS CloudTrail", short: "CloudTrail", pack: "cloud" },
  { type: "aws:waf", label: "AWS WAF", short: "WAF", pack: "cloud" },
  { type: "gcp:audit", label: "GCP Audit", short: "GCP Audit", pack: "cloud" },
  { type: "gcp:cloud_armor", label: "GCP Cloud Armor", short: "Cloud Armor", pack: "cloud" },
  { type: "m365:audit", label: "M365 Audit", short: "M365", pack: "cloud" },
  { type: "nginx:access", label: "Nginx Access", short: "Nginx", pack: "cloud" },
];

// api() with the server's `X-Total-Count` (matches before the page limit), or null when the route sends none.
// 同 api()，另回傳伺服器的 `X-Total-Count`（套用頁面上限前的符合筆數），該路由未提供時為 null。
async function apiPage(method, path, body) {
  let total = null;
  const data = await api(method, path, body, (r) => { const t = r.headers.get("X-Total-Count"); total = t === null ? null : Number(t); });
  return { data, total };
}

async function api(method, path, body, onResponse) {
  // The session is an HttpOnly cookie; X-SOC-Request guards against cross-site requests.
  const headers = { "Content-Type": "application/json", "X-SOC-Request": "1" };
  const r = await fetch("/api/v1" + path, {
    method,
    headers,
    credentials: "same-origin",
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (onResponse) onResponse(r);
  if (r.status === 204) return null;
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && !path.startsWith("/auth/")) {
    showLogin();
    throw new AuthError(data.error || "Sign in again / 請重新登入");
  }
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

function h(name, attrs, parent, text) {
  const e = document.createElement(name);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (v === true) e.setAttribute(k, "");
    else e.setAttribute(k, String(v));
  }
  if (text !== undefined) e.textContent = text;
  if (parent) parent.appendChild(e);
  return e;
}

function btn(text, onclick, cls, ariaLabel) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = text;
  b.onclick = onclick;
  if (cls) b.className = cls;
  if (ariaLabel) {
    b.setAttribute("aria-label", ariaLabel);
    b.title = ariaLabel;
  }
  return b;
}

function sev(s) {
  return h("span", { class: "sev " + (s || "info") }, null, SEV_LABELS[s] || s || "info");
}

function statusTag(s, kind) {
  const cls = kind || s || "";
  return h("span", { class: "tag " + cls }, null, STATUS_LABELS[s] || DISP_LABELS[s] || s);
}

function makePickRow(body, selected, onPick, attrs) {
  const tr = h("tr", Object.assign({ class: "pick" + (selected ? " sel" : ""), tabindex: "0" }, attrs || {}), body);
  tr.onclick = onPick;
  tr.onkeydown = (e) => {
    if (e.target !== tr) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onPick();
    }
  };
  return tr;
}

function renderEmptyRow(body, cols, text, actionBtn) {
  const tr = body.insertRow();
  const td = h("td", { colspan: String(cols), class: "empty-state" }, tr, text);
  if (actionBtn) {
    td.append(" ", actionBtn);
  }
}

function kv(box, pairs) {
  const d = h("div", { class: "kv" }, box);
  for (const [k, v] of pairs) {
    h("span", {}, d, k);
    const c = h("span", {}, d);
    if (v instanceof Node) c.append(v);
    else c.textContent = v ?? "";
  }
  return d;
}

function tableHead(t, heads) {
  t.replaceChildren();
  const thead = t.createTHead();
  const tr = thead.insertRow();
  for (const name of heads) {
    if (name instanceof Node) { const th = document.createElement("th"); th.append(name); tr.appendChild(th); }
    else h("th", {}, tr, name);
  }
  return t.createTBody();
}

function when(t) { return t ? new Date(t).toLocaleString() : ""; }

// Relative time ("5m ago", "5 分鐘前") in the page language. The language is read when the text is built, so it follows a language
// switch at the next refresh. A small clock difference between this browser and the server is shown as "just now".
// 以頁面語言顯示「5 分鐘前」；語言在產生文字時讀取，切換語言後於下次重新整理生效。瀏覽器與伺服器的小幅時鐘差顯示為「剛剛」。
const REL_SKEW_S = 30;
function relTime(t) {
  if (!t) return "";
  const ms = Date.now() - Date.parse(t);
  if (!isFinite(ms)) return "";
  const zh = I18N.lang === "zh";
  const s = Math.round(ms / 1000);
  if (s < 5 && s > -REL_SKEW_S) return zh ? "剛剛" : "just now";
  const fmt = (n, en, cn) => {
    const v = Math.abs(n);
    return n >= 0 ? (zh ? v + " " + cn + "前" : v + en + " ago") : (zh ? v + " " + cn + "後" : "in " + v + en);
  };
  if (Math.abs(s) < 60) return fmt(s, "s", "秒");
  const m = Math.round(s / 60);
  if (Math.abs(m) < 60) return fmt(m, "m", "分鐘");
  const hr = Math.round(m / 60);
  if (Math.abs(hr) < 48) return fmt(hr, "h", "小時");
  // Own line on purpose: a division on the same line as a Chinese string would look like a label separator. / 刻意獨立一行：與中文字串同行的除號會被誤認為標籤分隔符。
  const d = Math.round(hr / 24);
  return fmt(d, "d", "天");
}

function timeCell(t) {
  const sp = h("span", { title: when(t) + (t ? "\n" + t : "") }, null, relTime(t) || when(t));
  return sp;
}

// "Showing 200 of 315" with a button for the next page; hidden when everything is on screen.
// 「顯示 200／315」與載入更多按鈕；全部都已顯示時隱藏。
const PAGE_STEP = 200, PAGE_MAX = 1000;
function truncBanner(id, shown, total, limit, noun, onMore) {
  const el = $(id);
  if (!el) return;
  el.replaceChildren();
  const cut = total !== null && total > shown;
  el.hidden = !cut;
  if (!cut) return;
  const [en, zh] = noun;
  h("span", {}, el, `Showing ${shown} of ${total} ${en} / 顯示 ${shown}／${total} 筆${zh}`);
  if (limit < PAGE_MAX) {
    const b = h("button", { type: "button", class: "secondary sm" }, el, "Load more / 載入更多");
    b.onclick = () => onMore(Math.min(PAGE_MAX, limit + PAGE_STEP));
  } else {
    h("span", { class: "muted" }, el, " · Narrow the filters to see the rest / 請縮小篩選條件以查看其餘");
  }
}

function toast(msg, kind = "") {
  const t = h("div", { class: "toast " + kind }, $("toasts"), msg);
  setTimeout(() => t.remove(), 3600);
}

async function copyText(text, label) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = h("textarea", { style: "position:fixed;left:-9999px" }, document.body);
      ta.value = text;
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast((label || "Copied / 已複製"), "ok");
  } catch (_) {
    toast("Copy failed / 複製失敗", "err");
  }
}

