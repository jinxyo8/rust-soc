// ---- Entity page / 實體頁面 (ADR 0035, ADR 0047) ----
// What rust-soc knows about one host, user, address, session or AI agent.
// 系統對單一主機、使用者、位址、工作階段或 AI 代理所知的一切。

function entityHref(e) { return "#entity/" + encodeURIComponent(e); }

function entityLink(e) {
  const a = h("a", { href: entityHref(e), class: "mono" }, null, e);
  return a;
}

const AGENT_KIND_LABELS = {
  coding_cli: "Coding agent / 程式碼代理",
  mcp_server: "MCP server / MCP 伺服器",
  api_key: "API key / API 金鑰",
  cloud_identity: "Cloud identity / 雲端身分",
};
const AGENT_ACTION_LABELS = {
  process_spawn: "Program starts / 程式啟動",
  cred_read: "Credential reads / 讀取憑證",
  net_connect: "Connections / 對外連線",
  model_call: "Model calls / 模型呼叫",
  tool_call: "MCP tool calls / MCP 工具呼叫",
  cloud_api: "Cloud API calls / 雲端 API 呼叫",
  other: "Other / 其他",
};
// How a tool or a destination compares with the agent's row. / 工具或目的地與代理登記列的比較結果。
const AGENT_JUDGED = {
  yes: { label: "Allowed / 允許", cls: "ok" },
  allowed: { label: "Allowed / 允許", cls: "ok" },
  no: { label: "Not allowed / 不允許", cls: "err" },
  off_list: { label: "Off its list / 不在清單中", cls: "err" },
  model_api: { label: "Model API / 模型 API", cls: "neutral" },
  local: { label: "Local / 本機", cls: "neutral" },
  unlisted: { label: "No list, not judged / 未設定清單，不判斷", cls: "neutral" },
  unknown: { label: "Name not known / 名稱不明", cls: "neutral" },
};

// The Agent section: who the agent is, where it may run and was seen, and what it may do. Ids, tools and names come
// from logs, so everything is built as text nodes. / 代理區塊：代理是誰、可在哪裡執行與實際出現之處，以及權限。
function agentPairs(a) {
  const d = a.decl, s = a.seen;
  const tag = (cls, text) => h("span", { class: "tag " + cls }, null, text);
  const span = (...parts) => { const e = h("span"); e.append(...parts); return e; };
  const kind = (d && d.kind) || (s && s.kind);
  // Declared values, then the seen ones; the ones the row does not list are marked. An empty list means anywhere, for
  // an agent recognised by its programs (a key or a cloud identity has no host to restrict).
  // 先列登記的值，再列實際出現的值，並標示登記列未包含者。對以程式辨識的代理，清單空白表示不限（金鑰與雲端身分沒有主機可限制）。
  const where = (label, declared, seen, covers) => {
    const e = span();
    const said = declared.length ? declared.join(", ") : d && d.programs.length ? "Anywhere / 不限" : "";
    if (said) e.append(said);
    if (seen.length) {
      if (said) e.append(" · ");
      e.append("Seen / 實際出現", ": ");
      seen.forEach((v, i) => {
        if (i) e.append(", ");
        e.append(entityLink(label + ":" + v));
        if (d && declared.length && !declared.some((p) => covers(p.toLowerCase(), v.toLowerCase()))) {
          e.append(" ", tag("warn", "Not in its row / 不在登記列中"));
        }
      });
    }
    return said || seen.length ? e : null;
  };
  // Hosts match by full or short name, as in the inventory. / 主機以完整或簡短名稱比對，與清冊相同。
  const short = (n) => n.split(".")[0];
  const sameHost = (p, v) => p === v || (!p.includes(".") && p === short(v)) || (!v.includes(".") && short(p) === v);
  const pairs = [["Status / 狀態", a.declared
    ? tag("ok", "Declared / 已登記")
    : s ? tag("err", "Undeclared (shadow AI) / 未登記（影子 AI）") : tag("neutral", "Not declared, not seen / 未登記，也未出現")]];
  if (kind) pairs.push(["Kind / 種類", AGENT_KIND_LABELS[kind] || kind]);
  if (s && s.product) pairs.push(["Product / 產品", s.product]);
  if (d) {
    pairs.push(["Importance / 重要性", d.importance]);
    pairs.push(["Owner / 負責人", d.owner || "Not set / 未設定"]);
  }
  const hosts = where("host", d ? d.hosts : [], s ? s.hosts : [], sameHost);
  const users = where("user", d ? d.users : [], s ? s.users : [], (p, v) => p === v);
  if (hosts) pairs.push(["Hosts / 主機", hosts]);
  if (users) pairs.push(["Users / 使用者", users]);
  if (d) {
    if (d.identities.length) pairs.push(["Identities / 身分", h("span", { class: "mono" }, null, d.identities.join(", "))]);
    const list = (v) => v.length ? v.join(", ") : "No list, not judged / 未設定清單，不判斷";
    pairs.push(["Allowed tools / 允許的工具", list(d.allowed_tools)]);
    pairs.push(["Allowed egress / 允許的連線", list(d.allowed_egress)]);
    pairs.push(["Model providers / 模型提供者", list(d.model_providers)]);
    pairs.push(["Read-only / 唯讀", d.read_only ? "Yes / 是" : "No / 否"]);
  }
  if (s) {
    pairs.push(["Agent first seen / 代理首次出現", when(s.first_seen)]);
    pairs.push(["Agent last seen / 代理最後出現", when(s.last_seen) + " (" + relTime(s.last_seen) + ")"]);
    pairs.push(["Program starts / 程式啟動次數", String(s.starts)]);
  }
  return pairs;
}

function agentTables(box, act) {
  const judged = (v) => {
    const m = AGENT_JUDGED[v];
    return h("span", { class: "tag " + (m ? m.cls : "neutral") }, null, m ? m.label : v || "-");
  };
  const table = (title, heads, rows) => {
    if (!rows || !rows.length) return;
    h("h4", {}, box, title);
    const t = h("table", {}, box);
    const body = tableHead(t, heads);
    for (const cells of rows) {
      const tr = h("tr", {}, body);
      for (const c of cells) {
        const td = h("td", {}, tr);
        if (c instanceof Node) td.append(c); else td.textContent = c;
      }
    }
  };
  table("What it did in 24 hours / 24 小時內的動作", ["Action / 動作", "Events / 事件"],
    (act.actions_24h || []).map((x) => [AGENT_ACTION_LABELS[x.action] || x.action || "-", String(x.count)]));
  table("MCP tools in 24 hours / 24 小時內的 MCP 工具", ["Tool / 工具", "Allowed / 允許", "Calls / 次數"],
    (act.tools_24h || []).map((x) => [x.tool || "-", judged(x.tool_allowed), String(x.count)]));
  table("Connections in 24 hours / 24 小時內的對外連線", ["Destination / 目的地", "Its list / 清單比對", "Connections / 次數"],
    (act.egress_24h || []).map((x) => [x.destination || "-", judged(x.egress), String(x.count)]));
}

async function loadEntity(e) {
  const box = $("entitycontent");
  $("entitytitle").textContent = e || "";
  box.replaceChildren(h("div", { class: "muted" }, null, "Loading… / 載入中…"));
  const idx = String(e || "").indexOf(":");
  if (idx <= 0) { box.replaceChildren(h("div", { class: "err" }, null, "Not an entity. / 不是實體。")); return; }
  const kind = e.slice(0, idx), val = e.slice(idx + 1);
  let r;
  try { r = await api("GET", "/entities/" + encodeURIComponent(kind) + "/" + encodeURIComponent(val)); }
  catch (err) { box.replaceChildren(h("div", { class: "err" }, null, err.message)); return; }
  box.replaceChildren();
  const kRaw = ENTITY_KIND_LABELS[r.kind] || r.kind;
  $("entitytitle").textContent = I18N.t(kRaw) + ": " + r.value;

  const pairs = [];
  if (r.agent) {
    pairs.push(...agentPairs(r.agent));
  } else if (r.inventory) {
    const c = r.inventory;
    const bits = [c.name, c.importance + " " + c.kind];
    if (c.owner) bits.push("owner " + c.owner);
    if (c.role) bits.push("role " + c.role);
    pairs.push(["Inventory / 資產清冊", bits.join(" · ")]);
  } else {
    pairs.push(["Inventory / 資產清冊", "Not in the inventory / 不在資產清冊中"]);
  }
  if (r.kind === "ip") {
    pairs.push(["Threat intel / 威脅情資", r.intel.length
      ? h("span", { class: "tag err" }, null, r.intel.map((x) => x.indicator + " (" + x.feed + (x.note ? ": " + x.note : "") + ")").join("; "))
      : "Not listed by any feed / 沒有來源列出"]);
  }
  const alertCounts = I18N.join(" · ", r.alerts_24h + " in 24 h / 24 小時內 " + r.alerts_24h + " 則", r.alerts_7d + " in 7 days / 7 天內 " + r.alerts_7d + " 則");
  // Counted in the newest 5,000 alerts only, which did not reach back 7 days. / 只計算最新 5,000 則告警，未涵蓋完整 7 天。
  pairs.push(["Alerts / 告警", r.alerts_limited
    ? I18N.join(" ", alertCounts, "(at least: counted in the newest 5,000 alerts / 至少：只計算最新 5,000 則告警)")
    : alertCounts]);
  pairs.push(["Open cases / 未結案件", String(r.open_cases)]);
  const a = r.activity;
  if (a) {
    pairs.push(["Events / 事件", I18N.join(" · ", a.events_24h + " in 24 h / 24 小時內 " + a.events_24h + " 筆", a.events_7d + " in 7 days / 7 天內 " + a.events_7d + " 筆")]);
    if (a.last_seen) pairs.push(["Last seen / 最後出現", when(a.last_seen) + " (" + relTime(a.last_seen) + ")"]);
    if (a.first_seen) pairs.push(["First seen in 7 days / 7 天內首次出現", when(a.first_seen)]);
  } else if (r.activity_error) {
    pairs.push(["Events / 事件", r.activity_error]);
  }
  kv(box, pairs);

  const row = h("div", { class: "row" }, box);
  row.append(btn("Search in Discover / 在日誌瀏覽中搜尋", () => openEntityInDiscover(r.entity), "secondary sm"));

  if (a && r.kind === "agent") agentTables(box, a);

  if (a && a.related) {
    const rel = a.related.filter((g) => g.values.length);
    if (rel.length) {
      h("h4", {}, box, "Seen with / 一同出現");
      const d = h("div", { class: "kv" }, box);
      for (const g of rel) {
        h("span", {}, d, I18N.t(ENTITY_KIND_LABELS[g.kind] || (g.kind === "source" ? "Log source / 日誌來源" : g.kind)));
        const c = h("span", {}, d);
        g.values.forEach((v, i) => {
          if (i) c.append(", ");
          if (g.kind === "source") c.append(v.value);
          else c.append(entityLink(g.kind + ":" + v.value));
          c.append(" (" + v.count + ")");
        });
      }
    }
  }

  h("h4", {}, box, "Alerts / 告警");
  if (!r.alerts.length) h("div", { class: "muted" }, box, "No alerts about it. / 沒有相關告警。");
  else {
    const t = h("table", {}, box);
    tableHead(t, ["Fired / 觸發", "Severity / 嚴重度", "Rule / 規則", "Rows / 筆數"]);
    const body = h("tbody", {}, t);
    for (const x of r.alerts) {
      const tr = makePickRow(body, false, () => navigate("alertsview", x.id));
      h("td", {}, tr, relTime(x.fired_at));
      h("td", {}, tr).append(sev(x.severity));
      h("td", {}, tr, x.rule_name);
      h("td", {}, tr, String(x.row_count));
    }
  }

  h("h4", {}, box, "Cases / 案件");
  if (!r.cases.length) h("div", { class: "muted" }, box, "No cases about it. / 沒有相關案件。");
  else {
    const t = h("table", {}, box);
    tableHead(t, ["Priority / 優先級", "Status / 狀態", "Title / 標題", "Updated / 更新"]);
    const body = h("tbody", {}, t);
    for (const c of r.cases) {
      const tr = makePickRow(body, false, () => navigate("casesview", c.id));
      h("td", {}, tr).append(priorityTag(c) || "");
      h("td", {}, tr).append(statusTag(c.status, c.status));
      h("td", {}, tr, c.title);
      h("td", {}, tr, relTime(c.updated));
    }
  }
}
$("entityback").onclick = () => history.back();
