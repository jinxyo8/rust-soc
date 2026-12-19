// ---- Entity page / 實體頁面 (ADR 0035) ----
// What rust-soc knows about one host, user, address or session.
// 系統對單一主機、使用者、位址或工作階段所知的一切。

function entityHref(e) { return "#entity/" + encodeURIComponent(e); }

function entityLink(e) {
  const a = h("a", { href: entityHref(e), class: "mono" }, null, e);
  return a;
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
  if (r.inventory) {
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
