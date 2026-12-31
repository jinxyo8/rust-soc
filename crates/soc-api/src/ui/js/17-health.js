// ---- System Health / 系統健康狀態 ----
// The commit is told to signed-in users only, so it comes with the health
// details and not with the page. / 提交僅提供給已登入的使用者，因此隨健康狀態回傳，而不寫在頁面中。
function showBuild(b) {
  if (!b) return;
  const el = $("buildcommit");
  el.textContent = b.commit ? b.commit.slice(0, 7) : "commit unknown / 提交未知";
  el.title = b.commit ? `Built from commit ${b.commit} / 建置所用的提交：${b.commit}`
    : "This build was not told its commit / 此建置未取得提交資訊";
  el.hidden = false;
}

async function pollHealthBadge() {
  try {
    const d = await api("GET", "/health");
    showBuild(d.build);
    const ok = d.status === "ok";
    $("healthdot").className = "dot " + (ok ? "ok" : "degraded");
    $("healthtext").textContent = ok ? "OK / 正常" : "Degraded / 降級";
  } catch (_) {}
}

async function loadHealth() {
  const box = $("healthcontent");
  box.className = "muted";
  box.textContent = "Loading… / 載入中…";
  try {
    const d = await api("GET", "/health");
    box.className = "";
    box.replaceChildren();
    const ok = d.status === "ok";
    $("healthdot").className = "dot " + (ok ? "ok" : "degraded");
    $("healthtext").textContent = ok ? "OK / 正常" : "Degraded / 降級";

    const ban = h("div", { class: "banner " + (ok ? "ok" : "err") }, box);
    h("strong", {}, ban, ok ? "All systems operational / 系統運作正常" : "Degraded / 狀態降級");
    if (d.problems && d.problems.length) {
      const ul = h("ul", { style: "margin-top:4px; padding-left:18px; list-style:disc" }, ban);
      for (const p of d.problems) h("li", { style: "display:list-item; border:none; padding:2px 0" }, ul, p);
    }

    const grid = h("div", { class: "cards-grid" }, box);
    const card = (k, v) => {
      const c = h("div", { class: "metric-card" }, grid);
      h("div", { class: "k" }, c, k);
      h("div", { class: "v" }, c, String(v));
    };
    card("Store / 儲存後端", d.store || "—");
    card("Events written / 已寫入事件", d.pipeline ? d.pipeline.events_written : 0);
    card("WAL backlog / WAL 積壓", d.wal ? d.wal.backlog : 0);
    card("WAL segments / WAL 分段", d.wal ? d.wal.segments : 0);
    card("Dead letter / 死信數", d.dead_letter ?? 0);
    card("Store errors / 儲存錯誤", d.pipeline ? d.pipeline.store_errors : 0);
    if (d.alerts) card("Alert rules / 告警規則", `${d.alerts.enabled ?? 0} / ${d.alerts.rules ?? 0}`);
    if (d.detections) card("Sigma rules / Sigma 規則", d.detections.rules ?? 0);
    if (d.build) {
      showBuild(d.build);
      card("Version / 版本", d.build.version);
      card("Build commit / 建置提交", d.build.commit ? d.build.commit.slice(0, 12) : "unknown / 未知");
    }
    if (d.decoys) card("Decoy rules / 誘餌規則", d.decoys.rules ?? 0);

    if (d.pipeline && d.pipeline.last_store_error) {
      h("div", { class: "banner err" }, box, "Last store error / 最近儲存錯誤: " + d.pipeline.last_store_error);
    }

    const srcs = Object.entries(d.sources || {});
    if (srcs.length) {
      h("h4", { style: "margin:14px 0 6px" }, box, "Ingestion sources / 資料來源");
      const w = h("div", { class: "table-wrap" }, box);
      const t = h("table", {}, w);
      const bd = tableHead(t, ["Source / 名稱", "Events / 事件數", "Bytes / 位元組", "Parse errors / 解析錯誤", "Errors / 錯誤", "Lag (ms) / 延遲"]);
      for (const [name, m] of srcs) {
        const tr = bd.insertRow();
        h("td", { class: "mono" }, tr, name);
        h("td", {}, tr, String(m.events));
        h("td", {}, tr, String(m.bytes));
        h("td", {}, tr, String(m.parse_errors));
        h("td", {}, tr, String(m.errors));
        h("td", {}, tr, String(m.lag_ms));
      }
    }

    if (d.alerts && d.alerts.failing && d.alerts.failing.length) {
      h("h4", { style: "margin:14px 0 6px" }, box, "Failing rules / 錯誤規則");
      const ul = h("ul", { class: "slist" }, box);
      for (const name of d.alerts.failing) h("li", {}, ul, name);
    }

    if (d.detections && d.detections.failed && d.detections.failed.length) {
      h("h4", { style: "margin:14px 0 6px" }, box, "Skipped Sigma rules / 未載入的 Sigma 規則");
      const w = h("div", { class: "table-wrap" }, box);
      const t = h("table", {}, w);
      const bd = tableHead(t, ["Origin / 來源", "Reason / 原因"]);
      for (const [orig, reason] of d.detections.failed) {
        const tr = bd.insertRow();
        h("td", { class: "mono" }, tr, orig);
        h("td", { style: "white-space:normal" }, tr, reason);
      }
    }
  } catch (e) {
    box.className = "err";
    box.textContent = e.message;
  }
}
$("healthrefresh").onclick = loadHealth;

// Language: show one language at a time, follow DOM changes, remember the choice. / 語言：一次只顯示一種，隨 DOM 變動更新並記住選擇。
function applyLang() {
  document.documentElement.lang = I18N.lang === "zh" ? "zh-Hant" : "en";
  $("langbtn").textContent = I18N.lang === "zh" ? "EN" : "中文";
  i18nApply(document.body);
  i18nTitle();
}
$("langbtn").onclick = () => { I18N.lang = I18N.lang === "zh" ? "en" : "zh"; applyLang(); };
new MutationObserver((muts) => {
  for (const m of muts) {
    if (m.type === "childList") m.addedNodes.forEach(i18nApply);
    else if (m.type === "characterData") i18nText(m.target);
    else if (m.type === "attributes") i18nAttr(m.target, m.attributeName);
  }
}).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: I18N_ATTR });
applyLang();
applyTheme();
start();
