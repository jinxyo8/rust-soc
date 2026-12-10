// ---- Modal system / 彈窗 ----
let modalCleanup = null;
function openModal(title, renderFn, wide = false) {
  if (modalCleanup) { modalCleanup(); modalCleanup = null; }
  $("modaltitle").textContent = title;
  $("modalbody").replaceChildren();
  $("modalbox").className = "modal" + (wide ? " wide-modal" : "");
  show("modalbg", true);
  renderFn($("modalbody"), closeModal);
  const onKey = (e) => { if (e.key === "Escape") closeModal(); };
  window.addEventListener("keydown", onKey);
  modalCleanup = () => window.removeEventListener("keydown", onKey);
}
function closeModal() {
  show("modalbg", false);
  $("modalbody").replaceChildren();
  if (modalCleanup) { modalCleanup(); modalCleanup = null; }
}
$("modalclose").onclick = closeModal;
$("modalbg").onclick = (e) => { if (e.target === $("modalbg")) closeModal(); };

function confirmModal(title, message, onConfirm, danger = false) {
  openModal(title, (body, close) => {
    h("p", { style: "margin:4px 0 14px" }, body, message);
    const row = h("div", { class: "row" }, body);
    row.append(
      btn("Confirm / 確認", async () => {
        close();
        await onConfirm();
      }, danger ? "danger" : ""),
      btn("Cancel / 取消", close, "secondary")
    );
  });
}

function inspectCell(colName, rawVal) {
  const txt = rawVal === null || rawVal === undefined ? "" : (typeof rawVal === "object" ? JSON.stringify(rawVal, null, 2) : String(rawVal));
  let pretty = txt;
  if (typeof rawVal === "string" && (txt.trim().startsWith("{") || txt.trim().startsWith("["))) {
    try { pretty = JSON.stringify(JSON.parse(txt), null, 2); } catch (_) {}
  }
  openModal(colName || "Value / 值", (body, close) => {
    h("pre", { class: "sql", style: "max-height:58vh" }, body, pretty);
    const row = h("div", { class: "row" }, body);
    row.append(btn("Copy / 複製", () => copyText(pretty)), btn("Close / 關閉", close, "secondary"));
  }, true);
}

