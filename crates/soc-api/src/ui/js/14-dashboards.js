// ---- Dashboards / 儀表板 ----
async function loadDashboards(keep) {
  $("dasherror").textContent = "";
  $("panels").replaceChildren(h("div", { class: "muted", style: "padding:16px 0" }, null, "Loading dashboards… / 載入儀表板中…"));
  try { dashboards = await api("GET", "/dashboards"); } catch (e) { $("dasherror").textContent = e.message; return; }
  const pick = $("dashpick"), want = keep || pick.value || (dashboards[0] && dashboards[0].id);
  pick.replaceChildren(...dashboards.map((d) => h("option", { value: d.id }, null, d.name + (d.builtin ? " (built-in / 內建)" : ""))));
  if (dashboards.some((d) => d.id === want)) pick.value = want;
  drawDashboard();
}
function currentDashboard() { return dashboards.find((d) => d.id === $("dashpick").value); }

async function drawStrip() {
  const box = $("strip"); box.replaceChildren();
  try {
    const s = await api("GET", "/alerts/summary");
    const item = (n, label, onclick) => {
      const span = h("span", {}, box);
      h("b", {}, span, String(n));
      const a = h("a", { style: "cursor:pointer" }, span, label);
      a.onclick = onclick;
    };
    item(s.new, "new alerts / 新告警", () => { $("fstatus").value = "new"; navigate("alertsview"); });
    for (const sv of ["critical", "high"]) if (s.new_by_severity[sv]) {
      const span = h("span", {}, box);
      span.append(sev(sv), " " + s.new_by_severity[sv]);
    }
    item(s.acknowledged, "acknowledged / 已確認", () => { $("fstatus").value = "acknowledged"; navigate("alertsview"); });
    item(s.open_cases, "open cases / 未關閉案件", () => navigate("casesview"));
  } catch (_) {}
}

function drawDashboard() {
  const d = currentDashboard(), grid = $("panels");
  grid.replaceChildren();
  if (d && currentView === "dashview") setHash("dashview", d.id);
  $("dashdesc").textContent = d ? (d.description || "") : "";
  $("dashupdated").textContent = d && d.updated ? I18N.join(": ", "Updated / 更新", `${d.updated_by || "—"} · ${when(d.updated)}`) : "";
  const editable = !!d && !d.builtin && canWrite();
  show("dashedit", editable);
  show("dashaddpanel", editable);
  show("dashdelete", editable);
  show("dashclone", !!d && canWrite());
  drawStrip();
  if (!d) return;
  const run = ++dashRun;
  drawn = [];
  const to = new Date(), from = new Date(to.getTime() - Number($("dashrange").value) * 1000);
  if (!d.panels.length) {
    h("div", { class: "empty-state" }, grid, "No panels yet. Add one from Search or click + Panel. / 暫無面板，可從搜尋頁加入或點擊「+ 新增面板」。");
    return;
  }
  d.panels.forEach((p, n) => {
    const card = h("div", { class: "panel" }, grid);
    card.style.gridColumn = "span " + (p.width || 1);
    const head = h("div", { class: "panel-head" }, card);
    h("span", {}, head, p.title);
    const acts = h("span", { class: "panel-acts" }, head);
    acts.append(btn("↗", () => {
      const filled = p.sql.replace(/\$from/g, "'" + from.toISOString() + "'").replace(/\$to/g, "'" + to.toISOString() + "'").replace(/\$bucket/g, "INTERVAL '15 minutes'");
      setMode("sql");
      $("sql").value = filled;
      texts.sql = filled;
      navigate("app");
    }, "secondary xs", `Open ${p.title} in search / 在搜尋中開啟 ${p.title}`));
    if (editable) {
      if (n > 0) acts.append(btn("←", () => movePanel(d, n, -1), "secondary xs", `Move ${p.title} left / 向左移動 ${p.title}`));
      if (n < d.panels.length - 1) acts.append(btn("→", () => movePanel(d, n, 1), "secondary xs", `Move ${p.title} right / 向右移動 ${p.title}`));
      acts.append(btn("✎", () => panelModal(d, n), "secondary xs", `Edit ${p.title} / 編輯面板 ${p.title}`));
      acts.append(btn("×", () => removePanel(d, n), "secondary xs", `Remove ${p.title} / 移除面板 ${p.title}`));
    }
    const body = h("div", { class: "pbody muted" }, card, "Loading… / 載入中…");
    body.title = p.sql;
    api("POST", "/dashboards/" + encodeURIComponent(d.id) + "/panels/" + n + "/run", { from: from.toISOString(), to: to.toISOString() })
      .then((out) => { if (run === dashRun) { drawn.push([body, p, out]); drawPanel(body, p, out); } })
      .catch((e) => { if (run === dashRun) { body.className = "pbody err"; body.textContent = e.message; } });
  });
}

function drawPanel(body, p, out) {
  body.className = "pbody";
  body.replaceChildren();
  if (!out.rows.length) { body.className = "pbody muted"; body.textContent = "No data / 無資料"; return; }
  if (p.viz === "stat") {
    h("div", { class: "stat" }, body, String(out.rows[0][0] ?? ""));
    h("div", { class: "muted" }, body, out.elapsed_ms + " ms");
    return;
  }
  if (p.viz !== "table") {
    const spec = chartSpec(out);
    if (spec && (spec.type === "line" ? lineChart(body, out, spec) : barChart(body, out, spec))) return;
    body.replaceChildren();
  }
  const w = h("div", { class: "table-wrap" }, body), t = h("table", {}, w);
  const bd = tableHead(t, out.columns.map((c) => c.name));
  for (const r of out.rows.slice(0, 200)) {
    const tr = bd.insertRow();
    r.forEach((v, ci) => {
      const txt = v === null ? "" : (typeof v === "object" ? JSON.stringify(v) : String(v));
      const td = h("td", { title: txt }, tr, txt);
      if (txt.length > 36) { td.className = "cell-click"; td.onclick = () => inspectCell(out.columns[ci].name, v); }
    });
  }
}

async function saveDashboard(d, panels, meta) {
  return api("PUT", "/dashboards/" + encodeURIComponent(d.id), {
    name: meta ? meta.name : d.name,
    description: meta ? meta.description : (d.description || null),
    panels,
  });
}

async function movePanel(d, n, delta) {
  const panels = d.panels.map((p) => ({ title: p.title, sql: p.sql, viz: p.viz || "auto", width: p.width || 1 }));
  const [item] = panels.splice(n, 1);
  panels.splice(n + delta, 0, item);
  try { await saveDashboard(d, panels); loadDashboards(d.id); } catch (e) { $("dasherror").textContent = e.message; }
}

async function removePanel(d, n) {
  confirmModal("Remove panel / 移除面板", `Remove "${d.panels[n].title}"? / 移除「${d.panels[n].title}」？`, async () => {
    try { await saveDashboard(d, d.panels.filter((_, i) => i !== n)); loadDashboards(d.id); }
    catch (e) { $("dasherror").textContent = e.message; }
  }, true);
}

function panelModal(d, idx, initialSql) {
  const existing = idx !== null && idx !== undefined ? d.panels[idx] : null;
  openModal(existing ? "Edit panel / 編輯面板" : "Add panel / 新增面板", (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Title / 標題");
    const tIn = h("input", { required: true, value: existing ? existing.title : "" }, l1);
    const r = h("div", { class: "row" }, form);
    const l2 = h("label", { class: "f", style: "flex:1" }, r, "Visualization / 視覺化");
    const vSel = h("select", {}, l2);
    for (const [v, lbl] of [["auto", "Auto / 自動"], ["table", "Table / 表格"], ["stat", "Single stat / 單值"]]) h("option", { value: v }, vSel, lbl);
    vSel.value = existing ? (existing.viz || "auto") : "auto";
    const l3 = h("label", { class: "f", style: "flex:1" }, r, "Width (cols) / 寬度（欄）");
    const wSel = h("select", {}, l3);
    for (const w of [1, 2, 3]) h("option", { value: String(w) }, wSel, `${w} / 3`);
    wSel.value = String(existing ? (existing.width || 1) : 1);
    const l4 = h("label", { class: "f" }, form, "SQL ($from, $to, $bucket)");
    const sqlIn = h("textarea", { required: true }, l4);
    sqlIn.value = existing ? existing.sql : (initialSql || "SELECT date_bin($bucket, time) AS bucket, count(*) AS events FROM events WHERE time >= $from AND time < $to GROUP BY 1 ORDER BY 1");
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, "Save / 儲存");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    tIn.focus();
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      const panel = { title: tIn.value.trim(), sql: sqlIn.value, viz: vSel.value, width: Number(wSel.value) };
      const panels = d.panels.map((p) => ({ title: p.title, sql: p.sql, viz: p.viz || "auto", width: p.width || 1 }));
      if (existing) panels[idx] = panel; else panels.push(panel);
      try { await saveDashboard(d, panels); close(); loadDashboards(d.id); }
      catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  }, true);
}

function dashboardMetaModal(existing, cloneFrom) {
  openModal(existing ? "Edit dashboard / 編輯儀表板" : (cloneFrom ? "Clone dashboard / 複製儀表板" : "New dashboard / 新建儀表板"), (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Name / 名稱");
    const nameIn = h("input", { required: true, value: existing ? existing.name : (cloneFrom ? cloneFrom.name + " (Copy)" : "") }, l1);
    const l2 = h("label", { class: "f" }, form, "Description (optional) / 說明（選填）");
    const descIn = h("input", { value: (existing ? existing.description : (cloneFrom ? cloneFrom.description : "")) || "" }, l2);
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, "Save / 儲存");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    nameIn.focus();
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      const name = nameIn.value.trim();
      const description = descIn.value.trim() || null;
      try {
        let saved;
        if (existing) {
          saved = await saveDashboard(existing, existing.panels, { name, description });
        } else {
          const panels = cloneFrom ? cloneFrom.panels.map((p) => ({ title: p.title, sql: p.sql, viz: p.viz || "auto", width: p.width || 1 })) : [];
          saved = await api("POST", "/dashboards", { name, description, panels });
        }
        close();
        await loadDashboards(saved.id);
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  });
}

$("dashpick").onchange = drawDashboard;
$("dashrange").onchange = drawDashboard;
$("dashrefresh").onclick = drawDashboard;
$("dashnew").onclick = () => dashboardMetaModal(null, null);
$("dashclone").onclick = () => { const d = currentDashboard(); if (d) dashboardMetaModal(null, d); };
$("dashedit").onclick = () => { const d = currentDashboard(); if (d && !d.builtin) dashboardMetaModal(d, null); };
$("dashaddpanel").onclick = () => { const d = currentDashboard(); if (d && !d.builtin) panelModal(d, null); };
$("dashauto").onchange = () => {
  clearInterval(dashTimer);
  if ($("dashauto").checked) dashTimer = setInterval(() => { if (!$("dashview").hidden) drawDashboard(); }, 60000);
};
$("dashdelete").onclick = async () => {
  const d = currentDashboard();
  if (!d || d.builtin) return;
  confirmModal("Delete dashboard / 刪除儀表板", `Delete "${d.name}"? / 刪除儀表板「${d.name}」？`, async () => {
    try { await api("DELETE", "/dashboards/" + encodeURIComponent(d.id)); $("dashpick").value = ""; loadDashboards(); }
    catch (e) { $("dasherror").textContent = e.message; }
  }, true);
};

let resizeTimer = null;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    if (lastOut && !$("chart").hidden) drawChart(lastOut);
    if (!$("dashview").hidden) for (const [b, p, out] of drawn) drawPanel(b, p, out);
  }, 150);
});

$("todash").onclick = async () => {
  showError();
  let sql, mine;
  try {
    sql = await currentSql();
    mine = (await api("GET", "/dashboards")).filter((d) => !d.builtin);
  } catch (e) { showError(e); return; }
  openModal("Add to dashboard / 加入儀表板", (body, close) => {
    const form = h("form", {}, body);
    let pickSel = null;
    if (mine.length) {
      const l0 = h("label", { class: "f" }, form, "Dashboard / 選擇儀表板");
      pickSel = h("select", {}, l0);
      for (const d of mine) h("option", { value: d.id }, pickSel, d.name);
      h("option", { value: "__new__" }, pickSel, "+ Create new dashboard / 新建儀表板…");
    }
    const newWrap = h("div", {}, form);
    const lNew = h("label", { class: "f" }, newWrap, "New dashboard name / 新儀表板名稱");
    const newName = h("input", { placeholder: "My SOC Dashboard" }, lNew);
    const syncVis = () => {
      const creating = !pickSel || pickSel.value === "__new__";
      newWrap.hidden = !creating;
      newName.required = creating;
    };
    if (pickSel) pickSel.onchange = syncVis;
    syncVis();

    const l1 = h("label", { class: "f" }, form, "Panel title / 面板標題");
    const titleIn = h("input", { required: true, placeholder: "Panel title / 面板標題" }, l1);
    const r = h("div", { class: "row" }, form);
    const l2 = h("label", { class: "f", style: "flex:1" }, r, "Visualization / 視覺化");
    const vSel = h("select", {}, l2);
    for (const [v, lbl] of [["auto", "Auto / 自動"], ["table", "Table / 表格"], ["stat", "Single stat / 單值"]]) h("option", { value: v }, vSel, lbl);
    const l3 = h("label", { class: "f", style: "flex:1" }, r, "Width (cols) / 寬度");
    const wSel = h("select", {}, l3);
    for (const w of [1, 2, 3]) h("option", { value: String(w) }, wSel, `${w} / 3`);

    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, "Add / 加入");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    titleIn.focus();
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      const panel = { title: titleIn.value.trim(), sql, viz: vSel.value, width: Number(wSel.value) };
      try {
        let saved;
        if (pickSel && pickSel.value !== "__new__") {
          const d = mine.find((x) => x.id === pickSel.value);
          saved = await saveDashboard(d, [...d.panels, panel]);
        } else {
          saved = await api("POST", "/dashboards", { name: newName.value.trim(), panels: [panel] });
        }
        close();
        $("status").textContent = `Added to ${saved.name} / 已加入 ${saved.name}`;
        toast(`Added to ${saved.name} / 已加入儀表板 ${saved.name}`, "ok");
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  });
};

