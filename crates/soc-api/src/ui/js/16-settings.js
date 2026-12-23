// ---- Settings, Secrets & Users (Admin) / 設定、金鑰與使用者管理 ----
function say(id, text, ok) { const e = $(id); e.className = ok ? "ok" : "err"; e.textContent = text || ""; }

async function loadSettings() {
  say("aimsg", ""); say("secretmsg", ""); say("usermsg", ""); say("listmsg", ""); say("intelmsg", "");
  try { fillAi(await api("GET", "/settings/ai")); } catch (e) { say("aimsg", e.message); }
  loadSecrets();
  loadLists();
  loadIntel();
  loadUsers();
}

function fillAi(s) {
  const a = s.settings || s.file || {};
  aiKeyEnv = s.api_key_env;
  $("aienabled").checked = !!s.enabled;
  $("aiurl").value = a.base_url || "";
  $("aimodel").value = a.model || "";
  $("aikey").value = "";
  $("aikey").placeholder = s.key === "set"
    ? "Leave empty to keep the stored key / 留空則保留已儲存的金鑰"
    : "Paste your API key here / 在此貼上您的 API 金鑰";
  aiDirty = false;
  $("aiexternal").checked = a.external ?? true;
  $("aimask").checked = a.mask_fields ?? true;
  $("aiinvestigate").checked = a.investigate ?? true;
  $("aitimeout").value = a.timeout_secs ?? 60;
  $("aisteps").value = a.investigate_steps ?? 6;
  $("aiconcurrent").value = a.investigate_concurrent ?? 2;
  $("aiperhour").value = a.investigate_per_user_hour ?? 20;
  $("aiauto").value = a.auto_investigate ?? "off";
  $("aiautohour").value = a.auto_investigate_per_hour ?? 10;
  $("aiidentity").checked = a.auto_identity ?? true;
  $("aiidsteps").value = a.identity_steps ?? 4;
  $("aiescalate").checked = a.auto_escalate ?? true;
  $("aiescnotify").value = (a.escalate_notify || []).join(", ");
  $("aisource").textContent = {
    file: "In use: [ai] in the config file. Saving here replaces it until you switch back. / 目前使用設定檔中的 [ai]。在此儲存會覆寫之，直到切回設定檔。",
    web: "In use: saved here by " + s.updated_by + " at " + when(s.updated_at) + ". / 目前使用由 " + s.updated_by + " 於 " + when(s.updated_at) + " 在此儲存的設定。",
    none: "AI is not set up yet. / 尚未設定 AI。",
  }[s.source] || "";
  $("aikeystate").textContent = {
    set: "A key is stored as " + s.api_key_env + ". / 已儲存金鑰 " + s.api_key_env + "。",
    missing: "No key is stored. A model on your own network may not need one. / 尚未儲存金鑰。內網模型可能不需要金鑰。",
    withheld: "The key in use was not entered on this page for this address, or was changed elsewhere since, so it is not sent. Enter the key here again to use it. / 目前使用中的金鑰並非在本頁針對此位址輸入（或之後已在別處變更），因此不會自動帶入。若需在此使用，請重新輸入金鑰。",
  }[s.key] || "";
  show("aireset", s.source === "web");
  for (const el of $("aiform").elements) el.disabled = !s.editable;
}
$("aiform").oninput = $("aiform").onchange = () => { aiDirty = true; };
$("aiform").onsubmit = async (e) => {
  e.preventDefault(); say("aimsg", "");
  const body = {
    enabled: $("aienabled").checked,
    settings: {
      base_url: $("aiurl").value.trim(),
      model: $("aimodel").value.trim(),
      api_key_env: aiKeyEnv,
      external: $("aiexternal").checked,
      mask_fields: $("aimask").checked,
      investigate: $("aiinvestigate").checked,
      timeout_secs: +$("aitimeout").value,
      investigate_steps: +$("aisteps").value,
      investigate_concurrent: +$("aiconcurrent").value,
      investigate_per_user_hour: +$("aiperhour").value,
      auto_investigate: $("aiauto").value,
      auto_investigate_per_hour: +$("aiautohour").value,
      auto_identity: $("aiidentity").checked,
      identity_steps: +$("aiidsteps").value,
      auto_escalate: $("aiescalate").checked,
      escalate_notify: [...new Set($("aiescnotify").value.split(",").map((x) => x.trim()).filter(Boolean))],
    },
  };
  if ($("aikey").value.trim()) body.api_key = $("aikey").value.trim();
  try {
    fillAi(await api("PUT", "/settings/ai", body));
    say("aimsg", "Saved and in use. / 已儲存並生效。", true);
    api("GET", "/catalog").then((c) => { catalog = c; canInvestigate = !!c.investigate_enabled; aiEnabled = !!c.ai_enabled; updateAskHint(); show("haioff", !canInvestigate); }).catch(() => {});
  } catch (err) { say("aimsg", err.message); }
};
$("aitest").onclick = async () => {
  if (aiDirty) { say("aimsg", "You have changes that are not saved. Press Save first: Test checks the saved settings. / 尚有未儲存的變更。請先點擊儲存：測試檢查的是已儲存的設定。"); return; }
  say("aimsg", "Testing... / 測試中…", true);
  try {
    const r = await api("POST", "/settings/ai/test");
    if (r.ok) say("aimsg", "Connected in " + r.ms + " ms. Reply: " + r.reply + " / 連線成功，耗時 " + r.ms + " 毫秒，回覆：" + r.reply, true);
    else say("aimsg", I18N.join(": ", "Failed / 失敗", r.error));
  } catch (err) { say("aimsg", err.message); }
};
$("aireset").onclick = () => {
  confirmModal("Use config file / 改用設定檔",
    "Stop using the settings saved here and go back to [ai] in the config file? The stored key is kept. / 停止使用在此儲存的設定，改回設定檔中的 [ai]？已儲存的金鑰會保留。",
    async () => {
      try { fillAi(await api("DELETE", "/settings/ai")); say("aimsg", "Using the config file. / 已改用設定檔。", true); }
      catch (err) { say("aimsg", err.message); }
    });
};

async function loadSecrets() {
  $("secretlist").replaceChildren(h("li", { class: "muted" }, null, "Loading… / 載入中…"));
  try {
    const list = await api("GET", "/secrets");
    $("secretlist").replaceChildren(...(list.length ? list.map((x) => {
      const li = document.createElement("li");
      const name = h("span", { class: "mono", style: "font-size:12px", title: I18N.join(" ", "Updated / 更新於", when(x.updated)) }, null, x.name);
      li.append(name, btn("Delete / 刪除", () => {
        confirmModal("Delete secret / 刪除金鑰", `Delete the secret ${x.name}? / 刪除金鑰 ${x.name}？`, async () => {
          try { await api("DELETE", "/secrets/" + encodeURIComponent(x.name)); say("secretmsg", "Deleted " + x.name + ". / 已刪除。", true); loadSecrets(); }
          catch (err) { say("secretmsg", err.message); }
        }, true);
      }, "secondary xs"));
      return li;
    }) : [h("li", { class: "muted" }, null, "No stored secrets. / 沒有已儲存的金鑰。")]));
  } catch (err) { say("secretmsg", err.message); }
}
$("secretform").onsubmit = async (e) => {
  e.preventDefault();
  const name = $("secretname").value.trim();
  try {
    await api("PUT", "/secrets/" + encodeURIComponent(name), { value: $("secretvalue").value });
    $("secretvalue").value = "";
    say("secretmsg", "Saved " + name + ". / 已儲存。", true);
    loadSecrets();
    if (name === aiKeyEnv) fillAi(await api("GET", "/settings/ai"));
  } catch (err) { say("secretmsg", err.message); }
};

async function loadLists() {
  $("listlist").replaceChildren(h("li", { class: "muted" }, null, "Loading… / 載入中…"));
  try {
    const r = await api("GET", "/lists");
    const items = r.lists.map((x) => {
      const li = document.createElement("li");
      const fromConfig = x.origin && x.origin.kind === "config";
      const info = [x.rows + " row(s) / " + x.rows + " 列", x.columns.join(", ")];
      if (fromConfig) info.push("config file / 設定檔");
      if (x.used_by && x.used_by.length) info.push(I18N.join(": ", "used by / 使用於", x.used_by.join(", ")));
      const name = h("span", { class: "mono", style: "font-size:12px", title: (x.description ? x.description + " · " : "") + I18N.join(" ", "Updated / 更新於", when(x.updated)) }, null, x.name);
      li.append(name, h("span", { class: "muted", style: "font-size:11px; margin-left:6px" }, null, I18N.join(" · ", ...info)));
      if (!fromConfig) {
        li.append(btn("Edit / 編輯", async () => {
          try {
            const full = await api("GET", "/lists/" + encodeURIComponent(x.name) + "?limit=100000");
            $("listname").value = x.name;
            $("listdesc").value = x.description || "";
            if (full.columns.length === 1 && full.columns[0] === "value") {
              $("listformat").value = "lines";
              $("listtext").value = full.values.map((r) => r[0]).join("\n");
            } else {
              $("listformat").value = "json";
              $("listtext").value = JSON.stringify(full.values.map((r) => Object.fromEntries(full.columns.map((c, i) => [c, r[i]]))), null, 1);
            }
          } catch (err) { say("listmsg", err.message); }
        }, "secondary xs"));
        li.append(btn("Delete / 刪除", () => {
          confirmModal("Delete list / 刪除清單", `Delete the list ${x.name}? / 刪除清單 ${x.name}？`, async () => {
            try { await api("DELETE", "/lists/" + encodeURIComponent(x.name)); say("listmsg", "Deleted " + x.name + ". / 已刪除。", true); loadLists(); }
            catch (err) { say("listmsg", err.message); }
          }, true);
        }, "secondary xs"));
      }
      return li;
    });
    for (const p of r.problems) {
      items.push(h("li", { class: "err" }, null, p.list + ": " + p.error));
    }
    $("listlist").replaceChildren(...(items.length ? items : [h("li", { class: "muted" }, null, "No lists. / 沒有清單。")]));
  } catch (err) { say("listmsg", err.message); }
}
$("listform").onsubmit = async (e) => {
  e.preventDefault();
  const name = $("listname").value.trim();
  try {
    const r = await api("PUT", "/lists/" + encodeURIComponent(name), {
      description: $("listdesc").value.trim(), format: $("listformat").value, text: $("listtext").value,
    });
    say("listmsg", `Saved ${name}: ${r.rows} rows. / 已儲存 ${name}：${r.rows} 列。`, true);
    loadLists();
  } catch (err) { say("listmsg", err.message); }
};

async function loadIntel() {
  $("intellist").replaceChildren(h("li", { class: "muted" }, null, "Loading… / 載入中…"));
  try {
    const r = await api("GET", "/intel");
    const items = r.feeds.map((x) => {
      const li = document.createElement("li");
      const info = [x.indicators + " indicator(s) / " + x.indicators + " 個指標", x.format];
      if (!x.enabled) info.push("off / 停用");
      else if (!x.active) info.push("not matched / 未比對");
      if (x.last_ok) info.push(I18N.join(" ", "Refreshed / 更新於", when(x.last_ok)));
      li.append(
        h("span", { class: "mono", style: "font-size:12px", title: x.source }, null, x.name),
        h("span", { class: "muted", style: "font-size:11px; margin-left:6px" }, null, I18N.join(" · ", ...info)),
      );
      if (x.last_error) li.append(h("div", { class: "err", style: "font-size:11px" }, null, x.last_error));
      if (x.enabled) {
        li.append(btn("Refresh now / 立即更新", async () => {
          try {
            await api("POST", "/intel/feeds/" + encodeURIComponent(x.name) + "/refresh");
            say("intelmsg", "Asked to refresh " + x.name + ". / 已要求更新。", true);
          } catch (err) { say("intelmsg", err.message); }
        }, "secondary xs"));
      }
      return li;
    });
    if (r.pending_indicators) {
      items.push(h("li", { class: "muted" }, null, r.pending_indicators + " new indicator(s) waiting for the look-back / " + r.pending_indicators + " 個新指標等待回溯比對"));
    }
    $("intellist").replaceChildren(...(items.length ? items : [h("li", { class: "muted" }, null, "No feeds. Add [[intel.feeds]] to the config. / 沒有來源，請在設定檔加入 [[intel.feeds]]。")]));
  } catch (err) { say("intelmsg", err.message); }
}
$("intelform").onsubmit = async (e) => {
  e.preventDefault();
  const value = $("intelvalue").value.trim();
  try {
    const r = await api("GET", "/intel/check?value=" + encodeURIComponent(value));
    if (!r.hits.length) { say("intelmsg", "No feed lists " + value + ". / 沒有來源列出此值。", true); return; }
    say("intelmsg", r.hits.map((x) => x.indicator + " (" + x.kind + ", " + x.feed + (x.note ? ": " + x.note : "") + ")").join("; "), false);
  } catch (err) { say("intelmsg", err.message); }
};

async function loadUsers() {
  show("openmodewarn", principal && principal.user_id === "open");
  try {
    usersCache = await api("GET", "/users");
    const t = $("userlist");
    const bd = tableHead(t, ["Username / 使用者名稱", "Role / 角色", "MFA", "Status / 狀態", "Last login / 最近登入", "Actions / 操作"]);
    for (const u of usersCache) {
      const tr = bd.insertRow();
      const nameCell = h("td", {}, tr, u.username);
      if (u.display_name) nameCell.append(" ", h("span", { class: "muted" }, null, `(${u.display_name})`));
      h("td", {}, tr).append(statusTag(u.role, u.role === "admin" ? "accent" : ""));
      h("td", {}, tr, u.sso ? "SSO" : u.mfa_enabled ? `On (${u.recovery_codes_left})` : "Off");
      const st = h("td", {}, tr);
      if (u.disabled) st.append(statusTag("disabled", "err"));
      else if (u.locked_until && Date.parse(u.locked_until) > Date.now()) st.append(statusTag("locked", "warn"));
      else st.append(statusTag("active", "ok"));
      h("td", {}, tr).append(u.last_login ? timeCell(u.last_login) : h("span", { class: "muted" }, null, "Never / 從未"));
      const acts = h("td", {}, tr);
      const row = h("span", { style: "display:inline-flex; gap:4px" }, acts);
      row.append(
        btn("Edit / 編輯", () => userEditModal(u), "secondary xs")
      );
      if (!u.sso) row.append(btn("Password / 密碼", () => userPasswordModal(u), "secondary xs"));
      if (u.mfa_enabled) {
        row.append(btn("Reset MFA / 重設 MFA", () => {
          confirmModal("Reset MFA / 重設多因素驗證", `Clear TOTP MFA for ${u.username}? They must set it up again at next sign-in; their API keys are revoked. / 清除 ${u.username} 的 TOTP？下次登入須重新設定；其 API 金鑰會一併撤銷。`, async () => {
            try { await api("POST", "/users/" + encodeURIComponent(u.id) + "/reset-mfa"); say("usermsg", "MFA reset / 已重設 MFA", true); loadUsers(); }
            catch (err) { say("usermsg", err.message); }
          }, true);
        }, "secondary xs"));
      }
      if (u.username !== principal.username) {
        row.append(btn("×", () => {
          confirmModal("Delete user / 刪除使用者", `Delete user ${u.username}? / 刪除使用者 ${u.username}？`, async () => {
            try { await api("DELETE", "/users/" + encodeURIComponent(u.id)); say("usermsg", "Deleted " + u.username + " / 已刪除", true); loadUsers(); }
            catch (err) { say("usermsg", err.message); }
          }, true);
        }, "danger xs", `Delete user ${u.username} / 刪除使用者 ${u.username}`));
      }
    }
    if (!usersCache.length) {
      renderEmptyRow(bd, 6, "No local users yet / 尚無本地使用者");
    }
  } catch (err) { say("usermsg", err.message); }
}

$("usernew").onclick = () => {
  openModal("New user / 新建使用者", (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Username / 使用者名稱");
    const uIn = h("input", { required: true, pattern: "[A-Za-z0-9._-]+" }, l1);
    const l2 = h("label", { class: "f" }, form, "Display name (optional) / 顯示名稱（選填）");
    const dIn = h("input", {}, l2);
    const l3 = h("label", { class: "f" }, form, "Role / 角色");
    const rSel = h("select", {}, l3);
    for (const r of ["viewer", "analyst", "admin"]) h("option", { value: r }, rSel, r);
    const l4 = h("label", { class: "f" }, form, "Password (min 12 chars) / 密碼（至少 12 字元）");
    const pIn = h("input", { type: "password", required: true, minlength: 12 }, l4);
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, "Create / 建立");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    uIn.focus();
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      try {
        await api("POST", "/users", { username: uIn.value.trim(), display_name: dIn.value.trim() || null, role: rSel.value, password: pIn.value });
        close();
        say("usermsg", "User created / 使用者已建立", true);
        loadUsers();
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  });
};

function userEditModal(u) {
  openModal(I18N.join(": ", "Edit user / 編輯使用者", u.username), (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Display name / 顯示名稱");
    const dIn = h("input", { value: u.display_name || "" }, l1);
    const l2 = h("label", { class: "f" }, form, "Role / 角色");
    const rSel = h("select", {}, l2);
    for (const r of ["viewer", "analyst", "admin"]) h("option", { value: r }, rSel, r);
    rSel.value = u.role;
    const cLbl = h("label", { class: "c" }, form);
    const disCb = h("input", { type: "checkbox" }, cLbl);
    disCb.checked = !!u.disabled;
    h("span", {}, cLbl, "Disabled / 停用帳號");
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, "Save / 儲存");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      const patch = {};
      if (rSel.value !== u.role) patch.role = rSel.value;
      const dn = dIn.value.trim() || null;
      if (dn !== (u.display_name || null)) patch.display_name = dn;
      if (disCb.checked !== !!u.disabled) patch.disabled = disCb.checked;
      if (!Object.keys(patch).length) { close(); return; }
      try {
        await api("PATCH", "/users/" + encodeURIComponent(u.id), patch);
        close();
        say("usermsg", "Updated " + u.username + " / 已更新", true);
        loadUsers();
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  });
}

function userPasswordModal(u) {
  openModal(I18N.join(": ", "Set password / 設定密碼", u.username), (body, close) => {
    const form = h("form", {}, body);
    const l = h("label", { class: "f" }, form, "New password (min 12 chars) / 新密碼（至少 12 字元）");
    const pIn = h("input", { type: "password", required: true, minlength: 12 }, l);
    const msg = h("div", { class: "err", style: "margin-top:6px" }, form);
    const brow = h("div", { class: "row" }, form);
    const sub = h("button", {}, brow, "Set password / 設定");
    brow.append(btn("Cancel / 取消", close, "secondary"));
    pIn.focus();
    form.onsubmit = async (e) => {
      e.preventDefault();
      sub.disabled = true;
      try {
        await api("POST", "/users/" + encodeURIComponent(u.id) + "/password", { password: pIn.value });
        close();
        say("usermsg", "Password updated for " + u.username + "; API keys revoked / 已更新密碼並撤銷其 API 金鑰", true);
      } catch (err) { msg.textContent = err.message; sub.disabled = false; }
    };
  });
}

