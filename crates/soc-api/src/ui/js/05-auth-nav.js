// ---- Auth & Navigation / 驗證與導覽 ----
const VIEWS = ["login", "enroll", "app", "discoverview", "alertsview", "casesview", "huntingview", "rulesview", "coverageview", "dashview", "settingsview", "healthview", "entityview"];

function screen(name) {
  currentView = name;
  for (const id of VIEWS) show(id, id === name);
  for (const b of document.querySelectorAll("nav button")) {
    const on = b.dataset.view === name;
    b.classList.toggle("on", on);
    if (on) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  const authed = name !== "login" && name !== "enroll";
  show("nav", authed);
  show("healthbtn", authed);
  if (name !== "alertsview") clearTimeout(runPoll);
}

function viewHash(name, subId) {
  const b = document.querySelector(`nav button[data-view="${name}"]`);
  const base = b ? b.dataset.hash : (name === "healthview" ? "health" : name === "entityview" ? "entity" : "search");
  return "#" + base + (subId ? "/" + encodeURIComponent(subId) : "");
}

function setHash(name, subId) {
  const hStr = viewHash(name, subId);
  if (location.hash !== hStr) history.replaceState(null, "", hStr);
}

function navigate(name, subId) {
  if (name === "settingsview" && (!principal || principal.role !== "admin")) name = "app";
  screen(name);
  setHash(name, subId);
  if (name === "alertsview") { alertRule = alertRuleNext; alertRuleNext = null; loadQueue().then(() => { if (subId) showAlert(subId); }); }
  if (name === "casesview") { loadCases().then(() => { if (subId) showCase(subId); }); }
  if (name === "huntingview") { loadHunts().then(() => { if (subId) showHunt(subId); }); }
  if (name === "rulesview") { loadRules().then(() => { if (subId) showRule(subId); }); }
  if (name === "coverageview") loadCoverage(subId);
  if (name === "dashview") loadDashboards(subId);
  if (name === "discoverview") openDiscover();
  if (name === "settingsview") loadSettings();
  if (name === "healthview") loadHealth();
  if (name === "entityview") loadEntity(subId);
}

function parseHash() {
  const raw = (location.hash || "").replace(/^#/, "");
  if (!raw) return { view: "app", subId: null };
  const [seg, ...rest] = raw.split("/");
  let subId = null;
  if (rest.length) { try { subId = decodeURIComponent(rest.join("/")); } catch (_) { subId = null; } }
  if (seg === "health") return { view: "healthview", subId: null };
  if (seg === "entity") return { view: "entityview", subId };
  const b = [...document.querySelectorAll("nav button")].find((x) => x.dataset.hash === seg);
  return { view: b ? b.dataset.view : "app", subId };
}

window.addEventListener("hashchange", () => {
  if (!principal || !principal.mfa_ok) return;
  const { view, subId } = parseHash();
  navigate(view, subId);
});

function showLogin() {
  principal = null;
  clearInterval(alertPollTimer);
  clearTimeout(runPoll);
  clearInterval(dashTimer);
  screen("login");
  show("who", false);
  show("loginform", true);
  show("mfaform", false);
  $("loginerr").textContent = "";
  $("password").value = "";
  $("username").focus();
}

$("loginform").onsubmit = async (e) => {
  e.preventDefault();
  $("loginerr").textContent = "";
  try {
    const r = await api("POST", "/auth/login", { username: $("username").value, password: $("password").value });
    $("password").value = "";
    if (r.result === "mfa_required") {
      challenge = r.challenge;
      show("loginform", false);
      show("mfaform", true);
      $("mfacode").focus();
    } else {
      start();
    }
  } catch (err) { $("loginerr").textContent = err.message; }
};
$("mfaback").onclick = () => { show("loginform", true); show("mfaform", false); $("loginerr").textContent = ""; };
$("mfaform").onsubmit = async (e) => {
  e.preventDefault();
  $("loginerr").textContent = "";
  try {
    await api("POST", "/auth/mfa", { challenge, code: $("mfacode").value });
    $("mfacode").value = "";
    start();
  } catch (err) {
    $("loginerr").textContent = err.message;
    $("mfacode").value = "";
    if (/expired|過期/i.test(err.message)) showLogin();
  }
};

async function enroll() {
  screen("enroll");
  show("enrollstep1", true);
  show("enrollstep2", false);
  $("enrollerr").textContent = "";
  try {
    const s = await api("POST", "/auth/mfa/setup");
    $("secret").textContent = s.secret.replace(/(.{4})/g, "$1 ").trim();
    $("otpauth").href = s.otpauth_uri;
    $("copysecret").onclick = () => copyText(s.secret, "Key copied / 金鑰已複製");
    $("enrollcode").focus();
  } catch (err) { $("enrollerr").textContent = err.message; }
}
$("enrollform").onsubmit = async (e) => {
  e.preventDefault();
  $("enrollerr").textContent = "";
  try {
    const r = await api("POST", "/auth/mfa/confirm", { code: $("enrollcode").value });
    $("codes").replaceChildren(...r.recovery_codes.map((c) => Object.assign(document.createElement("div"), { textContent: c })));
    $("copycodes").onclick = () => copyText(r.recovery_codes.join("\n"), "Recovery codes copied / 復原碼已複製");
    show("enrollstep1", false);
    show("enrollstep2", true);
  } catch (err) { $("enrollerr").textContent = err.message; }
};
$("enrolldone").onclick = () => start();
$("logout").onclick = async () => { await api("POST", "/auth/logout").catch(() => {}); showLogin(); };

$("chpwbtn").onclick = () => {
  openModal("Change password / 修改密碼", (body, close) => {
    const form = h("form", {}, body);
    const l1 = h("label", { class: "f" }, form, "Current password / 目前密碼");
    const cur = h("input", { type: "password", autocomplete: "current-password", required: true }, l1);
    const l2 = h("label", { class: "f" }, form, "New password / 新密碼");
    const nw = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12 }, l2);
    const l3 = h("label", { class: "f" }, form, "Confirm new password / 確認新密碼");
    const cf = h("input", { type: "password", autocomplete: "new-password", required: true }, l3);
    const msg = h("div", { class: "err", style: "margin-top:8px" }, form);
    const row = h("div", { class: "row" }, form);
    const sub = h("button", {}, row, "Update / 更新");
    row.append(btn("Cancel / 取消", close, "secondary"));
    form.onsubmit = async (e) => {
      e.preventDefault();
      msg.textContent = "";
      if (nw.value !== cf.value) { msg.textContent = "Passwords do not match / 兩次輸入的新密碼不一致"; return; }
      sub.disabled = true;
      try {
        await api("POST", "/auth/password", { current: cur.value, new: nw.value });
        close();
        toast("Password updated / 密碼已更新", "ok");
      } catch (err) {
        msg.textContent = err.message;
        sub.disabled = false;
      }
    };
  });
};

for (const b of document.querySelectorAll("nav button")) {
  b.onclick = () => navigate(b.dataset.view);
}
$("healthbtn").onclick = () => navigate("healthview");

async function start() {
  let me;
  try { me = await api("GET", "/auth/me"); } catch (_) { showLogin(); return; }
  if (!me.principal.mfa_ok) { enroll(); return; }
  principal = me.principal;
  const isRealUser = me.principal.user_id !== "open" && me.principal.user_id !== "api-token";
  $("whoname").textContent = me.principal.username + " · " + me.principal.role;
  show("who", me.principal.user_id !== "open");
  show("chpwbtn", isRealUser);
  for (const b of document.querySelectorAll(".write")) b.hidden = principal.role === "viewer";
  show("navsettings", principal.role === "admin");

  loadSaved();
  loadSummary();
  pollHealthBadge();
  clearInterval(alertPollTimer);
  alertPollTimer = setInterval(() => { if (principal) { loadSummary(); pollHealthBadge(); } }, 30000);

  api("GET", "/catalog").then((c) => {
    catalog = c;
    canInvestigate = !!c.investigate_enabled;
    aiEnabled = !!c.ai_enabled;
    renderCatalogSidebars();
    updateAskHint();
    if (currentView === "huntingview") show("haioff", !canInvestigate);
  }).catch(() => {});
  api("GET", "/playbooks").then((p) => { playbookList = p; }).catch(() => {});
  api("GET", "/archive").then(showArchiveSwitch).catch(() => {});

  const { view, subId } = parseHash();
  navigate(view, subId);
}

