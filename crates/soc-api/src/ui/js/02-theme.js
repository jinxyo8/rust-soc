// ---- Theme / 主題 ----
const THEMES = ["auto", "light", "dark"];
const THEME_LABELS = { auto: "◐ Auto / ◐ 自動", light: "☀ Light / ☀ 淺色", dark: "☾ Dark / ☾ 深色" };
// Storage can throw in locked-down browsers; the page must still work. / 受限瀏覽器中儲存可能拋出例外，頁面仍需正常運作。
function loadPref(k, d) { try { return localStorage.getItem(k) || d; } catch (_) { return d; } }
function savePref(k, v) { try { localStorage.setItem(k, v); } catch (_) {} }
let theme = loadPref("soc_theme", "auto");
if (!THEMES.includes(theme)) theme = "auto";
function applyTheme() {
  if (theme === "auto") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", theme);
  $("themebtn").textContent = THEME_LABELS[theme];
  if (lastOut && !$("chart").hidden) drawChart(lastOut);
  if (!$("dashview").hidden) for (const [b, p, out] of drawn) drawPanel(b, p, out);
  if (!$("discoverview").hidden && lastDiscHist) {
    const hist = $("dhist"); hist.replaceChildren();
    const spec = chartSpec(lastDiscHist);
    if (spec) lineChart(hist, lastDiscHist, spec);
  }
}
$("themebtn").onclick = () => {
  theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
  savePref("soc_theme", theme);
  applyTheme();
};

