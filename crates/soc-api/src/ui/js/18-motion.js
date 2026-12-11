// ---- Motion: count-up numbers / 動態：數字累加 ----
// Single stats and the nav counters count up from 0 to their value. Nothing runs when the user prefers reduced motion.
// 單值統計與導覽計數由 0 累加到目標值；使用者偏好減少動態時不執行。
(() => {
  const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  const DURATION = 600;
  // Only count up right after the user opens a view, so a background refresh never replays it. / 只在使用者剛開啟檢視後累加，背景更新不會重播。
  let lastNav = performance.now();
  const mark = () => { lastNav = performance.now(); };
  document.addEventListener("click", (e) => { if (e.target.closest && e.target.closest("nav button")) mark(); }, true);
  addEventListener("hashchange", mark);
  const countUp = (el) => {
    if (mq.matches || el.dataset.counted || performance.now() - lastNav > 1500) return;
    const text = el.textContent.trim();
    if (!/^\d{1,9}$/.test(text)) return; // plain integers only; leave rates, bytes and text as they are
    const target = Number(text);
    if (target < 2) return;
    el.dataset.counted = "1";
    el.classList.add("counting");
    const t0 = performance.now();
    let written = text;
    const tick = (now) => {
      if (el.textContent !== written) return; // a refresh changed it: stop and leave the new value
      const p = Math.min(1, (now - t0) / DURATION);
      written = p < 1 ? String(Math.round(target * (1 - Math.pow(1 - p, 3)))) : text;
      el.textContent = written;
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };
  new MutationObserver((records) => {
    for (const r of records) {
      for (const n of r.addedNodes) {
        if (n.nodeType !== 1) continue;
        if (n.classList.contains("stat")) countUp(n);
        else if (n.querySelectorAll) for (const s of n.querySelectorAll(".stat")) countUp(s);
      }
    }
  }).observe(document.body, { childList: true, subtree: true });
})();
