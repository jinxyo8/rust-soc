// ---- Motion: count-up numbers / 動態：數字累加 ----
// Single stats and the nav counters count up from 0 to their value. Nothing runs when the user prefers reduced motion.
// 單值統計與導覽計數由 0 累加到目標值；使用者偏好減少動態時不執行。
(() => {
  const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  const DURATION = 600;
  const countUp = (el) => {
    if (mq.matches || el.dataset.counted) return;
    const text = el.textContent.trim();
    if (!/^\d{1,9}$/.test(text)) return; // plain integers only; leave rates, bytes and text as they are
    const target = Number(text);
    if (target < 2) return;
    el.dataset.counted = "1";
    el.classList.add("counting");
    const t0 = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / DURATION);
      el.textContent = String(Math.round(target * (1 - Math.pow(1 - p, 3))));
      if (p < 1) requestAnimationFrame(tick);
      else el.textContent = text;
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
