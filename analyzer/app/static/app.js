// Dashboard: tự làm mới khi có sự kiện mới + đổi trạng thái nhóm cảnh báo.
// Không chèn dữ liệu log vào DOM bằng innerHTML: mọi dữ liệu đã được server escape trong HTML.
"use strict";

(function () {
  const POLL_MS = 3000;
  const KEY = "analyzer.autorefresh";

  function store(get, value) {
    try {
      if (get) return localStorage.getItem(KEY);
      localStorage.setItem(KEY, value);
    } catch (_) { /* trình duyệt chặn localStorage: bỏ qua */ }
    return null;
  }

  // ---- Tự làm mới: hỏi /api/latest, chỉ tải lại khi số sự kiện thay đổi
  const box = document.getElementById("autorefresh");
  const initial = document.body.dataset.latestCount;
  if (box) {
    box.checked = store(true) !== "0";
    box.addEventListener("change", () => store(false, box.checked ? "1" : "0"));
    setInterval(async () => {
      if (!box.checked || document.hidden) return;
      const el = document.activeElement;
      if (el && ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) && el !== box) return;
      try {
        const res = await fetch("/api/latest", { cache: "no-store" });
        const data = await res.json();
        if (String(data.count) !== initial) location.reload();
      } catch (_) { /* analyzer đang khởi động lại */ }
    }, POLL_MS);
  }

  // ---- Phân tích nhóm bằng AI: chỉ lưu kết quả, không đổi trạng thái nhóm
  document.querySelectorAll(".js-analyze").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const msg = document.getElementById("ai-msg");
      btn.disabled = true;
      if (msg) msg.textContent = "Đang gửi cho AI phân tích…";
      try {
        const res = await fetch(`/api/groups/${encodeURIComponent(btn.dataset.group)}/analyze`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          throw new Error(data.detail || `HTTP ${res.status}`);
        }
        location.reload();
      } catch (err) {
        if (msg) msg.textContent = `Không phân tích được: ${err.message}`;  // textContent: không chèn HTML
        btn.disabled = false;
      }
    });
  });

  // ---- Đổi trạng thái nhóm: POST JSON (form của trang khác không gửi được JSON nếu không qua CORS)
  document.querySelectorAll(".js-status").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const gid = btn.closest("[data-group]").dataset.group;
      const msg = document.getElementById("status-msg");
      const note = document.getElementById("note");
      btn.disabled = true;
      try {
        const res = await fetch(`/api/groups/${encodeURIComponent(gid)}/status`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: btn.dataset.status, note: note ? note.value : null }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        location.reload();
      } catch (err) {
        if (msg) msg.textContent = `Không cập nhật được: ${err.message}`;
        btn.disabled = false;
      }
    });
  });
})();
