// Dashboard: tự làm mới khi có sự kiện mới + đổi trạng thái nhóm cảnh báo.
// Không chèn dữ liệu log vào DOM bằng innerHTML: mọi dữ liệu đã được server escape trong HTML.
"use strict";

(function () {
  const POLL_MS = 3000;
  const KEY = "analyzer.autorefresh";
  const note = document.getElementById("note");
  const savedNote = note?.value;
  const draftKey = `analyzer.note:${location.pathname}`;
  let pending = 0;

  if (note) {
    try {
      const draft = sessionStorage.getItem(draftKey);
      if (draft !== null) note.value = draft;
    } catch (_) { /* sessionStorage có thể bị tắt */ }
    note.addEventListener("input", () => saveDraft(note.value === savedNote ? null : note.value));
  }

  function saveDraft(value) {
    try {
      if (value === null) sessionStorage.removeItem(draftKey);
      else sessionStorage.setItem(draftKey, value);
    } catch (_) { /* sessionStorage có thể bị tắt */ }
  }

  function store(get, value) {
    try {
      if (get) return localStorage.getItem(KEY);
      localStorage.setItem(KEY, value);
    } catch (_) { /* trình duyệt chặn localStorage: bỏ qua */ }
    return null;
  }

  // Tự làm mới khi có dữ liệu mới và giữ nội dung đang nhập.
  const box = document.getElementById("autorefresh");
  const warning = document.getElementById("collector-warning");
  const initial = document.body.dataset.revision;
  let polling = false;

  function showWarning(message) {
    if (!warning) return;
    if (warning.textContent.trim() !== message) warning.textContent = message;
    warning.hidden = !message;
  }

  if (box) {
    box.checked = store(true) !== "0";
    box.addEventListener("change", () => store(false, box.checked ? "1" : "0"));
    setInterval(async () => {
      if (document.hidden || polling) return;
      polling = true;
      try {
        const res = await fetch("/api/latest", { cache: "no-store" });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const collector = data.collector;
        showWarning(collector?.source_error || (collector?.source === "waiting" ? "Đang chờ tệp audit log từ WAF." : ""));
        const field = document.activeElement;
        const editing = field !== box && field?.matches("input, textarea, select");
        const submitting = pending || document.querySelector('[aria-busy="true"]');
        if (box.checked && !submitting && !editing && (!note || note.value === savedNote) && data.revision !== initial) {
          location.reload();
        }
      } catch (_) {
        showWarning("Tạm thời mất kết nối với analyzer.");
      } finally {
        polling = false;
      }
    }, POLL_MS);
  }

  // ---- Phân tích nhóm bằng AI: chỉ lưu kết quả, không đổi trạng thái nhóm
  document.querySelectorAll(".js-analyze").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const msg = document.getElementById("ai-msg");
      btn.disabled = true;
      pending += 1;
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
      } finally {
        pending -= 1;
      }
    });
  });

  // ---- Đổi trạng thái nhóm: POST JSON (form của trang khác không gửi được JSON nếu không qua CORS)
  document.querySelectorAll(".js-status").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const gid = btn.closest("[data-group]").dataset.group;
      const msg = document.getElementById("status-msg");
      const submittedNote = note?.value ?? null;
      btn.disabled = true;
      pending += 1;
      try {
        const res = await fetch(`/api/groups/${encodeURIComponent(gid)}/status`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: btn.dataset.status, note: submittedNote }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        if (note?.value === submittedNote) saveDraft(null);
        location.reload();
      } catch (err) {
        if (msg) msg.textContent = `Không cập nhật được: ${err.message}`;
        btn.disabled = false;
      } finally {
        pending -= 1;
      }
    });
  });
})();
