"use strict";

self.addEventListener("push", event => {
  let alert = {};
  try {
    alert = event.data?.json() || {};
  } catch (_) { /* Hiện thông báo chung nếu thiếu dữ liệu. */ }
  const count = Number.isSafeInteger(alert.count) && alert.count > 0 ? alert.count : 1;
  const group = Number.isSafeInteger(alert.group_id) && alert.group_id > 0 ? alert.group_id : null;
  event.waitUntil(self.registration.showNotification("AI-WAF Analyzer", {
    body: `Có ${count} nhóm cảnh báo WAF mới.`,
    data: { group },
  }));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const group = event.notification.data?.group;
  const path = Number.isSafeInteger(group) && group > 0 ? `/groups/${group}` : "/groups?status=new&alerts_only=1";
  event.waitUntil(self.clients.openWindow(path));
});
