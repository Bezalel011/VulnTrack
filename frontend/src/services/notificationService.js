import { apiClient, stripEmptyParams } from "@/services/api";

export async function fetchNotifications(params = {}) {
  const response = await apiClient.get("/notifications", { params: stripEmptyParams(params) });
  return response.data;
}

export async function markNotificationRead(notificationId) {
  const response = await apiClient.patch(`/notifications/${notificationId}/read`);
  return response.data;
}

export async function markAllNotificationsRead() {
  const response = await apiClient.patch("/notifications/read-all");
  return response.data;
}

export async function deleteNotification(notificationId) {
  await apiClient.delete(`/notifications/${notificationId}`);
}
