import React, { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  Bell,
  CheckCheck,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { extractApiError } from "@/services/api";
import {
  deleteNotification,
  fetchNotifications,
  markAllNotificationsRead,
  markNotificationRead,
} from "@/services/notificationService";
import { formatTimestamp } from "@/utils/cn";

const TYPE_META = {
  CRITICAL_VULNERABILITY: { variant: "danger", label: "Critical Finding" },
  SCAN_COMPLETED: { variant: "success", label: "Scan Completed" },
  SCAN_FAILED: { variant: "warning", label: "Scan Failed" },
};

const selectClass =
  "h-9 rounded-lg border border-border bg-muted/60 px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";
const PAGE_SIZE = 15;

export function Notifications() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [unreadCount, setUnreadCount] = useState(0);
  const [page, setPage] = useState(1);
  const [readFilter, setReadFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadNotifications = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchNotifications({
        is_read: readFilter === "ALL" ? undefined : readFilter === "READ",
        notification_type: typeFilter,
        page,
        page_size: PAGE_SIZE,
      });
      const fetchedItems = data.items || [];
      const fetchedTotal = data.total || 0;
      const fetchedUnread = data.unread_count || 0;
      if (fetchedItems.length === 0 && page > 1 && fetchedTotal > 0) {
        setPage(Math.max(1, Math.ceil(fetchedTotal / PAGE_SIZE)));
        return;
      }
      setItems(fetchedItems);
      setTotal(fetchedTotal);
      setUnreadCount(fetchedUnread);
      window.dispatchEvent(
        new CustomEvent("vulntrack:notifications-updated", {
          detail: { unreadCount: fetchedUnread },
        })
      );
    } catch (err) {
      setError(extractApiError(err, "Unable to load notifications."));
    } finally {
      setLoading(false);
    }
  }, [readFilter, typeFilter, page]);

  useEffect(() => {
    loadNotifications();
  }, [loadNotifications]);

  async function handleMarkRead(id) {
    try {
      await markNotificationRead(id);
      await loadNotifications();
    } catch (err) {
      setError(extractApiError(err, "Unable to mark notification as read."));
    }
  }

  async function handleMarkAllRead() {
    try {
      await markAllNotificationsRead();
      await loadNotifications();
    } catch (err) {
      setError(extractApiError(err, "Unable to mark all notifications as read."));
    }
  }

  async function handleDelete(id) {
    try {
      await deleteNotification(id);
      await loadNotifications();
    } catch (err) {
      setError(extractApiError(err, "Unable to delete notification."));
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">Notifications</h2>
          <p className="text-xs text-muted-foreground">
            Real-time persistent alerts for critical findings, completed scans, and scan failures.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" onClick={loadNotifications} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button onClick={handleMarkAllRead} disabled={unreadCount === 0}>
            <CheckCheck className="h-3.5 w-3.5" />
            Mark All Read ({unreadCount})
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Your Alerts</CardTitle>
            <CardDescription>{total} total • {unreadCount} unread</CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select aria-label="Filter by read status" value={readFilter} onChange={(e) => { setReadFilter(e.target.value); setPage(1); }} className={selectClass}>
              <option value="ALL">All Statuses</option>
              <option value="UNREAD">Unread Only</option>
              <option value="READ">Read Only</option>
            </select>
            <select aria-label="Filter by notification type" value={typeFilter} onChange={(e) => { setTypeFilter(e.target.value); setPage(1); }} className={selectClass}>
              <option value="ALL">All Types</option>
              <option value="CRITICAL_VULNERABILITY">Critical Finding</option>
              <option value="SCAN_COMPLETED">Scan Completed</option>
              <option value="SCAN_FAILED">Scan Failed</option>
            </select>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {error ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200" role="alert">
              <span className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" /> {error}
              </span>
              <Button variant="secondary" onClick={loadNotifications} className="h-8 px-3">Retry</Button>
            </div>
          ) : loading ? (
            <div className="space-y-2.5">
              {[0, 1, 2].map((i) => <div key={i} className="h-16 animate-pulse rounded-lg bg-muted/50" />)}
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-12 text-center text-xs text-muted-foreground">
              <Bell className="mb-2 h-7 w-7 opacity-60" />
              <p>No notifications found.</p>
            </div>
          ) : (
            <div className="space-y-2.5">
              {items.map((n) => {
                const meta = TYPE_META[n.notification_type] || { variant: "neutral", label: n.notification_type };
                return (
                  <div
                    key={n.id}
                    className={`rounded-xl border p-4 text-xs transition-colors ${
                      n.is_read
                        ? "border-border bg-muted/20 text-muted-foreground"
                        : "border-cyan-500/35 bg-cyan-500/5 text-foreground"
                    }`}
                  >
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant={meta.variant}>{meta.label}</Badge>
                          {!n.is_read ? <Badge variant="info" className="px-1.5 py-0 text-[9px]">Unread</Badge> : null}
                          <span className="font-semibold text-foreground">{n.title}</span>
                        </div>
                        <p className="text-[11px] leading-relaxed text-muted-foreground">{n.message}</p>
                        <p className="font-mono text-[10px] text-muted-foreground">{formatTimestamp(n.created_at)}</p>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        {!n.is_read ? (
                          <Button variant="secondary" className="h-7 px-2.5 text-[11px]" onClick={() => handleMarkRead(n.id)}>
                            <CheckCircle2 className="h-3 w-3" /> Mark Read
                          </Button>
                        ) : null}
                        <Button variant="ghost" aria-label="Delete notification" className="h-7 px-2 text-rose-300 hover:bg-rose-500/15" onClick={() => handleDelete(n.id)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {total > PAGE_SIZE ? (
            <div className="flex items-center justify-end gap-2 border-t border-border pt-3 text-xs">
              <Button variant="secondary" className="h-8 px-2.5" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                <ChevronLeft className="h-3.5 w-3.5" /> Prev
              </Button>
              <span className="font-mono text-[11px] text-muted-foreground">Page {page} / {totalPages}</span>
              <Button variant="secondary" className="h-8 px-2.5" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
                Next <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
