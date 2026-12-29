import React, { useEffect, useState } from "react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import {
  Activity,
  Bell,
  Bug,
  ClipboardCheck,
  FileText,
  Globe,
  LayoutDashboard,
  Lock,
  LogOut,
  Radar,
  ScrollText,
  Settings,
  Shield,
} from "lucide-react";
import { cn } from "@/utils/cn";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useAuth } from "@/contexts/AuthContext";
import { fetchNotifications } from "@/services/notificationService";

const NAV_ITEMS = [
  { label: "System Status", to: "/", icon: Activity, phase: "P1", active: true },
  { label: "Dashboard", to: "/dashboard", icon: LayoutDashboard, phase: "P6", active: true },
  { label: "Assets", to: "/assets", icon: Globe, phase: "P3", active: true },
  { label: "Scans", to: "/scans", icon: Radar, phase: "P4", active: true },
  { label: "Vulnerabilities", to: "/vulnerabilities", icon: Bug, phase: "P6", active: true },
  { label: "Remediation", to: "/remediation", icon: ClipboardCheck, phase: "P7", active: true },
  { label: "Reports", to: "/reports", icon: FileText, phase: "P8", active: true },
  { label: "Notifications", to: "/notifications", icon: Bell, phase: "P8", active: true },
  { label: "Audit Logs", to: "/audit-logs", icon: ScrollText, phase: "P8", active: true },
  { label: "Settings", to: "/settings", icon: Settings, phase: "P2", active: true },
];

export function AppShell({ children }) {
  const { user, isAdmin, logout } = useAuth();
  const navigate = useNavigate();
  const [unreadCount, setUnreadCount] = useState(0);

  useEffect(() => {
    if (!user) return undefined;
    let active = true;
    const loadUnread = () => {
      fetchNotifications({ is_read: false, page: 1, page_size: 1 })
        .then((data) => {
          if (active) setUnreadCount(data.unread_count || 0);
        })
        .catch(() => {});
    };
    const handleUnreadEvent = (event) => {
      if (active && typeof event?.detail?.unreadCount === "number") {
        setUnreadCount(event.detail.unreadCount);
      } else {
        loadUnread();
      }
    };
    loadUnread();
    window.addEventListener("vulntrack:notifications-updated", handleUnreadEvent);
    const timer = setInterval(loadUnread, 30000);
    return () => {
      active = false;
      window.removeEventListener("vulntrack:notifications-updated", handleUnreadEvent);
      clearInterval(timer);
    };
  }, [user]);

  async function handleLogout() {
    await logout();
    navigate("/login", { replace: true });
  }

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      {/* Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-border bg-card/70 backdrop-blur-md md:flex">
        <div className="flex h-16 items-center gap-3 border-b border-border px-5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-primary">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-foreground">VulnTrack</div>
            <div className="text-[10px] font-medium uppercase tracking-widest text-muted-foreground">
              Security Platform
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary Navigation">
          <p className="px-3 pb-1.5 pt-2 text-[10px] font-semibold uppercase tracking-widest text-muted-foreground">
            Platform Modules
          </p>
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            if (item.active) {
              return (
                <NavLink
                  key={item.label}
                  to={item.to}
                  end={item.to === "/"}
                  className={({ isActive }) =>
                    cn(
                      "flex items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-colors",
                      isActive
                        ? "border border-cyan-500/30 bg-cyan-500/10 text-cyan-200"
                        : "text-muted-foreground hover:bg-accent hover:text-foreground"
                    )
                  }
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4 text-primary" />
                    {item.label}
                  </span>
                  {item.label === "Notifications" && unreadCount > 0 ? (
                    <Badge variant="danger" className="px-1.5 py-0 text-[9px]">
                      {unreadCount}
                    </Badge>
                  ) : (
                    <Badge variant="info" className="px-1.5 py-0 text-[9px]">
                      Live
                    </Badge>
                  )}
                </NavLink>
              );
            }

            return (
              <div
                key={item.label}
                aria-disabled="true"
                title={`Scheduled for Phase ${item.phase.slice(1)}`}
                className="flex cursor-not-allowed items-center justify-between rounded-lg px-3 py-2 text-xs font-medium text-muted-foreground/55"
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4" />
                  {item.label}
                </span>
                <span className="flex items-center gap-1 rounded border border-border/60 bg-muted/40 px-1.5 py-0.5 font-mono text-[9px]">
                  <Lock className="h-2.5 w-2.5" />
                  {item.phase}
                </span>
              </div>
            );
          })}
        </nav>

        {user ? (
          <div className="border-t border-border p-4">
            <div className="rounded-lg border border-border bg-muted/50 p-3 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <p className="truncate font-semibold text-foreground">{user.name}</p>
                <Badge variant={isAdmin ? "info" : "neutral"} className="px-1.5 py-0 text-[9px]">
                  {isAdmin ? "ADMIN" : "ANALYST"}
                </Badge>
              </div>
              <p className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">
                {user.email}
              </p>
              <Button
                variant="secondary"
                className="mt-3 w-full py-1.5 text-[11px]"
                onClick={handleLogout}
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign Out
              </Button>
            </div>
          </div>
        ) : null}
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col">
        <header className="flex h-16 items-center justify-between border-b border-border bg-card/50 px-6 backdrop-blur-md">
          <div className="flex items-center gap-3">
            <Shield className="h-5 w-5 text-primary md:hidden" />
            <div>
              <h1 className="text-sm font-semibold tracking-tight text-foreground">
                VulnTrack Control Plane
              </h1>
              <p className="text-[11px] text-muted-foreground">
                Intelligent Vulnerability Management Platform
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {user ? (
              <Link
                to="/notifications"
                aria-label="Open notifications"
                className="relative inline-flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-muted/50 text-muted-foreground hover:bg-accent hover:text-foreground"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 ? (
                  <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-rose-500 px-1 font-mono text-[9px] font-bold text-white">
                    {unreadCount > 99 ? "99+" : unreadCount}
                  </span>
                ) : null}
              </Link>
            ) : null}
            <Badge variant="info">Phase 9</Badge>
            <Badge variant="neutral" className="font-mono">
              API v1
            </Badge>
            {user ? (
              <Button
                variant="ghost"
                className="px-2.5 py-1.5 text-[11px] md:hidden"
                onClick={handleLogout}
              >
                <LogOut className="h-3.5 w-3.5" />
                Logout
              </Button>
            ) : null}
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
