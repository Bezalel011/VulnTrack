import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  AlertCircle,
  CheckCircle2,
  KeyRound,
  ShieldCheck,
  User,
  Users,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { useAuth } from "@/contexts/AuthContext";
import { extractApiError } from "@/services/api";
import { fetchUsers, updateUserRole, updateUserStatus } from "@/services/authService";
import { formatTimestamp } from "@/utils/cn";

export function Settings() {
  const { user, isAdmin, updateProfile, clearSession } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState(user?.name || "");
  const [profileStatus, setProfileStatus] = useState({ type: "", text: "" });
  const [savingProfile, setSavingProfile] = useState(false);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [passwordStatus, setPasswordStatus] = useState({ type: "", text: "" });
  const [savingPassword, setSavingPassword] = useState(false);

  const [users, setUsers] = useState([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersError, setUsersError] = useState("");

  useEffect(() => {
    setName(user?.name || "");
  }, [user?.name]);

  const loadUsers = useCallback(async () => {
    if (!isAdmin) return;
    setUsersLoading(true);
    setUsersError("");
    try {
      const data = await fetchUsers({ page: 1, pageSize: 50 });
      setUsers(data.items || []);
    } catch (err) {
      setUsersError(extractApiError(err, "Unable to load users."));
    } finally {
      setUsersLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  async function handleProfileSubmit(event) {
    event.preventDefault();
    setProfileStatus({ type: "", text: "" });
    if (name.trim().length < 2) {
      setProfileStatus({ type: "error", text: "Name must be at least 2 characters." });
      return;
    }
    setSavingProfile(true);
    try {
      await updateProfile({ name: name.trim() });
      setProfileStatus({ type: "success", text: "Profile updated successfully." });
    } catch (err) {
      setProfileStatus({ type: "error", text: extractApiError(err) });
    } finally {
      setSavingProfile(false);
    }
  }

  async function handlePasswordSubmit(event) {
    event.preventDefault();
    setPasswordStatus({ type: "", text: "" });
    if (!currentPassword || !newPassword) {
      setPasswordStatus({ type: "error", text: "Enter both current and new passwords." });
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setPasswordStatus({ type: "error", text: "New passwords do not match." });
      return;
    }
    setSavingPassword(true);
    try {
      await updateProfile(
        { current_password: currentPassword, new_password: newPassword },
        { clearOnPasswordChange: false }
      );
      navigate("/login", {
        replace: true,
        state: {
          message: "Password updated and active sessions revoked. Please sign in again.",
        },
      });
      clearSession();
    } catch (err) {
      setPasswordStatus({ type: "error", text: extractApiError(err) });
    } finally {
      setSavingPassword(false);
    }
  }

  async function handleRoleChange(targetUser) {
    const nextRole = targetUser.role === "ADMIN" ? "SECURITY_ANALYST" : "ADMIN";
    setUsersError("");
    try {
      await updateUserRole(targetUser.id, nextRole);
      await loadUsers();
    } catch (err) {
      setUsersError(extractApiError(err));
    }
  }

  async function handleStatusToggle(targetUser) {
    setUsersError("");
    try {
      await updateUserStatus(targetUser.id, !targetUser.is_active);
      await loadUsers();
    } catch (err) {
      setUsersError(extractApiError(err));
    }
  }

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div>
        <h2 className="text-xl font-bold tracking-tight text-foreground">User Settings &amp; Access</h2>
        <p className="mt-1 text-xs text-muted-foreground">
          Manage your profile, password security, and role-based access settings.
        </p>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        {/* Profile Information */}
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <User className="h-4 w-4 text-primary" />
                <CardTitle>Profile Details</CardTitle>
              </div>
              <Badge variant={isAdmin ? "info" : "neutral"}>{user?.role}</Badge>
            </div>
            <CardDescription>Update your display name shown across VulnTrack.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleProfileSubmit} className="space-y-4">
              {profileStatus.text ? (
                <div
                  className={`flex items-start gap-2 rounded-lg border p-3 text-xs ${
                    profileStatus.type === "success"
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                      : "border-rose-500/30 bg-rose-500/10 text-rose-200"
                  }`}
                >
                  {profileStatus.type === "success" ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                  ) : (
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  )}
                  <span>{profileStatus.text}</span>
                </div>
              ) : null}

              <Input
                id="profile-name"
                label="Full Name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />

              <Input
                id="profile-email"
                label="Email Address"
                value={user?.email || ""}
                disabled
                helperText="Email address cannot be changed directly."
              />

              <div className="grid grid-cols-2 gap-3 rounded-lg border border-border/70 bg-muted/40 p-3 text-[11px]">
                <div>
                  <div className="text-muted-foreground">Account Status</div>
                  <div
                    className={`mt-1 font-medium ${
                      user?.is_active ? "text-emerald-300" : "text-rose-300"
                    }`}
                  >
                    {user?.is_active ? "Active" : "Inactive"}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground">Member Since</div>
                  <div className="mt-1 font-mono text-[10px] text-foreground">
                    {formatTimestamp(user?.created_at)}
                  </div>
                </div>
              </div>

              <Button type="submit" disabled={savingProfile}>
                {savingProfile ? "Saving..." : "Save Profile"}
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Change Password */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2.5">
              <KeyRound className="h-4 w-4 text-primary" />
              <CardTitle>Change Password</CardTitle>
            </div>
            <CardDescription>
              Changing your password revokes all active refresh tokens and requires signing in
              again.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handlePasswordSubmit} className="space-y-4">
              {passwordStatus.text ? (
                <div className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{passwordStatus.text}</span>
                </div>
              ) : null}

              <Input
                id="current-password"
                label="Current Password"
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
              />
              <Input
                id="new-password"
                label="New Password"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                helperText="Min 8 chars with uppercase, lowercase, digit & special character."
                required
              />
              <Input
                id="confirm-new-password"
                label="Confirm New Password"
                type="password"
                autoComplete="new-password"
                value={confirmNewPassword}
                onChange={(e) => setConfirmNewPassword(e.target.value)}
                required
              />

              <Button type="submit" variant="secondary" disabled={savingPassword}>
                {savingPassword ? "Updating..." : "Update Password"}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      {/* Admin-only User Management Directory */}
      {isAdmin ? (
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Users className="h-4 w-4 text-primary" />
                <CardTitle>User Management (Admin)</CardTitle>
              </div>
              <Badge variant="info">
                <ShieldCheck className="h-3 w-3" />
                RBAC Enforced
              </Badge>
            </div>
            <CardDescription>
              Manage user roles and account activation. All checks are enforced on the FastAPI
              backend.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {usersError ? (
              <div className="mb-4 flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{usersError}</span>
              </div>
            ) : null}

            {usersLoading ? (
              <p className="text-xs text-muted-foreground">Loading user directory...</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-[11px] uppercase tracking-wider text-muted-foreground">
                      <th className="py-2.5 pr-4 font-semibold">User</th>
                      <th className="py-2.5 pr-4 font-semibold">Role</th>
                      <th className="py-2.5 pr-4 font-semibold">Status</th>
                      <th className="py-2.5 text-right font-semibold">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {users.map((row) => {
                      const isSelf = row.id === user?.id;
                      return (
                        <tr key={row.id}>
                          <td className="py-3 pr-4">
                            <div className="font-medium text-foreground">
                              {row.name} {isSelf ? "(You)" : ""}
                            </div>
                            <div className="font-mono text-[11px] text-muted-foreground">
                              {row.email}
                            </div>
                          </td>
                          <td className="py-3 pr-4">
                            <Badge variant={row.role === "ADMIN" ? "info" : "neutral"}>
                              {row.role}
                            </Badge>
                          </td>
                          <td className="py-3 pr-4">
                            <Badge variant={row.is_active ? "success" : "danger"}>
                              {row.is_active ? "Active" : "Inactive"}
                            </Badge>
                          </td>
                          <td className="py-3 text-right">
                            <div className="inline-flex gap-2">
                              <Button
                                variant="secondary"
                                className="px-2.5 py-1 text-[11px]"
                                disabled={isSelf}
                                onClick={() => handleRoleChange(row)}
                              >
                                {row.role === "ADMIN" ? "Set Analyst" : "Make Admin"}
                              </Button>
                              <Button
                                variant="ghost"
                                className="px-2.5 py-1 text-[11px]"
                                disabled={isSelf}
                                onClick={() => handleStatusToggle(row)}
                              >
                                {row.is_active ? "Deactivate" : "Activate"}
                              </Button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
