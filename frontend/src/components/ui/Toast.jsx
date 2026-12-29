import React from "react";
import { AlertCircle, CheckCircle2, X } from "lucide-react";

export function Toast({ toast, onDismiss }) {
  if (!toast || !toast.message) return null;
  const isError = toast.type === "error";

  return (
    <div
      role={isError ? "alert" : "status"}
      aria-live="polite"
      className={`fixed bottom-5 right-5 z-50 flex max-w-sm items-start gap-2.5 rounded-xl border px-4 py-3 text-xs shadow-2xl shadow-black/50 backdrop-blur-md ${
        isError
          ? "border-rose-500/40 bg-rose-950/90 text-rose-100"
          : "border-emerald-500/40 bg-emerald-950/90 text-emerald-100"
      }`}
    >
      {isError ? (
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
      ) : (
        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
      )}
      <span className="flex-1 leading-relaxed">{toast.message}</span>
      {onDismiss ? (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss notification"
          className="rounded p-0.5 opacity-75 hover:opacity-100"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      ) : null}
    </div>
  );
}
