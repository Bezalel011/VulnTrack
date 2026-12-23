import { clsx } from "clsx";
import { twMerge } from "tailwind-merge";

/** Merge Tailwind CSS class names cleanly (shadcn/ui convention). */
export function cn(...inputs) {
  return twMerge(clsx(inputs));
}

/** Format an ISO timestamp string for UI display. */
export function formatTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}
