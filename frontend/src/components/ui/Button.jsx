import React from "react";
import { cn } from "@/utils/cn";

const buttonVariants = {
  primary:
    "bg-primary text-primary-foreground hover:bg-primary/90 shadow-sm shadow-cyan-500/20",
  secondary:
    "border border-border bg-accent text-accent-foreground hover:bg-accent/80",
  ghost: "text-muted-foreground hover:bg-accent hover:text-foreground",
};

export function Button({
  variant = "primary",
  className,
  disabled = false,
  type = "button",
  ...props
}) {
  return (
    <button
      type={type}
      disabled={disabled}
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60 disabled:cursor-not-allowed disabled:opacity-50",
        buttonVariants[variant] || buttonVariants.primary,
        className
      )}
      {...props}
    />
  );
}
