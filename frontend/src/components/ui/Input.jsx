import React from "react";
import { cn } from "@/utils/cn";

export const Input = React.forwardRef(function Input(
  { label, id, error, helperText, className, rightSlot, ...props },
  ref
) {
  return (
    <div className="space-y-1.5">
      {label ? (
        <label htmlFor={id} className="block text-xs font-medium text-foreground">
          {label}
        </label>
      ) : null}
      <div className="relative">
        <input
          id={id}
          ref={ref}
          className={cn(
            "flex h-10 w-full rounded-lg border border-border bg-muted/60 px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground/70 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60 disabled:cursor-not-allowed disabled:opacity-50",
            rightSlot && "pr-10",
            error && "border-rose-500/60 focus-visible:ring-rose-500/50",
            className
          )}
          aria-invalid={Boolean(error)}
          aria-describedby={error ? `${id}-error` : helperText ? `${id}-helper` : undefined}
          {...props}
        />
        {rightSlot ? (
          <div className="absolute inset-y-0 right-0 flex items-center pr-2">{rightSlot}</div>
        ) : null}
      </div>
      {error ? (
        <p id={`${id}-error`} className="text-[11px] text-rose-300" role="alert">
          {error}
        </p>
      ) : helperText ? (
        <p id={`${id}-helper`} className="text-[11px] text-muted-foreground">
          {helperText}
        </p>
      ) : null}
    </div>
  );
});
