import React from "react";

import { cn } from "../lib/utils";

const statusConfig = {
  clean: {
    label: 'Clean',
    className: 'bg-success/20 text-success border-success/30',
  },
  suspicious: {
    label: 'Suspicious',
    className: 'bg-warning/20 text-warning border-warning/30',
  },
  malicious: {
    label: 'Malicious',
    className: 'bg-destructive/20 text-destructive border-destructive/30',
  },
};

function StatusBadge({ status }) {
  const config = statusConfig[status];
  return (
    <span className={cn(
      "status-badge border inline-flex items-center gap-1.5",
      config.className
    )}>
      <span className={cn(
        "w-1.5 h-1.5 rounded-full",
        status === 'clean' && "bg-success",
        status === 'suspicious' && "bg-warning",
        status === 'malicious' && "bg-destructive"
      )} />
      {config.label}
    </span>
  );
}

export { StatusBadge };
