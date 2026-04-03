import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow
} from "./ui/table";

import { StatusBadge } from "./StatusBadge";
import type { IPResult } from "../services/api";

interface ResultsTableProps {
  results: IPResult[];
}

export function ResultsTable({ results }: ResultsTableProps) {
  if (results.length === 0) {
    return null;
  }

  return (
    <div className="glass-card overflow-hidden animate-fade-in">
      <Table>
        <TableHeader>
          <TableRow className="border-border/50 hover:bg-transparent">
            <TableHead className="text-muted-foreground font-semibold">IP</TableHead>
            <TableHead className="text-muted-foreground font-semibold text-center">Cloud</TableHead>
            <TableHead className="text-muted-foreground font-semibold text-center">CIDR</TableHead>
            <TableHead className="text-muted-foreground font-semibold text-center">IP Version</TableHead>
            <TableHead className="text-muted-foreground font-semibold text-center">IP Type</TableHead>
            <TableHead className="text-muted-foreground font-semibold text-center">Risk</TableHead>
            <TableHead className="text-muted-foreground font-semibold text-right">Status</TableHead>
          </TableRow>
        </TableHeader>

        <TableBody>
          {results.map((result, index) => (
            <TableRow
              key={`${result.ip}-${index}`}
              className="border-border/30 hover:bg-secondary/30 transition-colors"
              style={{ animationDelay: `${index * 50}ms` }}
            >
              <TableCell className="font-mono text-foreground">
                {result.ip}
              </TableCell>

              <TableCell className="text-center text-muted-foreground">
                {result.cloud}
              </TableCell>

              <TableCell className="text-center text-muted-foreground">
                {result.cidr}
              </TableCell>

              <TableCell className="text-center text-muted-foreground">
                {result.ip_version}
              </TableCell>

              <TableCell className="text-center text-muted-foreground">
                {result.ip_type}
              </TableCell>

              <TableCell className="text-center">
                <span
                  className={
                    result.risk_score === 0
                      ? "text-success"
                      : result.risk_score < 50
                      ? "text-warning"
                      : "text-destructive"
                  }
                >
                  {result.risk_score}
                </span>
              </TableCell>

              <TableCell className="text-right">
                <StatusBadge
  status={
    result.status === "MALICIOUS"
      ? "malicious"
      : result.status === "SUSPICIOUS"
      ? "suspicious"
      : "clean"
  }
/>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
