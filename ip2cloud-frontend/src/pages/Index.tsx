import { useState } from "react";
import { checkIPs } from "../services/api";
import type { IPResult } from "../services/api";
import { Shield, Download, Scan, Cloud } from "lucide-react";
import { Button } from "../components/ui/button";
import { IPInput } from "../components/IPInput";
import { RiskChart } from "../components/RiskChart";
import { ResultsTable } from "../components/ResultsTable";
import { useToast } from "../hooks/use-toast";

export default function Index() {
  const [ipInput, setIpInput] = useState(
    "52.95.245.44\n18.234.32.128\n3.120.181.40"
  );

  const [threatIntelEnabled, setThreatIntelEnabled] = useState(true);
  const [results, setResults] = useState<IPResult[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const { toast } = useToast();

  const riskData = {
    clean: results.filter((r) => r.status === "CLEAN").length,
    suspicious: results.filter((r) => r.status === "SUSPICIOUS").length,
    malicious: results.filter((r) => r.status === "MALICIOUS").length,
  };

  const handleScan = async () => {
    const ips = ipInput
      .split("\n")
      .map((ip) => ip.trim())
      .filter((ip) => ip.length > 0);

    if (ips.length === 0) {
      toast({
        title: "No IPs to scan",
        description: "Please enter at least one IP address.",
      });
      return;
    }

    setIsScanning(true);
    setResults([]);

    try {
      const data = await checkIPs(ips);
      setResults(data);

      const maliciousCount = data.filter(
        (r) => r.status === "MALICIOUS"
      ).length;

      const suspiciousCount = data.filter(
        (r) => r.status === "SUSPICIOUS"
      ).length;

      toast({
        title: "Scan Complete",
        description: `Analyzed ${ips.length} IPs. Found ${maliciousCount} malicious, ${suspiciousCount} suspicious.`,
      });
    } catch (error: any) {
      toast({
        title: "Scan failed",
        description:
          error?.response?.data?.error || "Backend connection failed.",
      });
    } finally {
      setIsScanning(false);
    }
  };

  const handleDownloadCSV = () => {
    if (results.length === 0) {
      toast({
        title: "No results",
        description: "Scan IPs first to download results.",
      });
      return;
    }

    const headers = [
      "IP",
      "Cloud",
      "CIDR",
      "IP Version",
      "IP Type",
      "Risk Score",
      "Status",
    ];

    const csvContent = [
      headers.join(","),
      ...results.map(
        (r) =>
          `${r.ip},${r.cloud},${r.cidr},${r.ip_version},${r.ip_type},${r.risk_score},${r.status}`
      ),
    ].join("\n");

    const blob = new Blob([csvContent], { type: "text/csv" });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ip2cloud-results.csv";
    a.click();
    window.URL.revokeObjectURL(url);

    toast({
      title: "Download started",
      description: "Your CSV file is being downloaded.",
    });
  };

  return (
    <div className="min-h-screen bg-background">
      <header className="border-b border-border/50 bg-card/30 backdrop-blur-sm sticky top-0 z-50">
        <div className="container py-4 flex items-center gap-3">
          <div className="p-2 rounded-lg bg-primary/10">
            <Shield className="w-6 h-6 text-primary" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-foreground">IP2Cloud</h1>
            <p className="text-xs text-muted-foreground">
              Cloud & Threat Detection
            </p>
          </div>
        </div>
      </header>

      <main className="container py-8 space-y-8">
        <div className="text-center space-y-2">
          <h2 className="text-3xl font-bold flex items-center justify-center gap-3">
            <Cloud className="w-8 h-8 text-primary" />
            IP2Cloud – Cloud & Threat Detection
          </h2>
        </div>

        <div className="max-w-2xl mx-auto glass-card p-6">
          <IPInput
            value={ipInput}
            onChange={setIpInput}
            threatIntelEnabled={threatIntelEnabled}
            onThreatIntelChange={setThreatIntelEnabled}
          />

          <div className="mt-6">
            <Button onClick={handleScan} disabled={isScanning}>
              <Scan className={isScanning ? "animate-spin" : ""} />
              {isScanning ? "Scanning..." : "Scan IPs"}
            </Button>
          </div>
        </div>

        {results.length > 0 && (
          <div className="grid lg:grid-cols-3 gap-6">
            <div className="lg:col-span-1">
              <RiskChart data={riskData} />
            </div>

            <div className="lg:col-span-2 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-semibold">Scan Results</h3>
                <Button size="sm" onClick={handleDownloadCSV}>
                  <Download />
                  Download CSV
                </Button>
              </div>

              <ResultsTable results={results} />
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
