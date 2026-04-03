import { Textarea } from "./ui/textarea";
import { Checkbox } from "./ui/checkbox";
import { Label } from "./ui/label";

interface IPInputProps {
  value: string;
  onChange: (value: string) => void;
  threatIntelEnabled: boolean;
  onThreatIntelChange: (enabled: boolean) => void;
}

export function IPInput({ value, onChange, threatIntelEnabled, onThreatIntelChange }: IPInputProps) {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <Checkbox
          id="threat-intel"
          checked={threatIntelEnabled}
          onCheckedChange={(checked: boolean | string) => onThreatIntelChange(checked === true)}
          className="border-primary data-[state=checked]:bg-primary data-[state=checked]:border-primary"
        />
        <Label 
          htmlFor="threat-intel" 
          className="text-sm font-medium text-foreground cursor-pointer"
        >
          Enable Threat Intelligence (Spamhaus + TOR)
        </Label>
      </div>
      
      <Textarea
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="Enter IP addresses (one per line)&#10;52.95.245.44&#10;18.234.32.128&#10;3.120.181.40"
        className="min-h-[160px] font-mono text-sm bg-secondary/50 border-border/50 focus:border-primary focus:ring-1 focus:ring-primary resize-none placeholder:text-muted-foreground/50"
      />
    </div>
  );
}
