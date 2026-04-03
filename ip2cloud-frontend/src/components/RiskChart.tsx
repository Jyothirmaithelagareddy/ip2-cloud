import { PieChart, Pie, Cell, ResponsiveContainer, Legend, Tooltip } from 'recharts';

interface RiskData {
  clean: number;
  suspicious: number;
  malicious: number;
}

interface RiskChartProps {
  data: RiskData;
}

const COLORS = {
  clean: 'hsl(142, 71%, 45%)',
  suspicious: 'hsl(38, 92%, 50%)',
  malicious: 'hsl(0, 72%, 51%)',
};

export function RiskChart({ data }: RiskChartProps) {
  const chartData = [
    { name: 'Clean', value: data.clean, color: COLORS.clean },
    { name: 'Suspicious', value: data.suspicious, color: COLORS.suspicious },
    { name: 'Malicious', value: data.malicious, color: COLORS.malicious },
  ].filter(item => item.value > 0);

  const total = data.clean + data.suspicious + data.malicious;

  if (total === 0) {
    return (
      <div className="glass-card p-6 flex flex-col items-center justify-center h-[320px]">
        <p className="text-muted-foreground text-sm">No data to display</p>
        <p className="text-muted-foreground/60 text-xs mt-1">Scan IPs to see risk distribution</p>
      </div>
    );
  }

  return (
    <div className="glass-card p-6">
      <h3 className="text-lg font-semibold text-foreground mb-4 text-center">Risk Distribution</h3>
      <ResponsiveContainer width="100%" height={250}>
        <PieChart>
          <Pie
            data={chartData}
            cx="50%"
            cy="50%"
            innerRadius={60}
            outerRadius={90}
            paddingAngle={2}
            dataKey="value"
            stroke="none"
          >
            {chartData.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.color} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              backgroundColor: 'hsl(222, 47%, 8%)',
              border: '1px solid hsl(222, 30%, 18%)',
              borderRadius: '8px',
              color: 'hsl(210, 40%, 96%)',
            }}
            formatter={(value: number, name: string) => [`${value} IPs`, name]}
          />
          <Legend
            verticalAlign="bottom"
            height={36}
            formatter={(value) => (
              <span className="text-foreground text-sm">{value}</span>
            )}
          />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}
