import { useMemo } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { locale, tr, useLang } from "../i18n";
import { Summary } from "../api";

export default function HourlyChart({ hourly }: { hourly: Summary["hourly"] }) {
  const lang = useLang();
  // O dashboard lê de novo a cada 3 s: só muda de objeto quando os números mudam
  const key = JSON.stringify(hourly);
  const data = useMemo(() => (JSON.parse(key) as Summary["hourly"]).map((h) => ({
    hora: new Date(h.hour).toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" }),
    eventos: h.count,
  })), [key, lang]);
  return (
    <ResponsiveContainer>
      <BarChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -24 }}>
        <CartesianGrid vertical={false} stroke="#1f2e48" />
        <XAxis dataKey="hora" stroke="#8d97a8" fontSize={12} tickLine={false} axisLine={false} minTickGap={16} />
        <YAxis allowDecimals={false} stroke="#8d97a8" fontSize={12} tickLine={false} axisLine={false} />
        <Tooltip cursor={{ fill: "rgba(196,163,106,.08)" }} contentStyle={{ background: "#0f1a2d", border: "1px solid #1f2e48", borderRadius: 10, fontSize: 13 }} labelStyle={{ color: "#8d97a8" }} itemStyle={{ color: "#ece7dc" }} />
        <Bar dataKey="eventos" name={tr("eventos", "events")} fill="#c4a36a" radius={[4, 4, 0, 0]} maxBarSize={28} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  );
}
