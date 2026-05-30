import { motion } from "framer-motion";
import { Link } from "wouter";
import { ShieldAlert, Globe, Activity, TrendingUp, ArrowRight, Plus } from "lucide-react";
import AppLayout from "@/components/layout/AppLayout";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  useGetDashboardSummary, getGetDashboardSummaryQueryKey,
  useGetRecentScans, getGetRecentScansQueryKey,
  useGetScoreTrend, getGetScoreTrendQueryKey,
} from "@workspace/api-client-react";
import { getScoreBgColor, getScoreColor, getScoreLabel } from "@/lib/score-utils";
import { format, parseISO } from "date-fns";
import { ptBR } from "date-fns/locale";
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
} from "recharts";

const STAT_VARIANTS = {
  hidden: { opacity: 0, y: 16 },
  visible: (i: number) => ({ opacity: 1, y: 0, transition: { delay: i * 0.07, duration: 0.35 } }),
};

function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { label: string; classes: string }> = {
    completed: { label: "Concluído", classes: "bg-green-100 text-green-700" },
    running:   { label: "Executando", classes: "bg-blue-100 text-blue-700 animate-pulse" },
    pending:   { label: "Aguardando", classes: "bg-yellow-100 text-yellow-700" },
    failed:    { label: "Falhou", classes: "bg-red-100 text-red-700" },
  };
  const s = map[status] ?? { label: status, classes: "bg-muted text-muted-foreground" };
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${s.classes}`}>
      {s.label}
    </span>
  );
}

export default function DashboardPage() {
  const { data: summary, isLoading: isLoadingSummary } = useGetDashboardSummary({
    query: { queryKey: getGetDashboardSummaryQueryKey() },
  });
  const { data: recentScans, isLoading: isLoadingScans } = useGetRecentScans({
    query: { queryKey: getGetRecentScansQueryKey() },
  });
  const { data: trendData } = useGetScoreTrend({
    query: { queryKey: getGetScoreTrendQueryKey() },
  });

  const stats = [
    {
      title: "Sites Monitorados",
      value: summary?.totalSites ?? 0,
      icon: Globe,
      color: "text-blue-500",
      bg: "bg-blue-50",
    },
    {
      title: "Scans este Mês",
      value: summary?.scansThisMonth ?? 0,
      icon: Activity,
      color: "text-violet-500",
      bg: "bg-violet-50",
    },
    {
      title: "Vulnerabilidades",
      value: summary?.openVulnerabilities ?? 0,
      icon: ShieldAlert,
      color: (summary?.criticalVulnerabilities ?? 0) > 0 ? "text-destructive" : "text-muted-foreground",
      bg: (summary?.criticalVulnerabilities ?? 0) > 0 ? "bg-red-50" : "bg-muted/50",
      sub: (summary?.criticalVulnerabilities ?? 0) > 0
        ? `${summary?.criticalVulnerabilities} críticas`
        : undefined,
    },
    {
      title: "Score Médio",
      value: summary?.averageScore != null ? summary.averageScore : "N/A",
      icon: TrendingUp,
      color: getScoreColor(summary?.averageScore),
      bg: "bg-muted/50",
      sub: summary?.averageScore != null ? getScoreLabel(summary.averageScore) : undefined,
    },
  ];

  const chartData = trendData?.map((p) => ({
    date: format(parseISO(p.date), "dd/MM", { locale: ptBR }),
    score: p.averageScore,
  })) ?? [];

  return (
    <AppLayout>
      <div className="flex flex-col gap-8">
        {/* Header */}
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Visão Geral</h1>
            <p className="text-muted-foreground mt-1">Monitore a saúde e segurança da sua infraestrutura.</p>
          </div>
          <Link href="/sites">
            <button className="inline-flex h-10 items-center gap-2 rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90">
              <Plus className="h-4 w-4" />
              Adicionar Site
            </button>
          </Link>
        </div>

        {/* Stat Cards */}
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {stats.map((stat, i) => (
            <motion.div key={stat.title} custom={i} variants={STAT_VARIANTS} initial="hidden" animate="visible">
              <Card className={`border ${(stat.title === "Vulnerabilidades" && (summary?.criticalVulnerabilities ?? 0) > 0) ? "border-destructive/30" : ""}`}>
                <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                  <CardTitle className="text-sm font-medium text-muted-foreground">{stat.title}</CardTitle>
                  <div className={`rounded-lg p-2 ${stat.bg}`}>
                    <stat.icon className={`h-4 w-4 ${stat.color}`} />
                  </div>
                </CardHeader>
                <CardContent>
                  {isLoadingSummary ? (
                    <div className="h-8 w-16 rounded bg-muted animate-pulse" />
                  ) : (
                    <>
                      <div className={`text-2xl font-bold ${stat.color}`}>{stat.value}</div>
                      {stat.sub && <p className="text-xs text-muted-foreground mt-1">{stat.sub}</p>}
                    </>
                  )}
                </CardContent>
              </Card>
            </motion.div>
          ))}
        </div>

        {/* Score Trend Chart */}
        {(chartData.length > 0 || !isLoadingScans) && (
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Evolução do Score (últimos 30 dias)</CardTitle>
            </CardHeader>
            <CardContent>
              {chartData.length === 0 ? (
                <div className="flex h-48 items-center justify-center text-sm text-muted-foreground">
                  Nenhum scan concluído ainda. Adicione um site e inicie uma análise.
                </div>
              ) : (
                <div className="h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={chartData} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
                      <defs>
                        <linearGradient id="scoreGradient" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#6B48FF" stopOpacity={0.2} />
                          <stop offset="95%" stopColor="#6B48FF" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
                      <XAxis
                        dataKey="date"
                        axisLine={false}
                        tickLine={false}
                        tick={{ fontSize: 11, fill: "#94A3B8" }}
                        interval="preserveStartEnd"
                      />
                      <YAxis
                        domain={[0, 100]}
                        axisLine={false}
                        tickLine={false}
                        tick={{ fontSize: 11, fill: "#94A3B8" }}
                      />
                      <Tooltip
                        contentStyle={{ borderRadius: "8px", border: "1px solid #E2E8F0", fontSize: 13 }}
                        formatter={(v: number) => [`${v}`, "Score médio"]}
                      />
                      <Area
                        type="monotone"
                        dataKey="score"
                        stroke="#6B48FF"
                        strokeWidth={2.5}
                        fill="url(#scoreGradient)"
                        dot={{ r: 3, strokeWidth: 2, fill: "#fff", stroke: "#6B48FF" }}
                        activeDot={{ r: 5 }}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* Recent Scans */}
        <div>
          <h2 className="text-xl font-semibold tracking-tight mb-4">Atividade Recente</h2>
          <Card>
            <div className="divide-y">
              {isLoadingScans ? (
                <div className="space-y-0 divide-y">
                  {[...Array(3)].map((_, i) => (
                    <div key={i} className="flex items-center gap-4 p-4">
                      <div className="h-12 w-12 rounded-full bg-muted animate-pulse" />
                      <div className="space-y-2 flex-1">
                        <div className="h-4 w-40 rounded bg-muted animate-pulse" />
                        <div className="h-3 w-24 rounded bg-muted animate-pulse" />
                      </div>
                    </div>
                  ))}
                </div>
              ) : !recentScans?.length ? (
                <div className="p-12 text-center">
                  <Activity className="h-10 w-10 text-muted-foreground/40 mx-auto mb-3" />
                  <p className="text-muted-foreground text-sm">Nenhum scan recente. Adicione um site e inicie uma análise.</p>
                </div>
              ) : (
                recentScans.map((scan) => (
                  <Link key={scan.scanId} href={`/sites/${scan.siteId}`}>
                    <div className="flex items-center justify-between p-4 hover:bg-muted/40 transition-colors cursor-pointer group">
                      <div className="flex items-center gap-4">
                        <div className={`w-12 h-12 rounded-full flex items-center justify-center font-bold text-base ${getScoreBgColor(scan.score)}`}>
                          {scan.score != null ? scan.score : "–"}
                        </div>
                        <div>
                          <p className="font-medium text-foreground group-hover:text-primary transition-colors">
                            {scan.domain}
                          </p>
                          <div className="flex items-center gap-2 text-sm text-muted-foreground mt-0.5 flex-wrap">
                            <StatusBadge status={scan.status} />
                            <span>•</span>
                            <span>{format(new Date(scan.scannedAt), "dd 'de' MMM, HH:mm", { locale: ptBR })}</span>
                          </div>
                        </div>
                      </div>
                      <ArrowRight className="h-5 w-5 text-muted-foreground opacity-0 group-hover:opacity-100 transition-opacity" />
                    </div>
                  </Link>
                ))
              )}
            </div>
          </Card>
        </div>
      </div>
    </AppLayout>
  );
}
