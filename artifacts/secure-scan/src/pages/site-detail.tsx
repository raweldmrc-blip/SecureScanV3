import { useEffect, useState } from "react";
import { useParams } from "wouter";
import AppLayout from "@/components/layout/AppLayout";
import {
  Shield, ShieldAlert, ArrowLeft, RefreshCw, Lock, Globe, FileCode,
  Server, Loader2, CheckCircle2, XCircle, FileDown, Clock,
  ToggleLeft, ToggleRight, Cookie, FileText, Settings, ChevronDown, ChevronRight, Info,
  Zap, Timer, Activity, Network,
} from "lucide-react";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { useQueryClient } from "@tanstack/react-query";
import {
  useGetSite, getGetSiteQueryKey,
  useListSiteScans, getListSiteScansQueryKey,
  useGetScan, getGetScanQueryKey,
  useTriggerScan,
  useUpdateSite,
} from "@workspace/api-client-react";
import {
  getScoreBgColor, getScoreColor, getSeverityColor, getSeverityBorderColor,
  getScoreLabel, getScoreDescription, SEVERITY_LABELS, CATEGORY_LABELS, SEVERITY_ORDER,
} from "@/lib/score-utils";
import { format } from "date-fns";
import { ptBR } from "date-fns/locale";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  BarChart, Bar, Cell,
} from "recharts";

const INTERVAL_LABELS: Record<number, string> = { 6: "6h", 12: "12h", 24: "24h", 48: "48h", 168: "7d" };

function ScanRunningBanner({ isDeep }: { isDeep: boolean }) {
  if (isDeep) {
    return (
      <div className="flex items-center gap-3 rounded-lg border border-purple-200 bg-purple-50 px-4 py-3 text-sm text-purple-800">
        <Loader2 className="h-4 w-4 animate-spin shrink-0" />
        <div className="flex items-center gap-2 flex-wrap">
          <span className="font-semibold flex items-center gap-1.5">
            <Zap className="h-3.5 w-3.5" /> Deep Scan Máximo em andamento
          </span>
          <span className="text-purple-600">— Análise aprofundada: DNS, múltiplas páginas, conteúdo misto e SRI. Pode demorar mais tempo.</span>
        </div>
      </div>
    );
  }
  return (
    <div className="flex items-center gap-3 rounded-lg border border-blue-200 bg-blue-50 px-4 py-3 text-sm text-blue-800">
      <Loader2 className="h-4 w-4 animate-spin shrink-0" />
      <span className="font-medium">Análise em andamento</span>
      <span className="text-blue-600">— Os resultados serão atualizados automaticamente.</span>
    </div>
  );
}

function ConfidenceBadge({ confidence }: { confidence?: string | null }) {
  if (!confidence) return null;
  const map: Record<string, { label: string; cls: string }> = {
    high:   { label: "Alta Conf.", cls: "bg-emerald-50 text-emerald-700 border-emerald-200" },
    medium: { label: "Média Conf.", cls: "bg-amber-50 text-amber-700 border-amber-200" },
    low:    { label: "Baixa Conf.", cls: "bg-slate-50 text-slate-500 border-slate-200" },
  };
  const { label, cls } = map[confidence] ?? { label: confidence, cls: "bg-slate-50 text-slate-500 border-slate-200" };
  return (
    <span className={`shrink-0 text-[10px] font-semibold px-1.5 py-0.5 rounded border ${cls}`}>
      {label}
    </span>
  );
}

function ScoreGauge({ score }: { score: number | null | undefined }) {
  const display = score != null ? score : null;
  return (
    <div className={`relative w-36 h-36 rounded-full flex flex-col items-center justify-center border-4 ${display != null ? "border-primary/30" : "border-muted"} ${getScoreBgColor(display)}`}>
      <span className="text-5xl font-extrabold leading-none">{display ?? "–"}</span>
      {display != null && <span className="text-xs font-semibold mt-1 uppercase tracking-wide opacity-70">{getScoreLabel(display)}</span>}
    </div>
  );
}

function getCategoryIcon(cat: string) {
  switch (cat) {
    case "ssl":         return <Lock className="h-4 w-4" />;
    case "headers":     return <Globe className="h-4 w-4" />;
    case "cookies":     return <Cookie className="h-4 w-4" />;
    case "exposure":    return <FileCode className="h-4 w-4" />;
    case "technology":  return <Settings className="h-4 w-4" />;
    case "server":      return <Server className="h-4 w-4" />;
    case "forms":       return <FileText className="h-4 w-4" />;
    case "dns":         return <Network className="h-4 w-4" />;
    default:            return <ShieldAlert className="h-4 w-4" />;
  }
}

/** Collapsible finding card with all evidence info */
function FindingCard({ finding }: {
  finding: {
    id: number; category: string; severity: string; title: string;
    description: string; impact?: string | null; recommendation: string;
    evidence?: string | null; confidence?: string | null;
  };
}) {
  const [expanded, setExpanded] = useState(finding.severity === "critical" || finding.severity === "high");
  const isInfo = finding.severity === "info";

  return (
    <div className={`rounded-lg border border-l-4 bg-card overflow-hidden transition-all ${getSeverityBorderColor(finding.severity)}`}>
      {/* Header row — always visible */}
      <button
        onClick={() => setExpanded(!expanded)}
        className="w-full flex items-center gap-3 px-4 py-3 text-left hover:bg-muted/30 transition-colors"
      >
        <div className="flex items-center gap-2 flex-1 min-w-0">
          <Badge className={`shrink-0 text-[10px] font-bold px-2 py-0.5 ${getSeverityColor(finding.severity)}`}>
            {SEVERITY_LABELS[finding.severity] ?? finding.severity.toUpperCase()}
          </Badge>
          <div className={`flex items-center gap-1.5 shrink-0 px-2 py-0.5 rounded-md text-xs font-medium ${isInfo ? "bg-blue-50 text-blue-600" : "bg-muted text-muted-foreground"}`}>
            {getCategoryIcon(finding.category)}
            <span className="hidden sm:inline">{CATEGORY_LABELS[finding.category] ?? finding.category}</span>
          </div>
          <ConfidenceBadge confidence={finding.confidence} />
          <span className="font-semibold text-sm text-foreground truncate">{finding.title}</span>
        </div>
        <div className="shrink-0 text-muted-foreground">
          {expanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        </div>
      </button>

      {/* Expanded body */}
      {expanded && (
        <div className="px-4 pb-4 border-t border-border/50">
          <div className="pt-4 space-y-4 text-sm">

            {/* O Problema */}
            <div>
              <p className="text-xs font-bold uppercase tracking-wide text-muted-foreground mb-1.5">O Problema</p>
              <p className="text-foreground/90 leading-relaxed">{finding.description}</p>
            </div>

            {/* Impacto Potencial */}
            {finding.impact && (
              <div className="rounded-lg border border-destructive/20 bg-destructive/5 p-3">
                <p className="text-xs font-bold uppercase tracking-wide text-destructive flex items-center gap-1.5 mb-1.5">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Impacto Potencial
                </p>
                <p className="text-foreground/85 leading-relaxed">{finding.impact}</p>
              </div>
            )}

            {/* Como Corrigir */}
            <div className="rounded-lg border border-primary/20 bg-primary/5 p-3">
              <p className="text-xs font-bold uppercase tracking-wide text-primary mb-1.5">Como Corrigir</p>
              <p className="text-foreground leading-relaxed whitespace-pre-wrap">{finding.recommendation}</p>
            </div>

            {/* Evidência */}
            {finding.evidence && (
              <div>
                <p className="text-xs font-bold uppercase tracking-wide text-muted-foreground flex items-center gap-1.5 mb-1.5">
                  <Info className="h-3.5 w-3.5" />
                  Evidência de Detecção
                </p>
                <pre className="bg-slate-950 text-slate-200 p-3 rounded-lg text-[11px] leading-relaxed overflow-x-auto whitespace-pre-wrap font-mono border">
                  {finding.evidence}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

/** Category breakdown bar chart data */
function useCategoryBreakdown(findings: Array<{ category: string; severity: string }>) {
  const categories = Object.keys(CATEGORY_LABELS);
  return categories
    .map((cat) => {
      const catFindings = findings.filter((f) => f.category === cat && f.severity !== "info");
      if (catFindings.length === 0) return null;
      const critical = catFindings.filter((f) => f.severity === "critical").length;
      const high     = catFindings.filter((f) => f.severity === "high").length;
      const medium   = catFindings.filter((f) => f.severity === "medium").length;
      const low      = catFindings.filter((f) => f.severity === "low").length;
      return { name: CATEGORY_LABELS[cat] ?? cat, critical, high, medium, low, total: catFindings.length };
    })
    .filter(Boolean) as Array<{ name: string; critical: number; high: number; medium: number; low: number; total: number }>;
}

export default function SiteDetailPage() {
  const params = useParams();
  const siteId = params.siteId ? parseInt(params.siteId, 10) : 0;
  const queryClient = useQueryClient();
  const [isDownloading, setIsDownloading] = useState(false);
  const [activeFilter, setActiveFilter] = useState<string>("all");

  const { data: site, isLoading: isSiteLoading } = useGetSite(siteId, {
    query: { enabled: !!siteId, queryKey: getGetSiteQueryKey(siteId) },
  });

  const { data: scans, isLoading: isScansLoading } = useListSiteScans(siteId, {
    query: {
      enabled: !!siteId,
      queryKey: getListSiteScansQueryKey(siteId),
      refetchInterval: (query) => {
        const data = query.state.data as Array<{ status: string }> | undefined;
        return data?.some((s) => s.status === "pending" || s.status === "running") ? 3000 : false;
      },
    },
  });

  const latestScan = scans?.[0];
  const latestScanId = latestScan?.id;
  const isRunning = latestScan?.status === "pending" || latestScan?.status === "running";

  const { data: latestScanDetail, isLoading: isScanDetailLoading } = useGetScan(latestScanId ?? 0, {
    query: {
      enabled: !!latestScanId,
      queryKey: getGetScanQueryKey(latestScanId ?? 0),
      refetchInterval: isRunning ? 3000 : false,
    },
  });

  useEffect(() => {
    if (latestScanDetail?.status === "completed" || latestScanDetail?.status === "failed") {
      queryClient.invalidateQueries({ queryKey: getGetSiteQueryKey(siteId) });
    }
  }, [latestScanDetail?.status, siteId, queryClient]);

  const [selectedMode, setSelectedMode] = useState<"standard" | "deep">("standard");
  const triggerScan = useTriggerScan();
  const updateSite = useUpdateSite();

  const handleTriggerScan = (mode: "standard" | "deep" = "standard") => {
    setSelectedMode(mode);
    triggerScan.mutate({ siteId, data: { mode } }, {
      onSuccess: () => {
        queryClient.invalidateQueries({ queryKey: getListSiteScansQueryKey(siteId) });
        queryClient.invalidateQueries({ queryKey: getGetSiteQueryKey(siteId) });
      },
    });
  };

  const handleToggleAutoScan = () => {
    if (!site) return;
    updateSite.mutate({ siteId, data: { autoScanEnabled: !site.autoScanEnabled } }, {
      onSuccess: () => queryClient.invalidateQueries({ queryKey: getGetSiteQueryKey(siteId) }),
    });
  };

  const handleDownloadPdf = async () => {
    if (!latestScanId) return;
    setIsDownloading(true);
    try {
      const response = await fetch(`/api/scans/${latestScanId}/report`, { credentials: "include" });
      if (!response.ok) throw new Error("Falha ao gerar relatório");
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `securescan-${site?.domain?.replace(/\./g, "-") ?? "site"}-${format(new Date(), "yyyy-MM-dd")}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch { /* silent */ } finally { setIsDownloading(false); }
  };

  const chartData = scans?.slice().reverse()
    .filter((s) => s.status === "completed" && s.score != null)
    .map((scan) => ({ date: format(new Date(scan.createdAt), "dd/MM"), score: scan.score ?? 0 })) ?? [];

  const findings = latestScanDetail?.findings ?? [];
  const sortedFindings = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5)
  );

  const categoryData = useCategoryBreakdown(findings);

  const criticalCount = findings.filter((f) => f.severity === "critical").length;
  const highCount     = findings.filter((f) => f.severity === "high").length;
  const mediumCount   = findings.filter((f) => f.severity === "medium").length;
  const lowCount      = findings.filter((f) => f.severity === "low").length;
  const infoCount     = findings.filter((f) => f.severity === "info").length;

  const filteredFindings = activeFilter === "all"
    ? sortedFindings
    : sortedFindings.filter((f) =>
        activeFilter === "actionable"
          ? f.severity !== "info"
          : f.severity === activeFilter
      );

  const filterCounts: Record<string, number> = {
    all: sortedFindings.length,
    actionable: sortedFindings.filter((f) => f.severity !== "info").length,
    critical: criticalCount,
    high: highCount,
    medium: mediumCount,
    low: lowCount,
    info: infoCount,
  };

  const canDownloadPdf = latestScan?.status === "completed" && !isRunning;

  if (isSiteLoading) {
    return (
      <AppLayout>
        <div className="flex items-center justify-center py-20">
          <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
        </div>
      </AppLayout>
    );
  }
  if (!site) {
    return (
      <AppLayout>
        <div className="p-8 text-center text-destructive">Site não encontrado.</div>
      </AppLayout>
    );
  }

  return (
    <AppLayout>
      <div className="flex flex-col gap-6">

        {/* Back + Title */}
        <div className="flex items-start gap-4">
          <Link href="/sites">
            <Button variant="ghost" size="icon" className="rounded-full mt-1">
              <ArrowLeft className="h-5 w-5" />
            </Button>
          </Link>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-3 flex-wrap">
              <h1 className="text-2xl font-bold tracking-tight truncate">{site.domain}</h1>
              {site.label && <Badge variant="secondary">{site.label}</Badge>}
            </div>
            <p className="text-muted-foreground text-sm mt-0.5">
              Adicionado em {format(new Date(site.createdAt), "dd 'de' MMMM, yyyy", { locale: ptBR })}
            </p>
            <button
              onClick={handleToggleAutoScan}
              disabled={updateSite.isPending}
              className="mt-1.5 flex items-center gap-1.5 text-xs font-medium transition-colors hover:opacity-80 disabled:opacity-50"
            >
              {site.autoScanEnabled ? (
                <>
                  <ToggleRight className="h-4 w-4 text-green-500" />
                  <span className="text-green-600">Scan automático ativo · a cada {INTERVAL_LABELS[site.scanIntervalHours] ?? site.scanIntervalHours + "h"}</span>
                </>
              ) : (
                <>
                  <ToggleLeft className="h-4 w-4 text-muted-foreground" />
                  <span className="text-muted-foreground">Scan automático desativado</span>
                </>
              )}
            </button>
          </div>
          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            {canDownloadPdf && (
              <Button variant="outline" size="sm" onClick={handleDownloadPdf} disabled={isDownloading}>
                {isDownloading ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <FileDown className="h-4 w-4 mr-2" />}
                {isDownloading ? "Gerando..." : "Baixar PDF"}
              </Button>
            )}
            {isRunning ? (
              <Button disabled className="gap-2 min-w-[140px]">
                <Loader2 className="h-4 w-4 animate-spin" />
                {latestScan?.scanMode === "deep" ? "Deep Scan..." : "Analisando..."}
              </Button>
            ) : (
              <div className="flex rounded-md overflow-hidden shadow-sm border border-primary">
                <Button
                  onClick={() => handleTriggerScan("standard")}
                  disabled={triggerScan.isPending}
                  className="rounded-none rounded-l-md border-r border-white/20 gap-2 px-4"
                >
                  <RefreshCw className="h-4 w-4" />
                  Analisar
                </Button>
                <Button
                  onClick={() => handleTriggerScan("deep")}
                  disabled={triggerScan.isPending}
                  title="Deep Scan Máximo — análise mais aprofundada: DNS, múltiplas páginas, conteúdo misto e SRI"
                  className="rounded-none rounded-r-md gap-1.5 px-3 bg-purple-600 hover:bg-purple-700"
                >
                  <Zap className="h-4 w-4" />
                  <span className="text-xs font-semibold">Deep</span>
                </Button>
              </div>
            )}
          </div>
        </div>

        {/* Running banner */}
        {isRunning && <ScanRunningBanner isDeep={latestScan?.scanMode === "deep"} />}

        {/* Scan stats row — shown after completion */}
        {latestScan?.status === "completed" && (latestScan.checksCount != null || latestScan.scanMode === "deep" || latestScan.scanDuration != null) && (
          <div className="flex items-center gap-3 flex-wrap text-xs text-muted-foreground bg-muted/40 rounded-lg px-4 py-2.5">
            {latestScan.scanMode === "deep" && (
              <span className="flex items-center gap-1.5 font-semibold text-purple-700 bg-purple-50 border border-purple-200 rounded-full px-2.5 py-0.5">
                <Zap className="h-3 w-3" />
                Deep Scan Máximo
              </span>
            )}
            {latestScan.checksCount != null && (
              <span className="flex items-center gap-1.5">
                <Activity className="h-3.5 w-3.5 shrink-0" />
                {latestScan.checksCount} verificações realizadas
              </span>
            )}
            {latestScan.scanDuration != null && latestScan.scanDuration > 0 && (
              <span className="flex items-center gap-1.5">
                <Timer className="h-3.5 w-3.5 shrink-0" />
                {latestScan.scanDuration >= 1000
                  ? `${(latestScan.scanDuration / 1000).toFixed(1)}s de análise`
                  : `${latestScan.scanDuration}ms`}
              </span>
            )}
          </div>
        )}

        {/* Score + Categories grid */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <Card className="md:col-span-1 flex flex-col items-center justify-center py-8 border-2 border-primary/20">
            <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-6">Score de Segurança</p>
            <ScoreGauge score={site.latestScore} />
            <p className="text-xs text-center text-muted-foreground mt-4 px-4 leading-relaxed">
              {getScoreDescription(site.latestScore)}
            </p>
            <p className="text-xs text-muted-foreground mt-3 text-center px-4">
              {site.lastScannedAt
                ? `Última análise: ${format(new Date(site.lastScannedAt), "dd/MM/yyyy 'às' HH:mm")}`
                : "Nenhuma análise concluída"}
            </p>
          </Card>

          <Card className="md:col-span-2">
            <CardHeader>
              <CardTitle className="text-base">Desempenho por Módulo</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-6">
              <div className="grid grid-cols-2 gap-3">
                {[
                  { label: "SSL / TLS", score: latestScanDetail?.sslScore, icon: Lock, weight: "30%", desc: "Certificados, protocolos, cifras" },
                  { label: "Headers + Cookies", score: latestScanDetail?.headersScore, icon: Globe, weight: "30%", desc: "Cabeçalhos HTTP e segurança de cookies" },
                  { label: "Exposição + Forms", score: latestScanDetail?.exposureScore, icon: FileCode, weight: "25%", desc: "Arquivos expostos e formulários" },
                  { label: "Tecnologias", score: latestScanDetail?.techScore, icon: Server, weight: "15%", desc: "Stack e versões detectadas" },
                ].map((cat, i) => (
                  <div key={i} className="flex items-center justify-between p-3 rounded-lg bg-muted/40 border">
                    <div className="flex items-center gap-2 min-w-0">
                      <cat.icon className="h-4 w-4 text-muted-foreground shrink-0" />
                      <div className="min-w-0">
                        <span className="font-medium text-sm block truncate">{cat.label}</span>
                        <span className="text-[11px] text-muted-foreground block truncate">{cat.desc}</span>
                        <span className="text-[10px] text-muted-foreground/60">peso {cat.weight}</span>
                      </div>
                    </div>
                    {isScanDetailLoading && isRunning ? (
                      <div className="h-5 w-8 rounded bg-muted animate-pulse ml-2" />
                    ) : (
                      <span className={`font-bold text-lg ml-2 shrink-0 ${getScoreColor(cat.score)}`}>
                        {cat.score ?? "–"}
                      </span>
                    )}
                  </div>
                ))}
              </div>

              {chartData.length > 0 && (
                <div>
                  <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-3">Evolução do Score</p>
                  <div className="h-[120px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={chartData}>
                        <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
                        <XAxis dataKey="date" axisLine={false} tickLine={false} tick={{ fontSize: 11, fill: "#94A3B8" }} />
                        <YAxis domain={[0, 100]} axisLine={false} tickLine={false} tick={{ fontSize: 11, fill: "#94A3B8" }} />
                        <Tooltip
                          contentStyle={{ borderRadius: "8px", border: "1px solid #E2E8F0", fontSize: 12 }}
                          formatter={(v: number) => [`${v}`, "Score"]}
                        />
                        <Line type="monotone" dataKey="score" stroke="#6B48FF" strokeWidth={2.5}
                          dot={{ r: 3, strokeWidth: 2, fill: "#fff", stroke: "#6B48FF" }} activeDot={{ r: 5 }} />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Vulnerability summary cards + category breakdown */}
        {findings.length > 0 && !isRunning && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Severity summary */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Vulnerabilidades por Severidade</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex gap-2 flex-wrap">
                  {[
                    { label: "Crítico", count: criticalCount, color: "bg-[#E24B4A]" },
                    { label: "Alto",    count: highCount,     color: "bg-[#F97316]" },
                    { label: "Médio",   count: mediumCount,   color: "bg-[#EAB308]" },
                    { label: "Baixo",   count: lowCount,      color: "bg-[#22C55E]" },
                    { label: "Info",    count: infoCount,     color: "bg-blue-500" },
                  ].map(({ label, count, color }) => (
                    <div key={label} className={`flex-1 min-w-[80px] rounded-lg ${color} text-white p-3 text-center`}>
                      <div className="text-2xl font-extrabold">{count}</div>
                      <div className="text-xs font-semibold opacity-90 mt-0.5">{label}</div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Category breakdown */}
            {categoryData.length > 0 && (
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base">Problemas por Categoria</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="h-[120px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={categoryData} margin={{ top: 0, right: 0, left: -24, bottom: 0 }}>
                        <XAxis dataKey="name" axisLine={false} tickLine={false} tick={{ fontSize: 9, fill: "#94A3B8" }} />
                        <YAxis axisLine={false} tickLine={false} tick={{ fontSize: 10, fill: "#94A3B8" }} allowDecimals={false} />
                        <Tooltip
                          contentStyle={{ borderRadius: "8px", border: "1px solid #E2E8F0", fontSize: 11 }}
                          formatter={(v: number, name: string) => [v, name.charAt(0).toUpperCase() + name.slice(1)]}
                        />
                        <Bar dataKey="critical" stackId="a" fill="#E24B4A" radius={[0,0,0,0]} />
                        <Bar dataKey="high"     stackId="a" fill="#F97316" />
                        <Bar dataKey="medium"   stackId="a" fill="#EAB308" />
                        <Bar dataKey="low"      stackId="a" fill="#22C55E" radius={[4,4,0,0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </CardContent>
              </Card>
            )}
          </div>
        )}

        {/* Scan history */}
        {!isScansLoading && scans && scans.length > 1 && (
          <div>
            <h2 className="text-base font-semibold mb-3 text-muted-foreground uppercase tracking-wider">Histórico de Análises</h2>
            <div className="grid gap-2">
              {scans.slice(0, 8).map((scan) => (
                <div key={scan.id} className="flex items-center justify-between rounded-lg border bg-card px-4 py-3 text-sm">
                  <div className="flex items-center gap-3">
                    {scan.status === "completed" ? (
                      <CheckCircle2 className="h-4 w-4 text-green-500 shrink-0" />
                    ) : scan.status === "failed" ? (
                      <XCircle className="h-4 w-4 text-destructive shrink-0" />
                    ) : (
                      <Loader2 className="h-4 w-4 text-blue-500 animate-spin shrink-0" />
                    )}
                    <span className="text-muted-foreground">
                      {format(new Date(scan.createdAt), "dd/MM/yyyy 'às' HH:mm", { locale: ptBR })}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    {scan.scanMode === "deep" && (
                      <span className="flex items-center gap-1 text-[10px] font-semibold text-purple-600 bg-purple-50 border border-purple-200 rounded-full px-2 py-0.5">
                        <Zap className="h-2.5 w-2.5" /> Deep
                      </span>
                    )}
                    {scan.score != null && (
                      <span className={`font-bold ${getScoreColor(scan.score)}`}>{scan.score}</span>
                    )}
                    <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${
                      scan.status === "completed" ? "bg-green-100 text-green-700"
                      : scan.status === "failed"    ? "bg-red-100 text-red-700"
                      : scan.status === "running"   ? "bg-blue-100 text-blue-700"
                      : "bg-yellow-100 text-yellow-700"
                    }`}>
                      {scan.status === "completed" ? "Concluído"
                       : scan.status === "failed"  ? "Falhou"
                       : scan.status === "running" ? "Executando"
                       : "Aguardando"}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Findings section */}
        <div>
          <div className="flex items-center justify-between flex-wrap gap-3 mb-4">
            <h2 className="text-xl font-bold">Vulnerabilidades Encontradas</h2>
            {canDownloadPdf && (
              <Button variant="ghost" size="sm" onClick={handleDownloadPdf} disabled={isDownloading} className="text-muted-foreground gap-2">
                {isDownloading ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileDown className="h-4 w-4" />}
                Baixar relatório PDF
              </Button>
            )}
          </div>

          {/* Filter chips */}
          {sortedFindings.length > 0 && (
            <div className="flex gap-2 flex-wrap mb-4">
              {([
                { key: "all",       label: "Todas" },
                { key: "actionable", label: "Acionáveis" },
                { key: "critical",  label: "Crítico" },
                { key: "high",      label: "Alto" },
                { key: "medium",    label: "Médio" },
                { key: "low",       label: "Baixo" },
                { key: "info",      label: "Info" },
              ] as const).map(({ key, label }) => (
                filterCounts[key] > 0 && (
                  <button
                    key={key}
                    onClick={() => setActiveFilter(key)}
                    className={`px-3 py-1 rounded-full text-xs font-semibold border transition-all ${
                      activeFilter === key
                        ? "bg-primary text-white border-primary"
                        : "bg-background text-muted-foreground border-border hover:border-primary/50"
                    }`}
                  >
                    {label} <span className="opacity-70">({filterCounts[key]})</span>
                  </button>
                )
              ))}
            </div>
          )}

          {isScanDetailLoading && isRunning ? (
            <Card className="p-12 text-center flex flex-col items-center justify-center">
              <Loader2 className={`h-10 w-10 animate-spin mb-4 ${latestScan?.scanMode === "deep" ? "text-purple-500" : "text-primary"}`} />
              <p className="text-muted-foreground">
                {latestScan?.scanMode === "deep"
                  ? "Deep Scan em andamento — analisando DNS, múltiplas páginas, conteúdo misto e SRI..."
                  : "Analisando seu site com 7 módulos de segurança..."}
              </p>
            </Card>
          ) : !latestScanId ? (
            <Card className="p-12 text-center flex flex-col items-center justify-center border-dashed">
              <ShieldAlert className="h-12 w-12 text-muted-foreground/40 mb-4" />
              <h3 className="text-base font-medium">Nenhuma análise ainda</h3>
              <p className="text-muted-foreground text-sm mt-1">Clique em "Analisar Agora" para iniciar a análise completa com 7 módulos de segurança.</p>
            </Card>
          ) : filteredFindings.length === 0 && activeFilter !== "all" ? (
            <Card className="p-10 text-center flex flex-col items-center justify-center border-dashed">
              <Info className="h-10 w-10 text-muted-foreground/40 mb-3" />
              <p className="text-muted-foreground text-sm">Nenhuma vulnerabilidade nesta categoria.</p>
            </Card>
          ) : sortedFindings.length === 0 ? (
            <Card className="p-12 text-center flex flex-col items-center justify-center border-dashed">
              <Shield className="h-12 w-12 text-green-500 mb-4" />
              <h3 className="text-base font-medium text-foreground">Tudo limpo!</h3>
              <p className="text-muted-foreground text-sm mt-1">Não foram encontradas vulnerabilidades no último scan.</p>
            </Card>
          ) : (
            <div className="space-y-2">
              {filteredFindings.map((finding) => (
                <FindingCard key={finding.id} finding={finding} />
              ))}
            </div>
          )}
        </div>

        {/* Auto-scan settings */}
        <Card className="border-dashed">
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
              <Clock className="h-4 w-4" />
              Monitoramento Automático
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <p className="text-sm font-medium">
                  {site.autoScanEnabled ? "Scan automático ativado" : "Scan automático desativado"}
                </p>
                <p className="text-xs text-muted-foreground mt-0.5">
                  {site.autoScanEnabled
                    ? `Analisado automaticamente a cada ${INTERVAL_LABELS[site.scanIntervalHours] ?? site.scanIntervalHours + "h"}. Alertas enviados por email.`
                    : "Ative para monitoramento contínuo e alertas automáticos por email."}
                </p>
              </div>
              <div className="flex items-center gap-3">
                {site.autoScanEnabled && (
                  <div className="flex items-center gap-1.5">
                    {([6, 12, 24, 48, 168] as const).map((h) => (
                      <button
                        key={h}
                        onClick={() => updateSite.mutate({ siteId, data: { scanIntervalHours: h } }, {
                          onSuccess: () => queryClient.invalidateQueries({ queryKey: getGetSiteQueryKey(siteId) }),
                        })}
                        className={`px-2.5 py-1 rounded-md text-xs font-medium transition-all ${
                          site.scanIntervalHours === h
                            ? "bg-primary text-white"
                            : "bg-muted text-muted-foreground hover:bg-muted/80"
                        }`}
                      >
                        {INTERVAL_LABELS[h]}
                      </button>
                    ))}
                  </div>
                )}
                <Button
                  variant={site.autoScanEnabled ? "destructive" : "default"}
                  size="sm"
                  onClick={handleToggleAutoScan}
                  disabled={updateSite.isPending}
                >
                  {updateSite.isPending ? (
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  ) : site.autoScanEnabled ? (
                    <ToggleLeft className="h-4 w-4 mr-2" />
                  ) : (
                    <ToggleRight className="h-4 w-4 mr-2" />
                  )}
                  {site.autoScanEnabled ? "Desativar" : "Ativar"}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>

      </div>
    </AppLayout>
  );
}
