import { useEffect } from "react";
import { useParams } from "wouter";
import AppLayout from "@/components/layout/AppLayout";
import { Shield, ShieldAlert, ArrowLeft, RefreshCw, Lock, Globe, FileCode, Server, Loader2, CheckCircle2, XCircle } from "lucide-react";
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
} from "@workspace/api-client-react";
import { getScoreBgColor, getScoreColor, getSeverityColor, getScoreLabel } from "@/lib/score-utils";
import { format } from "date-fns";
import { ptBR } from "date-fns/locale";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
} from "recharts";

const CATEGORY_LABELS: Record<string, string> = {
  ssl: "SSL / TLS",
  headers: "HTTP Headers",
  exposure: "Exposição",
  technology: "Tecnologia",
  forms: "Formulários",
  permissions: "Permissões",
};

function ScanRunningBanner() {
  return (
    <div className="flex items-center gap-3 rounded-lg border border-blue-200 bg-blue-50 px-4 py-3 text-sm text-blue-800">
      <Loader2 className="h-4 w-4 animate-spin shrink-0" />
      <span className="font-medium">Análise em andamento</span>
      <span className="text-blue-600">— Os resultados serão atualizados automaticamente.</span>
    </div>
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

export default function SiteDetailPage() {
  const params = useParams();
  const siteId = params.siteId ? parseInt(params.siteId, 10) : 0;
  const queryClient = useQueryClient();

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

  // When scan transitions to completed, refresh site data
  useEffect(() => {
    if (latestScanDetail?.status === "completed" || latestScanDetail?.status === "failed") {
      queryClient.invalidateQueries({ queryKey: getGetSiteQueryKey(siteId) });
    }
  }, [latestScanDetail?.status, siteId, queryClient]);

  const triggerScan = useTriggerScan();

  const handleTriggerScan = () => {
    triggerScan.mutate(
      { siteId },
      {
        onSuccess: () => {
          queryClient.invalidateQueries({ queryKey: getListSiteScansQueryKey(siteId) });
          queryClient.invalidateQueries({ queryKey: getGetSiteQueryKey(siteId) });
        },
      }
    );
  };

  const chartData =
    scans
      ?.slice()
      .reverse()
      .filter((s) => s.status === "completed" && s.score != null)
      .map((scan) => ({
        date: format(new Date(scan.createdAt), "dd/MM"),
        score: scan.score ?? 0,
      })) ?? [];

  const findings = latestScanDetail?.findings ?? [];
  const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const sortedFindings = [...findings].sort(
    (a, b) => (severityOrder[a.severity] ?? 5) - (severityOrder[b.severity] ?? 5)
  );

  const getCategoryIcon = (cat: string) => {
    switch (cat) {
      case "ssl": return <Lock className="h-4 w-4" />;
      case "headers": return <Globe className="h-4 w-4" />;
      case "exposure": return <FileCode className="h-4 w-4" />;
      case "technology": return <Server className="h-4 w-4" />;
      default: return <ShieldAlert className="h-4 w-4" />;
    }
  };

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
        <div className="flex items-center gap-4">
          <Link href="/sites">
            <Button variant="ghost" size="icon" className="rounded-full">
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
          </div>
          <Button onClick={handleTriggerScan} disabled={triggerScan.isPending || isRunning}>
            {isRunning ? (
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
            ) : (
              <RefreshCw className="h-4 w-4 mr-2" />
            )}
            {isRunning ? "Analisando..." : "Analisar Agora"}
          </Button>
        </div>

        {/* Running scan banner */}
        {isRunning && <ScanRunningBanner />}

        {/* Score + Categories */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <Card className="md:col-span-1 flex flex-col items-center justify-center py-8 border-2 border-primary/20">
            <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-6">Score Geral</p>
            <ScoreGauge score={site.latestScore} />
            <p className="text-xs text-muted-foreground mt-5 text-center px-4">
              {site.lastScannedAt
                ? `Última análise: ${format(new Date(site.lastScannedAt), "dd/MM/yyyy 'às' HH:mm")}`
                : "Nenhuma análise concluída"}
            </p>
          </Card>

          <Card className="md:col-span-2">
            <CardHeader>
              <CardTitle className="text-base">Desempenho por Categoria</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-6">
              <div className="grid grid-cols-2 gap-3">
                {[
                  { label: "SSL / TLS", score: latestScanDetail?.sslScore, icon: Lock, weight: "35%" },
                  { label: "HTTP Headers", score: latestScanDetail?.headersScore, icon: Globe, weight: "30%" },
                  { label: "Exposição", score: latestScanDetail?.exposureScore, icon: FileCode, weight: "20%" },
                  { label: "Tecnologia", score: latestScanDetail?.techScore, icon: Server, weight: "15%" },
                ].map((cat, i) => (
                  <div key={i} className="flex items-center justify-between p-3 rounded-lg bg-muted/40 border">
                    <div className="flex items-center gap-2 min-w-0">
                      <cat.icon className="h-4 w-4 text-muted-foreground shrink-0" />
                      <div className="min-w-0">
                        <span className="font-medium text-sm block truncate">{cat.label}</span>
                        <span className="text-[11px] text-muted-foreground">peso {cat.weight}</span>
                      </div>
                    </div>
                    {isScanDetailLoading && isRunning ? (
                      <div className="h-5 w-8 rounded bg-muted animate-pulse" />
                    ) : (
                      <span className={`font-bold text-sm ${getScoreColor(cat.score)}`}>
                        {cat.score ?? "–"}
                      </span>
                    )}
                  </div>
                ))}
              </div>

              {/* History chart */}
              {chartData.length > 0 && (
                <div>
                  <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-3">
                    Histórico de Scans
                  </p>
                  <div className="h-[140px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={chartData}>
                        <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
                        <XAxis
                          dataKey="date"
                          axisLine={false}
                          tickLine={false}
                          tick={{ fontSize: 11, fill: "#94A3B8" }}
                        />
                        <YAxis
                          domain={[0, 100]}
                          axisLine={false}
                          tickLine={false}
                          tick={{ fontSize: 11, fill: "#94A3B8" }}
                        />
                        <Tooltip
                          contentStyle={{ borderRadius: "8px", border: "1px solid #E2E8F0", fontSize: 12 }}
                          formatter={(v: number) => [`${v}`, "Score"]}
                        />
                        <Line
                          type="monotone"
                          dataKey="score"
                          stroke="#6B48FF"
                          strokeWidth={2.5}
                          dot={{ r: 3, strokeWidth: 2, fill: "#fff", stroke: "#6B48FF" }}
                          activeDot={{ r: 5 }}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Scan history list */}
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
                  <div className="flex items-center gap-3">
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

        {/* Findings */}
        <div>
          <h2 className="text-xl font-bold mt-2 mb-4">Vulnerabilidades Encontradas</h2>
          {isScanDetailLoading && isRunning ? (
            <Card className="p-12 text-center flex flex-col items-center justify-center">
              <Loader2 className="h-10 w-10 text-primary animate-spin mb-4" />
              <p className="text-muted-foreground">Analisando seu site...</p>
            </Card>
          ) : !latestScanId ? (
            <Card className="p-12 text-center flex flex-col items-center justify-center border-dashed">
              <ShieldAlert className="h-12 w-12 text-muted-foreground/40 mb-4" />
              <h3 className="text-base font-medium">Nenhuma análise ainda</h3>
              <p className="text-muted-foreground text-sm mt-1">Clique em "Analisar Agora" para iniciar o primeiro scan.</p>
            </Card>
          ) : sortedFindings.length === 0 ? (
            <Card className="p-12 text-center flex flex-col items-center justify-center border-dashed">
              <Shield className="h-12 w-12 text-green-500 mb-4" />
              <h3 className="text-base font-medium text-foreground">Tudo limpo!</h3>
              <p className="text-muted-foreground text-sm mt-1">Não foram encontradas vulnerabilidades no último scan.</p>
            </Card>
          ) : (
            <div className="space-y-3">
              {sortedFindings.map((finding) => (
                <Card key={finding.id} className="overflow-hidden">
                  <div className="flex flex-col md:flex-row">
                    <div className="flex items-center gap-3 p-4 md:w-44 md:flex-col md:items-start bg-muted/20 border-b md:border-b-0 md:border-r">
                      <Badge className={getSeverityColor(finding.severity)}>
                        {finding.severity === "critical" ? "CRÍTICO"
                          : finding.severity === "high"   ? "ALTO"
                          : finding.severity === "medium" ? "MÉDIO"
                          : finding.severity === "low"    ? "BAIXO"
                          : "INFO"}
                      </Badge>
                      <div className="flex items-center gap-1.5 text-xs text-muted-foreground font-medium mt-1">
                        {getCategoryIcon(finding.category)}
                        <span>{CATEGORY_LABELS[finding.category] ?? finding.category}</span>
                      </div>
                    </div>
                    <div className="p-5 flex-1 min-w-0">
                      <h3 className="text-base font-bold text-foreground mb-3">{finding.title}</h3>
                      <div className="space-y-3 text-sm">
                        <div>
                          <strong className="text-foreground block mb-1">Descrição:</strong>
                          <p className="text-muted-foreground leading-relaxed">{finding.description}</p>
                        </div>
                        <div className="bg-primary/5 p-3 rounded-lg border border-primary/10">
                          <strong className="text-primary block mb-1">Recomendação:</strong>
                          <p className="text-foreground leading-relaxed">{finding.recommendation}</p>
                        </div>
                        {finding.evidence && (
                          <div>
                            <strong className="text-foreground block mb-1">Evidência:</strong>
                            <pre className="bg-muted p-3 rounded-md text-xs overflow-x-auto whitespace-pre-wrap font-mono text-muted-foreground border">
                              {finding.evidence}
                            </pre>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                </Card>
              ))}
            </div>
          )}
        </div>
      </div>
    </AppLayout>
  );
}
