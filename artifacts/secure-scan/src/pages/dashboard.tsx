import { motion } from "framer-motion";
import { Link } from "wouter";
import { ShieldAlert, Globe, Activity, AlertTriangle, ArrowRight } from "lucide-react";
import AppLayout from "@/components/layout/AppLayout";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useGetDashboardSummary, getGetDashboardSummaryQueryKey, useGetRecentScans, getGetRecentScansQueryKey } from "@workspace/api-client-react";
import { getScoreBgColor, getScoreColor } from "@/lib/score-utils";
import { format } from "date-fns";
import { ptBR } from "date-fns/locale";

export default function DashboardPage() {
  const { data: summary, isLoading: isLoadingSummary } = useGetDashboardSummary({ query: { queryKey: getGetDashboardSummaryQueryKey() }});
  const { data: recentScans, isLoading: isLoadingScans } = useGetRecentScans({ query: { queryKey: getGetRecentScansQueryKey() }});

  return (
    <AppLayout>
      <div className="flex flex-col gap-8">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Visão Geral</h1>
            <p className="text-muted-foreground">Monitore a saúde e segurança da sua infraestrutura.</p>
          </div>
          <Link href="/sites" className="inline-flex h-10 items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90">
            Adicionar Site
          </Link>
        </div>

        {/* Metrics */}
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Sites Monitorados</CardTitle>
              <Globe className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{isLoadingSummary ? "..." : summary?.totalSites || 0}</div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Scans este Mês</CardTitle>
              <Activity className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{isLoadingSummary ? "..." : summary?.scansThisMonth || 0}</div>
            </CardContent>
          </Card>
          <Card className={(summary?.criticalVulnerabilities || 0) > 0 ? "border-destructive/50" : ""}>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Vulnerabilidades Abertas</CardTitle>
              <ShieldAlert className={`h-4 w-4 ${(summary?.criticalVulnerabilities || 0) > 0 ? "text-destructive" : "text-muted-foreground"}`} />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{isLoadingSummary ? "..." : summary?.openVulnerabilities || 0}</div>
              {(summary?.criticalVulnerabilities || 0) > 0 && (
                <p className="text-xs text-destructive mt-1 font-medium">
                  {summary?.criticalVulnerabilities} críticas
                </p>
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Score Médio</CardTitle>
              <AlertTriangle className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className={`text-2xl font-bold ${getScoreColor(summary?.averageScore)}`}>
                {isLoadingSummary ? "..." : summary?.averageScore ? summary.averageScore.toFixed(0) : "N/A"}
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Recent Scans */}
        <div>
          <h2 className="text-xl font-semibold tracking-tight mb-4">Atividade Recente</h2>
          <Card>
            <div className="divide-y">
              {isLoadingScans ? (
                <div className="p-8 text-center text-muted-foreground">Carregando...</div>
              ) : recentScans?.length === 0 ? (
                <div className="p-8 text-center text-muted-foreground">Nenhum scan recente.</div>
              ) : (
                recentScans?.map((scan) => (
                  <Link key={scan.scanId} href={`/sites/${scan.siteId}`}>
                    <div className="flex items-center justify-between p-4 hover:bg-muted/50 transition-colors cursor-pointer group">
                      <div className="flex items-center gap-4">
                        <div className={`w-12 h-12 rounded-full flex items-center justify-center font-bold text-lg ${getScoreBgColor(scan.score)}`}>
                          {scan.score ?? "-"}
                        </div>
                        <div>
                          <p className="font-medium text-foreground group-hover:text-primary transition-colors">{scan.domain}</p>
                          <div className="flex items-center gap-2 text-sm text-muted-foreground mt-0.5">
                            <span className="capitalize">{scan.status}</span>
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
