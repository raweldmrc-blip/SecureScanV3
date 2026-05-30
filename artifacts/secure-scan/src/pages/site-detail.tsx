import { useParams } from "wouter";
import AppLayout from "@/components/layout/AppLayout";
import { Shield, ShieldAlert, ArrowLeft, RefreshCw, Lock, Globe, FileCode, Server } from "lucide-react";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { useQueryClient } from "@tanstack/react-query";
import { 
  useGetSite, getGetSiteQueryKey,
  useListSiteScans, getListSiteScansQueryKey,
  useGetScan, getGetScanQueryKey,
  useTriggerScan
} from "@workspace/api-client-react";
import { getScoreBgColor, getScoreColor, getSeverityColor } from "@/lib/score-utils";
import { format } from "date-fns";
import { ptBR } from "date-fns/locale";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";

export default function SiteDetailPage() {
  const params = useParams();
  const siteId = params.siteId ? parseInt(params.siteId, 10) : 0;
  const queryClient = useQueryClient();

  const { data: site, isLoading: isSiteLoading } = useGetSite(siteId, { query: { enabled: !!siteId, queryKey: getGetSiteQueryKey(siteId) }});
  const { data: scans, isLoading: isScansLoading } = useListSiteScans(siteId, { query: { enabled: !!siteId, queryKey: getListSiteScansQueryKey(siteId) }});
  
  const latestScanId = scans?.[0]?.id;
  const { data: latestScanDetail, isLoading: isScanDetailLoading } = useGetScan(latestScanId || 0, { query: { enabled: !!latestScanId, queryKey: getGetScanQueryKey(latestScanId || 0) }});

  const triggerScan = useTriggerScan();

  const handleTriggerScan = () => {
    triggerScan.mutate({ siteId }, {
      onSuccess: () => {
        queryClient.invalidateQueries({ queryKey: getListSiteScansQueryKey(siteId) });
        queryClient.invalidateQueries({ queryKey: getGetSiteQueryKey(siteId) });
      }
    });
  };

  const chartData = scans?.slice().reverse().map(scan => ({
    date: format(new Date(scan.createdAt), 'dd/MM'),
    score: scan.score || 0
  })) || [];

  const findings = latestScanDetail?.findings || [];
  // Sort findings by severity
  const severityOrder: Record<string, number> = { 'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4 };
  const sortedFindings = [...findings].sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const getCategoryIcon = (cat: string) => {
    switch (cat) {
      case 'ssl': return <Lock className="h-4 w-4" />;
      case 'headers': return <Globe className="h-4 w-4" />;
      case 'exposure': return <FileCode className="h-4 w-4" />;
      case 'technology': return <Server className="h-4 w-4" />;
      default: return <ShieldAlert className="h-4 w-4" />;
    }
  };

  if (isSiteLoading) return <AppLayout><div className="p-8 text-center">Carregando...</div></AppLayout>;
  if (!site) return <AppLayout><div className="p-8 text-center text-destructive">Site não encontrado.</div></AppLayout>;

  return (
    <AppLayout>
      <div className="flex flex-col gap-6">
        <div className="flex items-center gap-4 mb-2">
          <Link href="/sites">
            <Button variant="ghost" size="icon" className="rounded-full">
              <ArrowLeft className="h-5 w-5" />
            </Button>
          </Link>
          <div className="flex-1">
            <div className="flex items-center gap-3">
              <h1 className="text-3xl font-bold tracking-tight">{site.domain}</h1>
              {site.label && <Badge variant="secondary">{site.label}</Badge>}
            </div>
            <p className="text-muted-foreground text-sm mt-1">
              Adicionado em {format(new Date(site.createdAt), "dd 'de' MMMM, yyyy", { locale: ptBR })}
            </p>
          </div>
          <Button onClick={handleTriggerScan} disabled={triggerScan.isPending}>
            <RefreshCw className={`h-4 w-4 mr-2 ${triggerScan.isPending ? 'animate-spin' : ''}`} />
            Analisar Agora
          </Button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {/* Main Score Card */}
          <Card className="md:col-span-1 border-2 border-primary/20">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground uppercase tracking-wider">Score Geral</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col items-center justify-center py-6">
              <div className={`w-32 h-32 rounded-full flex items-center justify-center mb-4 ${getScoreBgColor(site.latestScore)}`}>
                <span className="text-5xl font-extrabold">{site.latestScore ?? "-"}</span>
              </div>
              <p className="text-sm text-center text-muted-foreground">
                Último scan: {site.lastScannedAt ? format(new Date(site.lastScannedAt), "dd/MM/yyyy 'às' HH:mm") : 'Pendente'}
              </p>
            </CardContent>
          </Card>

          {/* Category Scores */}
          <Card className="md:col-span-2">
            <CardHeader>
              <CardTitle className="text-lg">Desempenho por Categoria</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 gap-4">
                {[
                  { label: "SSL / TLS", score: latestScanDetail?.sslScore, icon: Lock },
                  { label: "HTTP Headers", score: latestScanDetail?.headersScore, icon: Globe },
                  { label: "Exposição", score: latestScanDetail?.exposureScore, icon: FileCode },
                  { label: "Tecnologia", score: latestScanDetail?.techScore, icon: Server },
                ].map((cat, i) => (
                  <div key={i} className="flex items-center justify-between p-3 rounded-lg bg-muted/50 border">
                    <div className="flex items-center gap-3">
                      <cat.icon className="h-5 w-5 text-muted-foreground" />
                      <span className="font-medium text-sm">{cat.label}</span>
                    </div>
                    <span className={`font-bold ${getScoreColor(cat.score)}`}>{cat.score ?? "-"}</span>
                  </div>
                ))}
              </div>
              
              {/* History Chart */}
              {chartData.length > 1 && (
                <div className="mt-8 h-[160px] w-full">
                  <p className="text-sm font-medium text-muted-foreground mb-4">Evolução do Score</p>
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={chartData}>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
                      <XAxis dataKey="date" axisLine={false} tickLine={false} tick={{ fontSize: 12, fill: '#64748B' }} />
                      <YAxis domain={[0, 100]} axisLine={false} tickLine={false} tick={{ fontSize: 12, fill: '#64748B' }} />
                      <Tooltip contentStyle={{ borderRadius: '8px', border: '1px solid #E2E8F0' }} />
                      <Line type="monotone" dataKey="score" stroke="#6B48FF" strokeWidth={3} dot={{ r: 4, strokeWidth: 2 }} activeDot={{ r: 6 }} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Findings */}
        <h2 className="text-xl font-bold mt-4">Vulnerabilidades Encontradas</h2>
        {isScanDetailLoading ? (
          <div className="p-8 text-center text-muted-foreground">Carregando detalhes...</div>
        ) : sortedFindings.length === 0 ? (
          <Card className="p-12 text-center flex flex-col items-center justify-center border-dashed">
            <Shield className="h-12 w-12 text-green-500 mb-4" />
            <h3 className="text-lg font-medium text-foreground">Tudo limpo!</h3>
            <p className="text-muted-foreground">Não foram encontradas vulnerabilidades no último scan.</p>
          </Card>
        ) : (
          <div className="space-y-4">
            {sortedFindings.map(finding => (
              <Card key={finding.id} className="overflow-hidden">
                <div className="flex flex-col md:flex-row">
                  <div className={`p-4 md:w-48 flex items-start gap-2 border-b md:border-b-0 md:border-r bg-muted/20`}>
                    <Badge className={getSeverityColor(finding.severity)}>
                      {finding.severity.toUpperCase()}
                    </Badge>
                  </div>
                  <div className="p-5 flex-1">
                    <div className="flex items-center gap-2 mb-2 text-muted-foreground text-sm uppercase font-semibold tracking-wider">
                      {getCategoryIcon(finding.category)}
                      <span>{finding.category}</span>
                    </div>
                    <h3 className="text-lg font-bold text-foreground mb-3">{finding.title}</h3>
                    
                    <div className="space-y-4 text-sm">
                      <div>
                        <strong className="text-foreground block mb-1">Descrição:</strong>
                        <p className="text-muted-foreground leading-relaxed">{finding.description}</p>
                      </div>
                      <div className="bg-primary/5 p-4 rounded-lg border border-primary/10">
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
    </AppLayout>
  );
}
