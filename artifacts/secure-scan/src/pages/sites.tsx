import { useState } from "react";
import { Link } from "wouter";
import AppLayout from "@/components/layout/AppLayout";
import { Shield, Plus, MoreVertical, Trash2, ExternalLink, RefreshCw, Loader2, Clock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { useQueryClient } from "@tanstack/react-query";
import {
  useListSites, getListSitesQueryKey,
  useCreateSite,
  useDeleteSite,
  useTriggerScan,
  useListSiteScans, getListSiteScansQueryKey,
} from "@workspace/api-client-react";
import { getScoreBgColor, getScoreColor, getScoreLabel } from "@/lib/score-utils";
import { format } from "date-fns";
import { ptBR } from "date-fns/locale";

function SiteCard({
  site,
  onDelete,
  onTriggerScan,
  isTriggerPending,
}: {
  site: { id: number; domain: string; label?: string | null; latestScore?: number | null; lastScannedAt?: string | null; autoScanEnabled: boolean; scanIntervalHours: number; createdAt: string };
  onDelete: (id: number) => void;
  onTriggerScan: (id: number) => void;
  isTriggerPending: boolean;
}) {
  const { data: scans } = useListSiteScans(site.id, {
    query: {
      queryKey: getListSiteScansQueryKey(site.id),
      refetchInterval: (query) => {
        const data = query.state.data as Array<{ status: string }> | undefined;
        return data?.some((s) => s.status === "pending" || s.status === "running") ? 3000 : false;
      },
    },
  });

  const latestStatus = scans?.[0]?.status;
  const isRunning = latestStatus === "pending" || latestStatus === "running";

  return (
    <Card className={`p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4 transition-all ${isRunning ? "border-blue-200 bg-blue-50/30" : ""}`}>
      <div className="flex items-center gap-4">
        <div className={`w-14 h-14 rounded-xl flex flex-col items-center justify-center shrink-0 ${isRunning ? "bg-blue-100" : getScoreBgColor(site.latestScore)}`}>
          {isRunning ? (
            <Loader2 className="h-6 w-6 text-blue-500 animate-spin" />
          ) : (
            <>
              <span className="text-xl font-bold leading-none">{site.latestScore ?? "–"}</span>
              {site.latestScore != null && (
                <span className="text-[9px] font-medium uppercase mt-0.5 opacity-70">
                  {getScoreLabel(site.latestScore)}
                </span>
              )}
            </>
          )}
        </div>
        <div>
          <Link href={`/sites/${site.id}`} className="font-semibold text-base hover:text-primary transition-colors">
            {site.domain}
          </Link>
          <div className="flex flex-wrap items-center gap-2 mt-1 text-sm text-muted-foreground">
            {site.label && (
              <span className="bg-muted px-2 py-0.5 rounded-md text-xs font-medium">{site.label}</span>
            )}
            {isRunning ? (
              <span className="text-blue-600 text-xs font-medium animate-pulse">Analisando...</span>
            ) : (
              <span>
                Último scan: {site.lastScannedAt
                  ? format(new Date(site.lastScannedAt), "dd/MM/yyyy HH:mm", { locale: ptBR })
                  : "Nunca"}
              </span>
            )}
          </div>
        </div>
      </div>

      <div className="flex items-center gap-2 self-end sm:self-auto">
        <Button
          variant="outline"
          size="sm"
          onClick={() => onTriggerScan(site.id)}
          disabled={isTriggerPending || isRunning}
        >
          {isRunning ? (
            <Loader2 className="h-4 w-4 mr-2 animate-spin" />
          ) : (
            <RefreshCw className="h-4 w-4 mr-2" />
          )}
          {isRunning ? "Analisando" : "Analisar"}
        </Button>
        <Link href={`/sites/${site.id}`}>
          <Button variant="secondary" size="sm">Detalhes</Button>
        </Link>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon">
              <MoreVertical className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem asChild>
              <a
                href={`https://${site.domain}`}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center cursor-pointer"
              >
                <ExternalLink className="h-4 w-4 mr-2" />
                Visitar site
              </a>
            </DropdownMenuItem>
            <DropdownMenuItem
              className="text-destructive focus:bg-destructive/10 cursor-pointer"
              onClick={() => onDelete(site.id)}
            >
              <Trash2 className="h-4 w-4 mr-2" />
              Remover
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </Card>
  );
}

export default function SitesPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [domain, setDomain] = useState("");
  const [label, setLabel] = useState("");

  const { data: sites, isLoading } = useListSites({ query: { queryKey: getListSitesQueryKey() } });
  const createSite = useCreateSite();
  const deleteSite = useDeleteSite();
  const triggerScan = useTriggerScan();

  const handleAddSite = (e: React.FormEvent) => {
    e.preventDefault();
    if (!domain) return;
    createSite.mutate(
      { data: { domain, label: label || undefined } },
      {
        onSuccess: () => {
          queryClient.invalidateQueries({ queryKey: getListSitesQueryKey() });
          setIsAddModalOpen(false);
          setDomain("");
          setLabel("");
          toast({ title: "Site adicionado", description: "O site foi adicionado com sucesso." });
        },
        onError: () => {
          toast({ variant: "destructive", title: "Erro", description: "Não foi possível adicionar o site." });
        },
      }
    );
  };

  const handleDelete = (id: number) => {
    if (!confirm("Tem certeza que deseja remover este site? Todos os históricos serão perdidos.")) return;
    deleteSite.mutate(
      { siteId: id },
      {
        onSuccess: () => {
          queryClient.invalidateQueries({ queryKey: getListSitesQueryKey() });
          toast({ title: "Site removido" });
        },
      }
    );
  };

  const handleTriggerScan = (id: number) => {
    triggerScan.mutate(
      { siteId: id },
      {
        onSuccess: () => {
          queryClient.invalidateQueries({ queryKey: getListSiteScansQueryKey(id) });
          queryClient.invalidateQueries({ queryKey: getListSitesQueryKey() });
          toast({ title: "Scan iniciado", description: "Os resultados aparecerão em breve." });
        },
      }
    );
  };

  return (
    <AppLayout>
      <div className="flex flex-col gap-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Sites</h1>
            <p className="text-muted-foreground">Gerencie os domínios monitorados.</p>
          </div>
          <Button onClick={() => setIsAddModalOpen(true)}>
            <Plus className="h-4 w-4 mr-2" />
            Adicionar Site
          </Button>
        </div>

        <div className="grid gap-4">
          {isLoading ? (
            <div className="space-y-4">
              {[...Array(3)].map((_, i) => (
                <Card key={i} className="p-4 flex items-center gap-4 h-[82px]">
                  <div className="w-14 h-14 rounded-xl bg-muted animate-pulse" />
                  <div className="space-y-2 flex-1">
                    <div className="h-4 w-48 rounded bg-muted animate-pulse" />
                    <div className="h-3 w-32 rounded bg-muted animate-pulse" />
                  </div>
                </Card>
              ))}
            </div>
          ) : sites?.length === 0 ? (
            <Card className="p-16 flex flex-col items-center justify-center text-center border-dashed">
              <Shield className="h-14 w-14 text-muted-foreground/30 mb-4" />
              <h3 className="text-lg font-semibold mb-1">Nenhum site monitorado</h3>
              <p className="text-muted-foreground text-sm mb-6 max-w-xs">
                Adicione seu primeiro domínio para começar a análise de segurança.
              </p>
              <Button onClick={() => setIsAddModalOpen(true)}>
                <Plus className="h-4 w-4 mr-2" />
                Adicionar Site
              </Button>
            </Card>
          ) : (
            sites?.map((site) => (
              <SiteCard
                key={site.id}
                site={site}
                onDelete={handleDelete}
                onTriggerScan={handleTriggerScan}
                isTriggerPending={triggerScan.isPending}
              />
            ))
          )}
        </div>
      </div>

      <Dialog open={isAddModalOpen} onOpenChange={setIsAddModalOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Adicionar novo site</DialogTitle>
          </DialogHeader>
          <form onSubmit={handleAddSite} className="space-y-4 py-4">
            <div className="space-y-2">
              <Label htmlFor="domain">Domínio</Label>
              <Input
                id="domain"
                placeholder="exemplo.com.br"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                required
              />
              <p className="text-xs text-muted-foreground">Informe apenas o domínio sem https://</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="label">Rótulo <span className="text-muted-foreground">(opcional)</span></Label>
              <Input
                id="label"
                placeholder="ex: Produção, Staging, E-commerce"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setIsAddModalOpen(false)}>Cancelar</Button>
              <Button type="submit" disabled={createSite.isPending || !domain}>
                {createSite.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : null}
                Adicionar
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </AppLayout>
  );
}
