// Score thresholds: 0–39 Crítico · 40–59 Alto Risco · 60–79 Médio Risco · 80–94 Bom · 95–100 Excelente

export const getScoreColor = (score?: number | null) => {
  if (score == null) return "text-gray-400";
  if (score < 40) return "text-[#E24B4A]";
  if (score < 60) return "text-[#F97316]";
  if (score < 80) return "text-[#EAB308]";
  if (score < 95) return "text-[#22C55E]";
  return "text-[#10B981]";
};

export const getScoreBgColor = (score?: number | null) => {
  if (score == null) return "bg-gray-100 text-gray-400";
  if (score < 40) return "bg-[#E24B4A]/10 text-[#E24B4A]";
  if (score < 60) return "bg-[#F97316]/10 text-[#F97316]";
  if (score < 80) return "bg-[#EAB308]/10 text-[#EAB308]";
  if (score < 95) return "bg-[#22C55E]/10 text-[#22C55E]";
  return "bg-[#10B981]/10 text-[#10B981]";
};

export const getSeverityColor = (severity: string) => {
  switch (severity) {
    case "critical": return "bg-[#E24B4A] text-white";
    case "high":     return "bg-[#F97316] text-white";
    case "medium":   return "bg-[#EAB308] text-white";
    case "low":      return "bg-[#22C55E] text-white";
    case "info":     return "bg-blue-500 text-white";
    default:         return "bg-gray-500 text-white";
  }
};

export const getSeverityBorderColor = (severity: string) => {
  switch (severity) {
    case "critical": return "border-l-[#E24B4A]";
    case "high":     return "border-l-[#F97316]";
    case "medium":   return "border-l-[#EAB308]";
    case "low":      return "border-l-[#22C55E]";
    case "info":     return "border-l-blue-400";
    default:         return "border-l-gray-300";
  }
};

export const getScoreLabel = (score?: number | null): string => {
  if (score == null) return "Sem dados";
  if (score < 40) return "Crítico";
  if (score < 60) return "Alto Risco";
  if (score < 80) return "Médio Risco";
  if (score < 95) return "Bom";
  return "Excelente";
};

export const getScoreDescription = (score?: number | null): string => {
  if (score == null) return "Nenhuma análise concluída.";
  if (score < 40) return "Vulnerabilidades críticas detectadas. Ação imediata necessária.";
  if (score < 60) return "Riscos significativos de segurança que precisam ser corrigidos.";
  if (score < 80) return "Problemas de segurança moderados presentes. Recomenda-se correção.";
  if (score < 95) return "Configuração de segurança boa. Alguns pontos podem ser melhorados.";
  return "Excelente configuração de segurança! Mantenha o monitoramento contínuo.";
};

export const SEVERITY_ORDER: Record<string, number> = {
  critical: 0, high: 1, medium: 2, low: 3, info: 4,
};

export const SEVERITY_LABELS: Record<string, string> = {
  critical: "CRÍTICO", high: "ALTO", medium: "MÉDIO", low: "BAIXO", info: "INFO",
};

export const CATEGORY_LABELS: Record<string, string> = {
  ssl:         "SSL / TLS",
  headers:     "Headers HTTP",
  cookies:     "Cookies",
  exposure:    "Exposição",
  technology:  "Tecnologias",
  server:      "Config. Servidor",
  forms:       "Formulários",
  permissions: "Permissões",
  dns:         "DNS",
};
