export const getScoreColor = (score?: number | null) => {
  if (score == null) return "text-gray-400";
  if (score < 40) return "text-[#E24B4A]";
  if (score < 60) return "text-[#F97316]";
  if (score < 75) return "text-[#EAB308]";
  if (score < 90) return "text-[#22C55E]";
  return "text-[#10B981]";
};

export const getScoreBgColor = (score?: number | null) => {
  if (score == null) return "bg-gray-100 text-gray-400";
  if (score < 40) return "bg-[#E24B4A]/10 text-[#E24B4A]";
  if (score < 60) return "bg-[#F97316]/10 text-[#F97316]";
  if (score < 75) return "bg-[#EAB308]/10 text-[#EAB308]";
  if (score < 90) return "bg-[#22C55E]/10 text-[#22C55E]";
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

export const getScoreLabel = (score?: number | null): string => {
  if (score == null) return "Sem dados";
  if (score < 40) return "Crítico";
  if (score < 60) return "Baixo";
  if (score < 75) return "Moderado";
  if (score < 90) return "Bom";
  return "Excelente";
};
