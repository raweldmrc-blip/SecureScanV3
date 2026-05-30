import { logger } from "./logger";
import type { Finding } from "@workspace/db";

interface ScanSummary {
  domain: string;
  score: number | null;
  completedAt: Date | null;
  findings: Finding[];
  scanId: number;
  siteId: number;
}

function severityLabel(s: string) {
  return ({ critical: "Crítico", high: "Alto", medium: "Médio", low: "Baixo", info: "Info" })[s] ?? s;
}

function severityBg(s: string) {
  return ({ critical: "#E24B4A", high: "#F97316", medium: "#EAB308", low: "#22C55E", info: "#3B82F6" })[s] ?? "#94A3B8";
}

function scoreColor(score: number | null) {
  if (score == null) return "#94A3B8";
  if (score < 40) return "#E24B4A";
  if (score < 60) return "#F97316";
  if (score < 75) return "#EAB308";
  if (score < 90) return "#22C55E";
  return "#10B981";
}

function scoreLabel(score: number | null) {
  if (score == null) return "Sem dados";
  if (score < 40) return "Crítico";
  if (score < 60) return "Baixo";
  if (score < 75) return "Moderado";
  if (score < 90) return "Bom";
  return "Excelente";
}

function buildHtml(scan: ScanSummary, dashboardUrl: string): string {
  const topFindings = [...scan.findings]
    .filter((f) => f.severity !== "info")
    .sort((a, b) => {
      const o: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
      return (o[a.severity] ?? 4) - (o[b.severity] ?? 4);
    })
    .slice(0, 5);

  const criticalCount = scan.findings.filter((f) => f.severity === "critical").length;
  const highCount     = scan.findings.filter((f) => f.severity === "high").length;
  const mediumCount   = scan.findings.filter((f) => f.severity === "medium").length;

  const badgesHtml = [
    { label: "Crítico", count: criticalCount, bg: "#E24B4A" },
    { label: "Alto",    count: highCount,     bg: "#F97316" },
    { label: "Médio",   count: mediumCount,   bg: "#EAB308" },
  ]
    .map(
      ({ label, count, bg }) =>
        `<span style="background:${bg};color:#fff;border-radius:4px;padding:3px 10px;font-size:12px;font-weight:700;margin-right:6px;">${count} ${label}</span>`
    )
    .join("");

  const findingsHtml = topFindings
    .map(
      (f) => `
      <tr>
        <td style="padding:10px 14px;border-bottom:1px solid #f1f5f9;">
          <span style="background:${severityBg(f.severity)};color:#fff;border-radius:3px;padding:1px 7px;font-size:11px;font-weight:700;">${severityLabel(f.severity).toUpperCase()}</span>
        </td>
        <td style="padding:10px 14px;border-bottom:1px solid #f1f5f9;font-size:13px;color:#0F172A;font-weight:600;">${f.title}</td>
        <td style="padding:10px 14px;border-bottom:1px solid #f1f5f9;font-size:12px;color:#64748B;">${f.description.slice(0, 120)}${f.description.length > 120 ? "…" : ""}</td>
      </tr>`
    )
    .join("");

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;font-family:'Segoe UI',Arial,sans-serif;background:#F8F9FC;">
  <div style="max-width:600px;margin:32px auto;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.08);">

    <!-- Header -->
    <div style="background:#6B48FF;padding:28px 32px;">
      <div style="font-size:20px;font-weight:800;color:#fff;">🔒 SecureScan</div>
      <div style="font-size:13px;color:rgba(255,255,255,0.8);margin-top:4px;">Relatório de análise de segurança</div>
    </div>

    <!-- Score Banner -->
    <div style="background:#f8f9fc;padding:24px 32px;display:flex;align-items:center;gap:24px;border-bottom:1px solid #E2E8F0;">
      <div style="text-align:center;">
        <div style="font-size:42px;font-weight:900;color:${scoreColor(scan.score)};line-height:1;">${scan.score ?? "–"}</div>
        <div style="font-size:11px;font-weight:700;color:${scoreColor(scan.score)};text-transform:uppercase;">${scoreLabel(scan.score)}</div>
      </div>
      <div>
        <div style="font-size:18px;font-weight:700;color:#0F172A;">${scan.domain}</div>
        <div style="font-size:12px;color:#64748B;margin-top:4px;">Análise concluída em ${scan.completedAt ? scan.completedAt.toLocaleDateString("pt-BR", { day: "2-digit", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "agora"}</div>
        <div style="margin-top:10px;">${badgesHtml}</div>
      </div>
    </div>

    <!-- Findings Table -->
    ${
      topFindings.length > 0
        ? `<div style="padding:24px 32px 0;">
        <div style="font-size:14px;font-weight:700;color:#0F172A;margin-bottom:12px;">Principais Vulnerabilidades</div>
        <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;border:1px solid #E2E8F0;border-radius:8px;overflow:hidden;">
          <thead>
            <tr style="background:#F8F9FC;">
              <th style="padding:8px 14px;text-align:left;font-size:11px;font-weight:700;color:#64748B;border-bottom:1px solid #E2E8F0;">SEVERIDADE</th>
              <th style="padding:8px 14px;text-align:left;font-size:11px;font-weight:700;color:#64748B;border-bottom:1px solid #E2E8F0;">PROBLEMA</th>
              <th style="padding:8px 14px;text-align:left;font-size:11px;font-weight:700;color:#64748B;border-bottom:1px solid #E2E8F0;">DESCRIÇÃO</th>
            </tr>
          </thead>
          <tbody>${findingsHtml}</tbody>
        </table>
      </div>`
        : `<div style="padding:24px 32px;text-align:center;color:#10B981;font-size:16px;font-weight:700;">✅ Nenhuma vulnerabilidade crítica detectada!</div>`
    }

    <!-- CTA -->
    <div style="padding:28px 32px;text-align:center;">
      <a href="${dashboardUrl}" style="background:#6B48FF;color:#fff;text-decoration:none;padding:13px 32px;border-radius:8px;font-size:14px;font-weight:700;display:inline-block;">
        Ver relatório completo →
      </a>
    </div>

    <!-- Footer -->
    <div style="background:#F8F9FC;padding:16px 32px;border-top:1px solid #E2E8F0;text-align:center;">
      <div style="font-size:11px;color:#94A3B8;">SecureScan  ·  Este é um email automático de monitoramento de segurança.</div>
    </div>

  </div>
</body>
</html>`;
}

export async function sendScanCompletedEmail(
  toEmail: string,
  scan: ScanSummary
): Promise<void> {
  const apiKey = process.env["RESEND_API_KEY"];
  if (!apiKey) {
    logger.warn("RESEND_API_KEY not set — skipping email notification");
    return;
  }

  const from = process.env["EMAIL_FROM"] ?? "SecureScan <alerts@securescan.app>";
  const criticalCount = scan.findings.filter((f) => f.severity === "critical").length;
  const subject =
    criticalCount > 0
      ? `⚠️ ${criticalCount} vulnerabilidade${criticalCount > 1 ? "s críticas" : " crítica"} em ${scan.domain} — Score: ${scan.score ?? "N/A"}`
      : `✅ Análise concluída: ${scan.domain} — Score: ${scan.score ?? "N/A"}`;

  const replitDomain = process.env["REPLIT_DOMAINS"]?.split(",")[0];
  const dashboardUrl = replitDomain
    ? `https://${replitDomain}/sites/${scan.siteId}`
    : `http://localhost:80/sites/${scan.siteId}`;

  const html = buildHtml(scan, dashboardUrl);

  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ from, to: [toEmail], subject, html }),
    });

    if (!res.ok) {
      const body = await res.text();
      logger.error({ status: res.status, body }, "Failed to send email via Resend");
    } else {
      logger.info({ to: toEmail, domain: scan.domain }, "Scan completed email sent");
    }
  } catch (err) {
    logger.error({ err }, "Email send error");
  }
}
