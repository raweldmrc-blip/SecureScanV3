import PDFDocument from "pdfkit";
import { format } from "date-fns";
import { ptBR } from "date-fns/locale";
import type { Finding } from "@workspace/db";

interface ScanData {
  id: number;
  domain: string;
  score: number | null;
  sslScore: number | null;
  headersScore: number | null;
  exposureScore: number | null;
  techScore: number | null;
  completedAt: Date | null;
  findings: Finding[];
}

const COLORS = {
  primary:    "#6B48FF",
  dark:       "#0F172A",
  muted:      "#64748B",
  border:     "#E2E8F0",
  bg:         "#F8F9FC",
  critical:   "#E24B4A",
  high:       "#F97316",
  medium:     "#EAB308",
  low:        "#22C55E",
  info:       "#3B82F6",
  good:       "#10B981",
};

function scoreColor(score: number | null): string {
  if (score == null) return COLORS.muted;
  if (score < 40) return COLORS.critical;
  if (score < 60) return COLORS.high;
  if (score < 75) return COLORS.medium;
  if (score < 90) return COLORS.low;
  return COLORS.good;
}

function scoreLabel(score: number | null): string {
  if (score == null) return "Sem dados";
  if (score < 40) return "Crítico";
  if (score < 60) return "Baixo";
  if (score < 75) return "Moderado";
  if (score < 90) return "Bom";
  return "Excelente";
}

function severityLabel(s: string): string {
  const map: Record<string, string> = { critical: "CRÍTICO", high: "ALTO", medium: "MÉDIO", low: "BAIXO", info: "INFO" };
  return map[s] ?? s.toUpperCase();
}

function severityColor(s: string): string {
  const map: Record<string, string> = {
    critical: COLORS.critical, high: COLORS.high, medium: COLORS.medium, low: COLORS.low, info: COLORS.info,
  };
  return map[s] ?? COLORS.muted;
}

function hexToRgb(hex: string): [number, number, number] {
  const r = parseInt(hex.slice(1, 3), 16);
  const g = parseInt(hex.slice(3, 5), 16);
  const b = parseInt(hex.slice(5, 7), 16);
  return [r, g, b];
}

export async function generateScanReport(scan: ScanData): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 50, size: "A4", bufferPages: true });
    const chunks: Buffer[] = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    const W = doc.page.width;
    const MARGIN = 50;
    const CONTENT_W = W - MARGIN * 2;

    // ─── HEADER BAND ──────────────────────────────────────────────────────────
    doc.rect(0, 0, W, 90).fill(COLORS.primary);
    doc.fillColor("#FFFFFF").fontSize(22).font("Helvetica-Bold")
      .text("SecureScan", MARGIN, 25);
    doc.fontSize(11).font("Helvetica")
      .text("Relatório de Segurança", MARGIN, 52);

    const dateStr = scan.completedAt
      ? format(scan.completedAt, "dd 'de' MMMM 'de' yyyy", { locale: ptBR })
      : format(new Date(), "dd 'de' MMMM 'de' yyyy", { locale: ptBR });
    doc.fontSize(10).text(dateStr, W - MARGIN - 150, 52, { width: 150, align: "right" });

    // ─── DOMAIN & SCORE ───────────────────────────────────────────────────────
    doc.fillColor(COLORS.dark).fontSize(18).font("Helvetica-Bold")
      .text(scan.domain, MARGIN, 115);
    doc.fontSize(10).font("Helvetica").fillColor(COLORS.muted)
      .text(`Scan #${scan.id}  •  ${scan.completedAt ? format(scan.completedAt, "HH:mm") : "—"}`, MARGIN, 140);

    // Score circle
    const cx = W - MARGIN - 55;
    const cy = 132;
    const r = 42;
    const col = scoreColor(scan.score);
    const [cr, cg, cb] = hexToRgb(col);
    doc.circle(cx, cy, r).fill(`rgba(${cr},${cg},${cb},0.12)`);
    doc.circle(cx, cy, r).stroke(col).lineWidth(3);
    doc.fillColor(col).fontSize(28).font("Helvetica-Bold")
      .text(String(scan.score ?? "–"), cx - 22, cy - 20, { width: 44, align: "center" });
    doc.fillColor(col).fontSize(9).font("Helvetica")
      .text(scoreLabel(scan.score), cx - 30, cy + 12, { width: 60, align: "center" });

    // ─── DIVIDER ──────────────────────────────────────────────────────────────
    doc.moveTo(MARGIN, 185).lineTo(W - MARGIN, 185).strokeColor(COLORS.border).lineWidth(1).stroke();

    // ─── CATEGORY SCORES ──────────────────────────────────────────────────────
    doc.fillColor(COLORS.muted).fontSize(9).font("Helvetica-Bold")
      .text("DESEMPENHO POR CATEGORIA", MARGIN, 200);

    const cats = [
      { label: "SSL / TLS", score: scan.sslScore, weight: "35%" },
      { label: "HTTP Headers", score: scan.headersScore, weight: "30%" },
      { label: "Exposição", score: scan.exposureScore, weight: "20%" },
      { label: "Tecnologia", score: scan.techScore, weight: "15%" },
    ];

    const catW = (CONTENT_W - 18) / 4;
    cats.forEach((cat, i) => {
      const x = MARGIN + i * (catW + 6);
      const y = 218;
      doc.rect(x, y, catW, 64).fill(COLORS.bg);
      doc.fillColor(COLORS.muted).fontSize(8).font("Helvetica")
        .text(cat.label, x + 8, y + 8, { width: catW - 16 });
      doc.fillColor(scoreColor(cat.score)).fontSize(22).font("Helvetica-Bold")
        .text(String(cat.score ?? "–"), x + 8, y + 24, { width: catW - 16 });
      doc.fillColor(COLORS.muted).fontSize(7).font("Helvetica")
        .text(`peso ${cat.weight}`, x + 8, y + 48, { width: catW - 16 });
    });

    // ─── FINDINGS SUMMARY ────────────────────────────────────────────────────
    const sortedFindings = [...scan.findings].sort((a, b) => {
      const order: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      return (order[a.severity] ?? 5) - (order[b.severity] ?? 5);
    });

    const countBySeverity = (sev: string) => sortedFindings.filter((f) => f.severity === sev).length;

    doc.fillColor(COLORS.muted).fontSize(9).font("Helvetica-Bold")
      .text("RESUMO DAS VULNERABILIDADES", MARGIN, 298);

    const badges = [
      { label: "CRÍTICO", count: countBySeverity("critical"), color: COLORS.critical },
      { label: "ALTO",    count: countBySeverity("high"),     color: COLORS.high },
      { label: "MÉDIO",   count: countBySeverity("medium"),   color: COLORS.medium },
      { label: "BAIXO",   count: countBySeverity("low"),      color: COLORS.low },
      { label: "INFO",    count: countBySeverity("info"),      color: COLORS.info },
    ];

    let bx = MARGIN;
    badges.forEach(({ label, count, color }) => {
      const w = 72;
      doc.rect(bx, 316, w, 36).fill(color);
      doc.fillColor("#FFFFFF").fontSize(16).font("Helvetica-Bold")
        .text(String(count), bx, 320, { width: w, align: "center" });
      doc.fillColor("#FFFFFF").fontSize(7).font("Helvetica")
        .text(label, bx, 334, { width: w, align: "center" });
      bx += w + 5;
    });

    // ─── FINDINGS DETAIL ─────────────────────────────────────────────────────
    doc.moveTo(MARGIN, 368).lineTo(W - MARGIN, 368).strokeColor(COLORS.border).lineWidth(1).stroke();
    doc.fillColor(COLORS.dark).fontSize(13).font("Helvetica-Bold")
      .text("Vulnerabilidades Detalhadas", MARGIN, 380);

    let y = 406;

    const ensureSpace = (needed: number) => {
      if (y + needed > doc.page.height - MARGIN) {
        doc.addPage();
        y = MARGIN;
      }
    };

    sortedFindings.forEach((finding, idx) => {
      // estimate height: title ~16 + description lines + impact lines + recommendation lines + evidence + padding
      ensureSpace(120);

      // Finding card background
      doc.rect(MARGIN, y, CONTENT_W, 12).fill(severityColor(finding.severity));
      doc.fillColor("#FFFFFF").fontSize(7).font("Helvetica-Bold")
        .text(`${severityLabel(finding.severity)}  ·  ${finding.category.toUpperCase()}`, MARGIN + 8, y + 3);

      y += 12;
      doc.rect(MARGIN, y, CONTENT_W, 8).fill(COLORS.bg);
      y += 8;

      // Title
      doc.fillColor(COLORS.dark).fontSize(11).font("Helvetica-Bold")
        .text(finding.title, MARGIN + 8, y);
      doc.fontSize(11);
      y += doc.heightOfString(finding.title, { width: CONTENT_W - 16 }) + 6;

      // Description
      ensureSpace(40);
      doc.fillColor(COLORS.muted).fontSize(8).font("Helvetica-Bold").text("O PROBLEMA:", MARGIN + 8, y);
      y += 11;
      doc.fillColor(COLORS.dark).fontSize(9).font("Helvetica")
        .text(finding.description, MARGIN + 8, y, { width: CONTENT_W - 16 });
      doc.fontSize(9);
      y += doc.heightOfString(finding.description, { width: CONTENT_W - 16 }) + 6;

      // Impact
      if (finding.impact) {
        ensureSpace(40);
        doc.fillColor(COLORS.critical).fontSize(8).font("Helvetica-Bold").text("IMPACTO POTENCIAL:", MARGIN + 8, y);
        y += 11;
        doc.fillColor(COLORS.dark).fontSize(9).font("Helvetica")
          .text(finding.impact, MARGIN + 8, y, { width: CONTENT_W - 16 });
        doc.fontSize(9);
        y += doc.heightOfString(finding.impact, { width: CONTENT_W - 16 }) + 6;
      }

      // Recommendation
      ensureSpace(40);
      doc.rect(MARGIN + 4, y, CONTENT_W - 8, 9).fill(`rgba(107,72,255,0.08)`);
      doc.fillColor(COLORS.primary).fontSize(8).font("Helvetica-Bold")
        .text("COMO CORRIGIR:", MARGIN + 12, y + 1);
      y += 9;
      doc.fillColor(COLORS.dark).fontSize(9).font("Helvetica")
        .text(finding.recommendation, MARGIN + 12, y, { width: CONTENT_W - 20 });
      doc.fontSize(9);
      y += doc.heightOfString(finding.recommendation, { width: CONTENT_W - 20 }) + 4;

      // Evidence
      if (finding.evidence) {
        ensureSpace(30);
        doc.fillColor(COLORS.muted).fontSize(8).font("Helvetica-BoldOblique").text("Evidência:", MARGIN + 8, y);
        y += 11;
        doc.rect(MARGIN + 8, y, CONTENT_W - 16, 1).fill(COLORS.border);
        y += 3;
        doc.fillColor(COLORS.muted).fontSize(8).font("Courier")
          .text(finding.evidence, MARGIN + 8, y, { width: CONTENT_W - 16 });
        doc.fontSize(8);
        y += doc.heightOfString(finding.evidence, { width: CONTENT_W - 16 }) + 4;
      }

      y += 14; // gap between findings

      if (idx < sortedFindings.length - 1) {
        ensureSpace(4);
        doc.moveTo(MARGIN, y - 8).lineTo(W - MARGIN, y - 8)
          .strokeColor(COLORS.border).lineWidth(0.5).stroke();
      }
    });

    // ─── FOOTER on each page ─────────────────────────────────────────────────
    const totalPages = doc.bufferedPageRange().count;
    for (let i = 0; i < totalPages; i++) {
      doc.switchToPage(i);
      doc.fillColor(COLORS.muted).fontSize(8).font("Helvetica")
        .text(
          `SecureScan  ·  Relatório confidencial  ·  Página ${i + 1} de ${totalPages}`,
          MARGIN, doc.page.height - 30, { width: CONTENT_W, align: "center" }
        );
    }

    doc.end();
  });
}
