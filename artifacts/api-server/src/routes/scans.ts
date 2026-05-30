import { Router } from "express";
import { db } from "@workspace/db";
import { scansTable, findingsTable, sitesTable } from "@workspace/db";
import { eq, and } from "drizzle-orm";
import { requireAuth, type AuthenticatedRequest } from "../middlewares/requireAuth";
import { generateScanReport } from "../lib/pdfReport";
import { format } from "date-fns";

const router = Router();

// GET /api/scans/:scanId/report — PDF download (must come before /:scanId)
router.get("/scans/:scanId/report", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const scanId = parseInt(req.params.scanId as string);
  if (isNaN(scanId)) { res.status(400).json({ error: "Invalid scan ID" }); return; }

  try {
    const [scan] = await db.select().from(scansTable).where(eq(scansTable.id, scanId));
    if (!scan) { res.status(404).json({ error: "Scan not found" }); return; }

    const [site] = await db.select().from(sitesTable).where(
      and(eq(sitesTable.id, scan.siteId), eq(sitesTable.userId, userId))
    );
    if (!site) { res.status(404).json({ error: "Scan not found" }); return; }

    if (scan.status !== "completed") {
      res.status(400).json({ error: "Scan not completed yet" }); return;
    }

    const findings = await db.select().from(findingsTable).where(eq(findingsTable.scanId, scanId));

    const pdfBuffer = await generateScanReport({
      id: scan.id,
      domain: site.domain,
      score: scan.score,
      sslScore: scan.sslScore,
      headersScore: scan.headersScore,
      exposureScore: scan.exposureScore,
      techScore: scan.techScore,
      completedAt: scan.completedAt,
      findings,
    });

    const dateStr = scan.completedAt ? format(scan.completedAt, "yyyy-MM-dd") : format(new Date(), "yyyy-MM-dd");
    const filename = `securescan-${site.domain.replace(/\./g, "-")}-${dateStr}.pdf`;

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("Content-Length", pdfBuffer.length);
    res.send(pdfBuffer);
  } catch (err) {
    req.log.error({ err }, "Failed to generate PDF report");
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/scans/:scanId
router.get("/scans/:scanId", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const scanId = parseInt(req.params.scanId as string);
  if (isNaN(scanId)) { res.status(400).json({ error: "Invalid scan ID" }); return; }

  try {
    const [scan] = await db.select().from(scansTable).where(eq(scansTable.id, scanId));
    if (!scan) { res.status(404).json({ error: "Scan not found" }); return; }

    const [site] = await db.select().from(sitesTable).where(
      and(eq(sitesTable.id, scan.siteId), eq(sitesTable.userId, userId))
    );
    if (!site) { res.status(404).json({ error: "Scan not found" }); return; }

    const findings = await db.select().from(findingsTable).where(eq(findingsTable.scanId, scanId));
    res.json({ ...scan, findings });
  } catch (err) {
    req.log.error({ err }, "Failed to get scan");
    res.status(500).json({ error: "Internal server error" });
  }
});

export default router;
