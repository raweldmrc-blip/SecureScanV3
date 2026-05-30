import { Router } from "express";
import { db } from "@workspace/db";
import { scansTable, findingsTable, sitesTable } from "@workspace/db";
import { eq, and } from "drizzle-orm";
import { requireAuth, type AuthenticatedRequest } from "../middlewares/requireAuth";

const router = Router();

// GET /api/scans/:scanId
router.get("/scans/:scanId", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const scanId = parseInt(req.params.scanId as string);

  if (isNaN(scanId)) {
    res.status(400).json({ error: "Invalid scan ID" });
    return;
  }

  try {
    const [scan] = await db.select().from(scansTable).where(eq(scansTable.id, scanId));
    if (!scan) {
      res.status(404).json({ error: "Scan not found" });
      return;
    }

    // Verify ownership via site
    const [site] = await db.select().from(sitesTable).where(
      and(eq(sitesTable.id, scan.siteId), eq(sitesTable.userId, userId))
    );
    if (!site) {
      res.status(404).json({ error: "Scan not found" });
      return;
    }

    const findings = await db.select().from(findingsTable).where(eq(findingsTable.scanId, scanId));

    res.json({ ...scan, findings });
  } catch (err) {
    req.log.error({ err }, "Failed to get scan");
    res.status(500).json({ error: "Internal server error" });
  }
});

export default router;
