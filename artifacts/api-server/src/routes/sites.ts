import { Router } from "express";
import { db } from "@workspace/db";
import { sitesTable, scansTable, findingsTable } from "@workspace/db";
import { eq, and, desc, count, sql } from "drizzle-orm";
import { requireAuth, type AuthenticatedRequest } from "../middlewares/requireAuth";
import { runScan } from "../lib/scanEngine";

const router = Router();

// GET /api/sites
router.get("/sites", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  try {
    const sites = await db
      .select()
      .from(sitesTable)
      .where(eq(sitesTable.userId, userId))
      .orderBy(desc(sitesTable.createdAt));
    res.json(sites);
  } catch (err) {
    req.log.error({ err }, "Failed to list sites");
    res.status(500).json({ error: "Internal server error" });
  }
});

// POST /api/sites
router.post("/sites", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const { domain, label } = req.body as { domain?: string; label?: string };

  if (!domain || typeof domain !== "string" || !domain.trim()) {
    res.status(400).json({ error: "Domain is required" });
    return;
  }

  let cleanDomain = domain.trim().toLowerCase();
  cleanDomain = cleanDomain.replace(/^https?:\/\//i, "").replace(/\/.*$/, "");

  try {
    const [site] = await db.insert(sitesTable).values({
      userId,
      domain: cleanDomain,
      label: label?.trim() || null,
    }).returning();
    res.status(201).json(site);
  } catch (err: any) {
    req.log.error({ err }, "Failed to create site");
    if (err?.code === "23505") {
      res.status(400).json({ error: "Domain already exists" });
      return;
    }
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/sites/:siteId
router.get("/sites/:siteId", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const siteId = parseInt(req.params.siteId as string);

  if (isNaN(siteId)) {
    res.status(400).json({ error: "Invalid site ID" });
    return;
  }

  try {
    const [site] = await db.select().from(sitesTable).where(
      and(eq(sitesTable.id, siteId), eq(sitesTable.userId, userId))
    );
    if (!site) {
      res.status(404).json({ error: "Site not found" });
      return;
    }
    res.json(site);
  } catch (err) {
    req.log.error({ err }, "Failed to get site");
    res.status(500).json({ error: "Internal server error" });
  }
});

// PATCH /api/sites/:siteId
router.patch("/sites/:siteId", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const siteId = parseInt(req.params.siteId as string);
  if (isNaN(siteId)) { res.status(400).json({ error: "Invalid site ID" }); return; }

  const { label, autoScanEnabled, scanIntervalHours } = req.body as {
    label?: string; autoScanEnabled?: boolean; scanIntervalHours?: number;
  };

  const VALID_INTERVALS = [6, 12, 24, 48, 168];

  try {
    const updates: Record<string, unknown> = {};
    if (label !== undefined) updates.label = label.trim() || null;
    if (autoScanEnabled !== undefined) updates.autoScanEnabled = Boolean(autoScanEnabled);
    if (scanIntervalHours !== undefined) {
      if (!VALID_INTERVALS.includes(scanIntervalHours)) {
        res.status(400).json({ error: `scanIntervalHours must be one of: ${VALID_INTERVALS.join(", ")}` });
        return;
      }
      updates.scanIntervalHours = scanIntervalHours;
    }

    const [updated] = await db
      .update(sitesTable)
      .set(updates)
      .where(and(eq(sitesTable.id, siteId), eq(sitesTable.userId, userId)))
      .returning();

    if (!updated) { res.status(404).json({ error: "Site not found" }); return; }
    res.json(updated);
  } catch (err) {
    req.log.error({ err }, "Failed to update site");
    res.status(500).json({ error: "Internal server error" });
  }
});

// DELETE /api/sites/:siteId
router.delete("/sites/:siteId", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const siteId = parseInt(req.params.siteId as string);

  if (isNaN(siteId)) {
    res.status(400).json({ error: "Invalid site ID" });
    return;
  }

  try {
    const deleted = await db.delete(sitesTable).where(
      and(eq(sitesTable.id, siteId), eq(sitesTable.userId, userId))
    ).returning();
    if (!deleted.length) {
      res.status(404).json({ error: "Site not found" });
      return;
    }
    res.status(204).send();
  } catch (err) {
    req.log.error({ err }, "Failed to delete site");
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/sites/:siteId/scans
router.get("/sites/:siteId/scans", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const siteId = parseInt(req.params.siteId as string);

  if (isNaN(siteId)) {
    res.status(400).json({ error: "Invalid site ID" });
    return;
  }

  try {
    const [site] = await db.select().from(sitesTable).where(
      and(eq(sitesTable.id, siteId), eq(sitesTable.userId, userId))
    );
    if (!site) {
      res.status(404).json({ error: "Site not found" });
      return;
    }

    const scans = await db.select().from(scansTable)
      .where(eq(scansTable.siteId, siteId))
      .orderBy(desc(scansTable.createdAt))
      .limit(20);
    res.json(scans);
  } catch (err) {
    req.log.error({ err }, "Failed to list scans");
    res.status(500).json({ error: "Internal server error" });
  }
});

// POST /api/sites/:siteId/scans/trigger
router.post("/sites/:siteId/scans/trigger", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;
  const siteId = parseInt(req.params.siteId as string);

  if (isNaN(siteId)) {
    res.status(400).json({ error: "Invalid site ID" });
    return;
  }

  try {
    const [site] = await db.select().from(sitesTable).where(
      and(eq(sitesTable.id, siteId), eq(sitesTable.userId, userId))
    );
    if (!site) {
      res.status(404).json({ error: "Site not found" });
      return;
    }

    const mode = (req.body as { mode?: string } | undefined)?.mode === "deep" ? "deep" : "standard";

    const [scan] = await db.insert(scansTable).values({
      siteId,
      status: "pending",
      scanMode: mode,
    }).returning();

    // Run scan asynchronously (fire-and-forget)
    runScan(scan.id, siteId, site.domain, mode).catch((err) => {
      req.log.error({ err, scanId: scan.id }, "Background scan failed");
    });

    res.status(202).json(scan);
  } catch (err) {
    req.log.error({ err }, "Failed to trigger scan");
    res.status(500).json({ error: "Internal server error" });
  }
});

export default router;
