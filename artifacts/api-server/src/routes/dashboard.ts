import { Router } from "express";
import { db } from "@workspace/db";
import { scansTable, findingsTable, sitesTable } from "@workspace/db";
import { eq, and, gte, desc, sql, count, isNotNull, inArray } from "drizzle-orm";
import { requireAuth, type AuthenticatedRequest } from "../middlewares/requireAuth";

const router = Router();

// GET /api/dashboard/summary
router.get("/dashboard/summary", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;

  try {
    const sites = await db.select().from(sitesTable).where(eq(sitesTable.userId, userId));
    const siteIds = sites.map((s) => s.id);

    if (siteIds.length === 0) {
      res.json({
        totalSites: 0,
        scansThisMonth: 0,
        openVulnerabilities: 0,
        criticalVulnerabilities: 0,
        averageScore: null,
      });
      return;
    }

    const monthStart = new Date();
    monthStart.setDate(1);
    monthStart.setHours(0, 0, 0, 0);

    const scansThisMonthResult = await db
      .select({ cnt: count() })
      .from(scansTable)
      .where(
        and(
          sql`${scansTable.siteId} = ANY(${sql.raw(`ARRAY[${siteIds.join(",")}]::int[]`)})`,
          gte(scansTable.createdAt, monthStart),
          eq(scansTable.status, "completed")
        )
      );

    const latestScanIds: number[] = [];
    for (const siteId of siteIds) {
      const [latest] = await db
        .select({ id: scansTable.id })
        .from(scansTable)
        .where(and(eq(scansTable.siteId, siteId), eq(scansTable.status, "completed")))
        .orderBy(desc(scansTable.createdAt))
        .limit(1);
      if (latest) latestScanIds.push(latest.id);
    }

    let openVulnerabilities = 0;
    let criticalVulnerabilities = 0;

    if (latestScanIds.length > 0) {
      const vulnsResult = await db
        .select({ severity: findingsTable.severity, cnt: count() })
        .from(findingsTable)
        .where(sql`${findingsTable.scanId} = ANY(${sql.raw(`ARRAY[${latestScanIds.join(",")}]::int[]`)})`)
        .groupBy(findingsTable.severity);

      for (const row of vulnsResult) {
        if (row.severity !== "info") {
          openVulnerabilities += Number(row.cnt);
          if (row.severity === "critical") criticalVulnerabilities += Number(row.cnt);
        }
      }
    }

    const sitesWithScore = sites.filter((s) => s.latestScore !== null);
    const averageScore = sitesWithScore.length > 0
      ? Math.round(sitesWithScore.reduce((sum, s) => sum + (s.latestScore ?? 0), 0) / sitesWithScore.length)
      : null;

    res.json({
      totalSites: sites.length,
      scansThisMonth: Number(scansThisMonthResult[0]?.cnt ?? 0),
      openVulnerabilities,
      criticalVulnerabilities,
      averageScore,
    });
  } catch (err) {
    req.log.error({ err }, "Failed to get dashboard summary");
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/dashboard/recent-scans
router.get("/dashboard/recent-scans", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;

  try {
    const sites = await db.select().from(sitesTable).where(eq(sitesTable.userId, userId));
    const siteIds = sites.map((s) => s.id);

    if (siteIds.length === 0) {
      res.json([]);
      return;
    }

    const recentScans = await db
      .select({
        scanId: scansTable.id,
        siteId: scansTable.siteId,
        score: scansTable.score,
        status: scansTable.status,
        scannedAt: scansTable.createdAt,
        domain: sitesTable.domain,
      })
      .from(scansTable)
      .innerJoin(sitesTable, eq(scansTable.siteId, sitesTable.id))
      .where(sql`${scansTable.siteId} = ANY(${sql.raw(`ARRAY[${siteIds.join(",")}]::int[]`)})`)
      .orderBy(desc(scansTable.createdAt))
      .limit(10);

    res.json(recentScans.map((r) => ({
      ...r,
      scannedAt: r.scannedAt?.toISOString(),
    })));
  } catch (err) {
    req.log.error({ err }, "Failed to get recent scans");
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/dashboard/score-trend
router.get("/dashboard/score-trend", requireAuth, async (req, res) => {
  const { userId } = req as AuthenticatedRequest;

  try {
    const sites = await db.select({ id: sitesTable.id }).from(sitesTable).where(eq(sitesTable.userId, userId));
    const siteIds = sites.map((s) => s.id);

    if (siteIds.length === 0) {
      res.json([]);
      return;
    }

    const thirtyDaysAgo = new Date();
    thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);

    const trend = await db
      .select({
        date: sql<string>`DATE(${scansTable.completedAt})::text`,
        averageScore: sql<number>`ROUND(AVG(${scansTable.score}))::int`,
      })
      .from(scansTable)
      .where(
        and(
          inArray(scansTable.siteId, siteIds),
          eq(scansTable.status, "completed"),
          isNotNull(scansTable.score),
          isNotNull(scansTable.completedAt),
          gte(scansTable.completedAt, thirtyDaysAgo)
        )
      )
      .groupBy(sql`DATE(${scansTable.completedAt})`)
      .orderBy(sql`DATE(${scansTable.completedAt})`);

    res.json(trend);
  } catch (err) {
    req.log.error({ err }, "Failed to get score trend");
    res.status(500).json({ error: "Internal server error" });
  }
});

export default router;
