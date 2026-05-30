import cron from "node-cron";
import { db } from "@workspace/db";
import { sitesTable, scansTable } from "@workspace/db";
import { eq, and, or, isNull, lte, sql } from "drizzle-orm";
import { runScan } from "./scanEngine";
import { logger } from "./logger";

let isInitialized = false;

export function initScheduler(): void {
  if (isInitialized) return;
  isInitialized = true;

  // Run every hour at minute 0
  cron.schedule("0 * * * *", async () => {
    logger.info("Scheduler: checking sites for auto-scan");
    await runScheduledScans();
  });

  logger.info("Scheduler initialized — auto-scan runs hourly");
}

export async function runScheduledScans(): Promise<void> {
  try {
    const now = new Date();

    // Find all sites with autoScanEnabled = true where:
    // - lastScannedAt IS NULL (never scanned), OR
    // - lastScannedAt < now - scanIntervalHours
    const sites = await db
      .select()
      .from(sitesTable)
      .where(
        and(
          eq(sitesTable.autoScanEnabled, true),
          or(
            isNull(sitesTable.lastScannedAt),
            lte(
              sitesTable.lastScannedAt,
              sql`NOW() - (${sitesTable.scanIntervalHours} * INTERVAL '1 hour')`
            )
          )
        )
      );

    if (sites.length === 0) {
      logger.info("Scheduler: no sites need scanning");
      return;
    }

    logger.info({ count: sites.length }, "Scheduler: triggering scans");

    for (const site of sites) {
      try {
        // Check if there's already a pending/running scan for this site
        const existingScans = await db
          .select({ id: scansTable.id })
          .from(scansTable)
          .where(
            and(
              eq(scansTable.siteId, site.id),
              or(eq(scansTable.status, "pending"), eq(scansTable.status, "running"))
            )
          )
          .limit(1);

        if (existingScans.length > 0) {
          logger.info({ siteId: site.id }, "Scheduler: scan already in progress, skipping");
          continue;
        }

        const [scan] = await db
          .insert(scansTable)
          .values({ siteId: site.id, status: "pending" })
          .returning();

        // Fire and forget
        runScan(scan.id, site.id, site.domain).catch((err) => {
          logger.error({ err, scanId: scan.id, siteId: site.id }, "Scheduled scan failed");
        });

        logger.info({ siteId: site.id, domain: site.domain, scanId: scan.id }, "Scheduler: scan triggered");
      } catch (err) {
        logger.error({ err, siteId: site.id }, "Scheduler: failed to trigger scan for site");
      }
    }
  } catch (err) {
    logger.error({ err }, "Scheduler: runScheduledScans error");
  }
}
