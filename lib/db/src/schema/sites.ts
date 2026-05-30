import { pgTable, text, timestamp, serial, integer, boolean } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod/v4";

export const sitesTable = pgTable("sites", {
  id: serial("id").primaryKey(),
  userId: text("user_id").notNull(),
  domain: text("domain").notNull(),
  label: text("label"),
  verifiedAt: timestamp("verified_at", { withTimezone: true }),
  latestScore: integer("latest_score"),
  lastScannedAt: timestamp("last_scanned_at", { withTimezone: true }),
  autoScanEnabled: boolean("auto_scan_enabled").notNull().default(true),
  scanIntervalHours: integer("scan_interval_hours").notNull().default(24),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow().$onUpdate(() => new Date()),
});

export const insertSiteSchema = createInsertSchema(sitesTable).omit({ id: true, createdAt: true, updatedAt: true, latestScore: true, lastScannedAt: true, verifiedAt: true });
export type InsertSite = z.infer<typeof insertSiteSchema>;
export type Site = typeof sitesTable.$inferSelect;
