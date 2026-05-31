import { pgTable, text, timestamp, serial, integer } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod/v4";
import { sitesTable } from "./sites";

export const scansTable = pgTable("scans", {
  id: serial("id").primaryKey(),
  siteId: integer("site_id").notNull().references(() => sitesTable.id, { onDelete: "cascade" }),
  status: text("status").notNull().default("pending"),
  scanMode: text("scan_mode").notNull().default("standard"),
  score: integer("score"),
  sslScore: integer("ssl_score"),
  headersScore: integer("headers_score"),
  exposureScore: integer("exposure_score"),
  techScore: integer("tech_score"),
  scanDuration: integer("scan_duration"),
  checksCount: integer("checks_count"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  completedAt: timestamp("completed_at", { withTimezone: true }),
});

export const insertScanSchema = createInsertSchema(scansTable).omit({ id: true, createdAt: true });
export type InsertScan = z.infer<typeof insertScanSchema>;
export type Scan = typeof scansTable.$inferSelect;
