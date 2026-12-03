import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";

export interface Project {
  id: string;
  name: string;
  /** Email of the admin who created it. */
  createdBy: string;
  createdAt: Date;
}

/**
 * The app's own data. The tenant is a parameter of every method and part of every WHERE clause: there is no query
 * here that can reach another organization's rows, so the tenant must come from the verified token or session.
 */
export function createProjects(db: DatabaseSync) {
  db.exec(`CREATE TABLE IF NOT EXISTS b2b_projects (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`);
  db.exec("CREATE INDEX IF NOT EXISTS b2b_projects_tenant ON b2b_projects (tenant_id, created_at)");

  const map = (r: Record<string, unknown>): Project => ({
    id: String(r.id),
    name: String(r.name),
    createdBy: String(r.created_by),
    createdAt: new Date(Number(r.created_at)),
  });

  return {
    list(tenantId: string): Project[] {
      return (db.prepare("SELECT * FROM b2b_projects WHERE tenant_id = ? ORDER BY created_at, id").all(tenantId) as Record<string, unknown>[]).map(map);
    },
    create(tenantId: string, name: string, createdBy: string): Project {
      const p = { id: randomUUID(), createdAt: Date.now() };
      db.prepare("INSERT INTO b2b_projects (id, tenant_id, name, created_by, created_at) VALUES (?, ?, ?, ?, ?)").run(p.id, tenantId, name, createdBy, p.createdAt);
      return { id: p.id, name, createdBy, createdAt: new Date(p.createdAt) };
    },
    /** false when there is no such project in this tenant (an id from another tenant is "no such project"). */
    remove(tenantId: string, id: string): boolean {
      return Number((db.prepare("DELETE FROM b2b_projects WHERE tenant_id = ? AND id = ?").run(tenantId, id) as { changes: number | bigint }).changes) > 0;
    },
  };
}

export type Projects = ReturnType<typeof createProjects>;

/** A project name from user input, or null. */
export function cleanName(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const name = raw.trim();
  return name.length > 0 && name.length <= 100 ? name : null;
}
