import type { Http } from "./http.js";
import type { components } from "./openapi.js";

/** One entry of the organization's audit log: who did what, when, from where, and to what. */
export type AuditEntry = components["schemas"]["AuditEntry"];

export interface AuditLogFilter {
  /** Entries at or after this time, as an ISO date and time. */
  since?: string;
  /** Entries before this time. */
  until?: string;
  /** One kind of action, as "key.created", or a group, as "key.*". */
  action?: string;
  /** Who acted, as an entry names them: a person's id, a key's id, or "agental". */
  actor?: string;
  /** The id of what it was done to. */
  target?: string;
}

export interface AuditLogPage {
  entries: AuditEntry[];
  /** Pass as `cursor` for the next page; null on the last. */
  nextCursor: string | null;
}

/**
 * The organization's audit log: who did what in it. On Business and Enterprise, read by its owners
 * and admins, and by their API keys with audit.read that reach the whole account. Entries are kept
 * 30 days, and 90 on Enterprise. Nothing here changes an entry: nothing can.
 */
export class AuditLog {
  constructor(private readonly http: Http) {}

  /** One page, newest first. */
  async list(filter: AuditLogFilter & { cursor?: string; limit?: number } = {}): Promise<AuditLogPage> {
    const { limit, ...rest } = filter;
    return (await this.http.json<AuditLogPage>({ method: "GET", path: "/v1/audit-log", query: { ...rest, ...(limit === undefined ? {} : { limit: String(limit) }) }, replay: true })).body;
  }

  /** Every entry the filter finds, newest first, page by page as they are read. */
  async *entries(filter: AuditLogFilter = {}): AsyncGenerator<AuditEntry> {
    let cursor: string | undefined;
    do {
      const page = await this.list({ ...filter, ...(cursor === undefined ? {} : { cursor }), limit: 500 });
      yield* page.entries;
      cursor = page.nextCursor ?? undefined;
    } while (cursor !== undefined);
  }

  /** The entries between two times as one file's text: CSV, or JSON lines ("json"). */
  async export(format: "csv" | "json", filter: Omit<AuditLogFilter, "actor" | "target"> = {}): Promise<string> {
    const response = await this.http.send({ method: "GET", path: "/v1/audit-log/export", query: { format, ...filter }, replay: true });
    return await response.text();
  }
}
