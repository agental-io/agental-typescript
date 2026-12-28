import { AgentalError } from "./errors.js";
import { environment, Http, type AgentalOptions } from "./http.js";
import type {
  CapabilityChildren, CapabilityDeleted, CapabilityEmailSent, CapabilityFork, CapabilityResult,
  CapabilitySnapshot, CapabilityStopped, PublishedEndpoint, SandboxAutoStop, SandboxCapabilities, SetAutoStop,
} from "./types.js";

/** An old API may ignore the grant document. */
export async function requireCapabilities(http: Http, createKey?: string): Promise<void> {
  const { body } = await http.json<{ sandboxCapabilities?: boolean }>({ method: "GET", path: "/v1/policy", replay: true, noRedirect: true });
  // Explicit false still supports replaying an accepted create. Older APIs omit the field.
  if (body?.sandboxCapabilities === false && createKey?.trim()) return;
  if (body?.sandboxCapabilities !== true) {
    throw new AgentalError("Sandbox capabilities are unavailable on this API. No change was sent.");
  }
}

function checkedKey(key: string): string {
  if (typeof key !== "string" || !/^[!-~]{8,200}$/.test(key)) {
    throw new AgentalError("Give an idempotencyKey of 8 to 200 visible ASCII characters.");
  }
  return key;
}

function childPath(childId: string): string {
  if (!/^sbx_[a-zA-Z0-9_-]+$/.test(childId)) throw new AgentalError("Give the childId returned by fork().");
  return `forks/${childId}`;
}

/** Only for code inside a sandbox. Never uses the account key or a saved sign-in. */
export class SandboxSelf {
  private readonly http: Http;
  private readonly path: string;
  private readonly sandboxId: string;

  constructor(options: Pick<AgentalOptions, "fetch" | "maxRetries" | "retryDelayMs"> = {}) {
    const id = environment("AGENTAL_SANDBOX_ID");
    const apiKey = environment("AGENTAL_SANDBOX_TOKEN");
    const baseUrl = environment("AGENTAL_API_URL");
    if (!id || !apiKey?.startsWith(`ags_${id}.`) || !baseUrl) {
      throw new AgentalError("SandboxSelf requires AGENTAL_SANDBOX_ID, its AGENTAL_SANDBOX_TOKEN and AGENTAL_API_URL inside the sandbox.");
    }
    this.http = new Http({ ...options, apiKey, baseUrl });
    this.sandboxId = id;
    this.path = `/v1/sandboxes/${encodeURIComponent(id)}`;
  }

  /** Read the deadline and expiry action even when discovery is unavailable. This grants no write access. */
  async autoStop(): Promise<SandboxAutoStop> {
    return (await this.http.json<SandboxAutoStop>({ method: "GET", path: `${this.path}/auto-stop`, replay: true, noRedirect: true })).body;
  }

  /** Read the effective grants and deadline, including the action on expiry. Refresh after each change. */
  async capabilities(): Promise<SandboxCapabilities> {
    return (await this.http.json<SandboxCapabilities>({ method: "GET", path: `${this.path}/capabilities`, replay: true, noRedirect: true })).body;
  }

  /** Extend an existing deadline within the granted allowance. inSeconds is from now. Reuse the key and exact input on retry.
   * Extra runtime is billed. Expiry deletes the sandbox and disk unless onTimeout is stop or pause. */
  async extendDeadline(input: SetAutoStop & { expectedAutoStopAt: string; idempotencyKey: string }): Promise<SandboxAutoStop> {
    const { expectedAutoStopAt, at, inSeconds, idempotencyKey } = input;
    if (!expectedAutoStopAt || !idempotencyKey || (at === undefined) === (inSeconds === undefined)) {
      throw new AgentalError("Give expectedAutoStopAt, idempotencyKey and exactly one of at and inSeconds.");
    }
    checkedKey(idempotencyKey);
    await requireCapabilities(this.http);
    if ((await this.capabilities()).mode !== "managed") {
      throw new AgentalError("A managed policy is required to extend the deadline.");
    }
    return (await this.http.json<SandboxAutoStop>({
      method: "PUT", path: `${this.path}/auto-stop`, body: { expectedAutoStopAt, at, inSeconds },
      headers: { "Idempotency-Key": idempotencyKey }, replay: true, noRedirect: true,
    })).body;
  }

  private async post<T>(action: string, body: object, key: string): Promise<T> {
    return (await this.http.json<T>({
      method: "POST", path: `${this.path}/capabilities/${action}`, body,
      headers: { "Idempotency-Key": checkedKey(key) }, replay: true, noRedirect: true,
    })).body;
  }

  /** Publish an eligible port with the owner's access setting. A published URL survives revocation. */
  async publishEndpoint(input: { port: number; idempotencyKey: string }): Promise<PublishedEndpoint> {
    if ("access" in input) throw new AgentalError("Only the owner can set endpoint access.");
    return this.post("publish-endpoint", { port: input.port }, input.idempotencyKey);
  }

  /** Send plain text only to this sandbox's verified creator. */
  async emailOwner(input: { subject: string; text: string; idempotencyKey: string }): Promise<CapabilityEmailSent> {
    if ("to" in input) throw new AgentalError("Only the sandbox's verified creator can receive this message.");
    return this.post("email-owner", { subject: input.subject, text: input.text }, input.idempotencyKey);
  }

  /** Stop this sandbox and retain the disk. All processes, including this caller, can end before the reply. */
  async stop(input: { idempotencyKey: string }): Promise<CapabilityStopped> {
    return this.post("stop", {}, input.idempotencyKey);
  }

  /**
   * Permanently delete this sandbox and its disk. Any program in the VM can use deleteSelf.
   * Saved snapshots remain. This cannot pause jobs. Pass the exact ID confirmed by the user.
   * The owner alone can require a verified disk-only recovery snapshot. The VM cannot waive it.
   * If recovery fails, the VM can remain stopped with its disk retained. The caller may end before the reply.
   */
  async deleteSelf(input: { confirmId: string; idempotencyKey: string }): Promise<CapabilityDeleted> {
    const { confirmId, idempotencyKey } = input;
    if (confirmId !== this.sandboxId) throw new AgentalError("Give this sandbox's exact ID as confirmId. Deletion cannot be undone.");
    if (Object.keys(input).some((field) => field !== "confirmId" && field !== "idempotencyKey")) {
      throw new AgentalError("deleteSelf accepts only confirmId and idempotencyKey. It cannot pause jobs or override recovery.");
    }
    return this.post("delete", { confirmId }, idempotencyKey);
  }

  /** Take a snapshot within the count and storage allowances. Storage can incur charges. */
  async snapshot(input: { name: string; idempotencyKey: string }): Promise<CapabilitySnapshot> {
    return this.post("snapshots", { name: input.name }, input.idempotencyKey);
  }

  /** Create a disk-only child with no delegated grants. The API deletes it on expiry. */
  async fork(input: { name: string; ttlSeconds: number; idempotencyKey: string }): Promise<CapabilityFork> {
    return this.post("forks", { name: input.name, ttlSeconds: input.ttlSeconds }, input.idempotencyKey);
  }

  /** List only this sandbox's direct capability forks. */
  async forks(): Promise<CapabilityChildren> {
    return (await this.http.json<CapabilityChildren>({
      method: "GET", path: `${this.path}/capabilities/forks`, replay: true, noRedirect: true,
    })).body;
  }

  /** Run an argument vector in a direct child. Keep the key to retrieve the result. */
  async forkExec(input: { childId: string; command: readonly string[]; timeoutMs?: number; idempotencyKey: string }): Promise<CapabilityResult> {
    if (!Array.isArray(input.command) || !input.command.length) throw new AgentalError("Give command as a non-empty array of arguments.");
    return this.post(`${childPath(input.childId)}/exec`, { command: [...input.command], timeoutMs: input.timeoutMs }, input.idempotencyKey);
  }

  /** Read a direct child's result by the original execution key. Does not launch another command. */
  async forkResult(input: { childId: string; key: string }): Promise<CapabilityResult> {
    return (await this.http.json<CapabilityResult>({
      method: "GET", path: `${this.path}/capabilities/${childPath(input.childId)}/result`,
      query: { key: checkedKey(input.key) }, replay: true, noRedirect: true,
    })).body;
  }

  /** Delete a direct child and its disk. */
  async forkDelete(input: { childId: string; idempotencyKey: string }): Promise<CapabilityDeleted> {
    return this.post(`${childPath(input.childId)}/delete`, {}, input.idempotencyKey);
  }
}
