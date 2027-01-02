import { AgentalError } from "./errors.js";
import { requireCapabilities } from "./capabilities.js";
import { Http, sleep, type AgentalOptions } from "./http.js";
import { hidingShownOnce } from "./shown-once.js";
import { AccountSecrets } from "./secrets.js";
import { AuditLog } from "./audit-log.js";
import { OrgSshKeys } from "./org-ssh-keys.js";
import { Subscriptions } from "./subscriptions.js";
import { Tailscale } from "./tailscale.js";
import { Buckets } from "./buckets.js";
import { Connections } from "./connections.js";
import { Images } from "./images.js";
import { CREATE_TIMEOUT_MS, Email, iso, made, makeSandbox, Sandbox, type CreateOptions } from "./sandbox.js";
import { Templates } from "./template.js";
import type {
  AccountEmail,
  AccountExport,
  ApiKey,
  ApiKeyUsage,
  Billing,
  Limits,
  LimitsNow,
  PlanReplay,
  LimitsRange,
  Catalog,
  CustomSize,
  NewCustomSize,
  CoreDays,
  HostRoute,
  OrganizationEndpointAnalytics,
  Invite,
  Me,
  Member,
  Organization,
  Region,
  AutoReload,
  BillingCard,
  BillingDetails,
  BillingInvoice,
  BillingInvoices,
  Checkout,
  DataRetention,
  CreateApiKey,
  CreatedApiKey,
  MetricsAtMoment,
  Policy,
  Prices,
  RunningOverTime,
  SandboxInfo,
  SandboxSummary,
  BulkAction,
  BulkActionItem,
  BulkActionPreview,
  Server,
  ServerReadings,
  ServerToJoin,
  Snapshot,
  Offload,
  OffloadLoad,
  OffloadSent,
  UpdateWindow,
  SignInRules,
  ScimTokens,
  Sso,
  Team,
  TeamRole,
  Telemetry,
  TelemetryTest,
  ClaudeConnection,
  ClaudeSession,
  CiAudit,
  CiAuditOptions,
  RunsOnRepository,
  RunsOnRepositories,
  Insight,
  RunsOnJobs,
  RunsOnUsage,
  Usage,
  UsageDays,
  UsageTotal,
  Webhook,
  EgressAccount,
  CreateJob,
  Job,
  JobRun,
  JobRunOutcome,
  JobRunWithOutput,
  JobUsage,
  PutJob,
  UpdateJob,
  JobTrigger,
  JobTriggerWithSecret,
  CreateJobTrigger,
  UpdateJobTrigger,
  RefusedJobCall,
} from "./types.js";

/** What a list of sandboxes is narrowed to. Each field left out narrows nothing; a list of values is any of them. */
export interface SandboxFilter {
  /** Tags every sandbox has. */
  tag?: string | readonly string[];
  /** Tags no sandbox has. */
  notTag?: string | readonly string[];
  /** creating, running, stopped, error or restoring. */
  status?: string | readonly string[];
  /** true for only archived sandboxes, false for none. */
  archived?: boolean;
  size?: string | readonly string[];
  region?: string | readonly string[];
  templateId?: string | readonly string[];
  /** Who made them, as createdBy says it. */
  createdBy?: string | readonly string[];
  createdAfter?: string | Date;
  createdBefore?: string | Date;
  stoppedBefore?: string | Date;
  /** Their autoStopAt is before this. */
  stopsBefore?: string | Date;
  /** never: they have no autoStopAt. */
  stops?: "never";
  memoryKept?: boolean;
  /** open, blocked or allowlist. */
  outbound?: string | readonly string[];
  /** What they are doing: low-cpu, disk-full, memory-full, agent-silent or not-read. Any of them. */
  activity?: string | readonly string[];
  /** None of these. */
  notActivity?: string | readonly string[];
  /** Each key at this value; "*" for any value, the key being set. */
  metadata?: Record<string, string>;
  /** No key at this value; "*" for the key not being set. */
  notMetadata?: Record<string, string>;
  /** Text found in the name or the id, case ignored. */
  text?: string;
}

/** How a page of sandboxes is sorted. Only created and -created keep a walk through the pages exact while sandboxes change. */
export type SandboxSort = "created" | "-created" | "name" | "-name" | "status" | "-status" | "stopped" | "-stopped" | "cost" | "-cost" | "-cpu" | "-memory" | "-disk";

/** A page of sandboxes, and what to pass as cursor for the next one: null when this is the last. */
export interface SandboxPage {
  sandboxes: Sandbox[];
  nextCursor: string | null;
}

/** A filter as GET /v1/sandboxes and /v1/sandbox-summary take it. */
function filterQuery(filter: SandboxFilter): Record<string, string | string[]> {
  const query: Record<string, string | string[]> = {};
  const many = (name: string, value: string | readonly string[] | undefined) => {
    if (value !== undefined) {
      query[name] = typeof value === "string" ? value : [...value];
    }
  };
  const time = (value: string | Date | undefined) => (value instanceof Date ? value.toISOString() : value);
  many("tag", filter.tag);
  many("notTag", filter.notTag);
  many("status", filter.status);
  many("size", filter.size);
  many("region", filter.region);
  many("templateId", filter.templateId);
  many("createdBy", filter.createdBy);
  many("outbound", filter.outbound);
  many("activity", filter.activity);
  many("notActivity", filter.notActivity);
  many("createdAfter", time(filter.createdAfter));
  many("createdBefore", time(filter.createdBefore));
  many("stoppedBefore", time(filter.stoppedBefore));
  many("stopsBefore", time(filter.stopsBefore));
  many("stops", filter.stops);
  many("q", filter.text);
  if (filter.archived !== undefined) {
    query["archived"] = String(filter.archived);
  }
  if (filter.memoryKept !== undefined) {
    query["memoryKept"] = String(filter.memoryKept);
  }
  for (const [key, value] of Object.entries(filter.metadata ?? {})) {
    query[`metadata[${key}]`] = value;
  }
  for (const [key, value] of Object.entries(filter.notMetadata ?? {})) {
    query[`notMetadata[${key}]`] = value;
  }
  return query;
}

/** What a job does to each sandbox, and how. */
export type BulkActionType = "stop" | "start" | "archive" | "snapshot" | "auto-stop" | "labels" | "delete";
export interface BulkActionOptions {
  /** For stop: keep their memory too, pausing them. */
  keepMemory?: boolean;
  /** For snapshot: its name. */
  name?: string;
  /** For auto-stop: when to stop, or null to take the time limit away. */
  at?: string | Date | null;
  /** For auto-stop: seconds from now, fixed to a time when the job is made. */
  inSeconds?: number;
  /** For labels: own tags to add and take away, own metadata to set (null takes a key away). */
  addTags?: string[];
  removeTags?: string[];
  metadata?: Record<string, string | null>;
}

/**
 * Jobs that act on many sandboxes at once. A preview fixes the sandboxes a filter finds; a job
 * acts on exactly those, checking each again just before, and on no other.
 */
class BulkActions {
  constructor(private readonly http: Http) {}

  /** The sandboxes a job would act on, fixed, with how many, the first of them, and the money before and after.
   * capabilityForkCount, when present, counts temporary children. Their disks are deleted at expiry even while stopped. */
  async preview(action: BulkActionType, select: { filter: SandboxFilter } | { ids: readonly string[] }, options: BulkActionOptions = {}): Promise<BulkActionPreview> {
    const body = {
      action,
      options: jobOptions(options),
      select: "ids" in select ? { ids: [...select.ids] } : { filter: filterQuery(select.filter) },
    };
    return (await this.http.json<BulkActionPreview>({ method: "POST", path: "/v1/bulk-actions/preview", body })).body;
  }

  /**
   * Makes a job from a preview, or from sandbox IDs named outright. Sent again with the same
   * idempotencyKey, the same job is answered.
   */
  async create(
    from: { previewId: string; confirm?: number } | { action: BulkActionType; ids: readonly string[]; options?: BulkActionOptions; confirm?: number },
    options: { idempotencyKey?: string } = {},
  ): Promise<BulkAction> {
    // A delete is made with confirm: the count its preview showed.
    const confirm = from.confirm === undefined ? {} : { confirm: from.confirm };
    const body = "previewId" in from ? { previewId: from.previewId, ...confirm } : { action: from.action, ids: [...from.ids], options: jobOptions(from.options ?? {}), ...confirm };
    const key = options.idempotencyKey ?? `sdk-${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;
    return (await this.http.json<BulkAction>({ method: "POST", path: "/v1/bulk-actions", body, headers: { "Idempotency-Key": key }, replay: true })).body;
  }

  async get(id: string): Promise<BulkAction> {
    return (await this.http.json<BulkAction>({ method: "GET", path: `/v1/bulk-actions/${encodeURIComponent(id)}`, replay: true })).body;
  }

  /** The organization's last 50 jobs, the newest first. */
  async list(): Promise<BulkAction[]> {
    return (await this.http.json<{ actions: BulkAction[] }>({ method: "GET", path: "/v1/bulk-actions", replay: true })).body.actions;
  }

  /** A page of a job's items, in order, each with its state, why, and what it made or follows. */
  async items(id: string, options: { state?: string; limit?: number; cursor?: string } = {}): Promise<{ items: BulkActionItem[]; nextCursor: string | null }> {
    const query: Record<string, string> = {};
    if (options.state) query["state"] = options.state;
    if (options.limit !== undefined) query["limit"] = String(options.limit);
    if (options.cursor) query["cursor"] = options.cursor;
    return (await this.http.json<{ items: BulkActionItem[]; nextCursor: string | null }>({ method: "GET", path: `/v1/bulk-actions/${encodeURIComponent(id)}/items`, query, replay: true })).body;
  }

  /** No item that has not begun begins; those under way are followed to their end. */
  async cancel(id: string): Promise<BulkAction> {
    return (await this.http.json<BulkAction>({ method: "POST", path: `/v1/bulk-actions/${encodeURIComponent(id)}/cancel`, replay: true })).body;
  }

  /** Reads the job until it has ended, telling onProgress each time, and answers it ended. */
  async wait(id: string, options: { onProgress?: (job: BulkAction) => void; signal?: AbortSignal } = {}): Promise<BulkAction> {
    for (;;) {
      const job = await this.get(id);
      options.onProgress?.(job);
      if (job.state !== "running") {
        return job;
      }
      await sleep(this.http.pollIntervalMs, options.signal);
    }
  }
}

function jobOptions(options: BulkActionOptions): Record<string, unknown> {
  const { at, ...rest } = options;
  return { ...rest, ...(at === undefined ? {} : { at: at instanceof Date ? at.toISOString() : at }) };
}

/** What jobs.run() and jobs.runAgain() wait for: left out, they answer as the run begins. */
export interface JobRunOptions {
  /** Seconds to wait for the run to end, reading it until it has, and to answer it with its output. */
  wait?: number;
  /** Stops the wait early. */
  signal?: AbortSignal;
}

/** What jobs.run() gives the run: values for the job's inputs, by name, over their defaults. */
export interface JobRunInputs {
  inputs?: Record<string, string>;
}

/** What jobs.put() answers: the job as it is now, whether it was made, and whether it changed. */
export interface JobPut {
  job: Job;
  /** It was not there, and was made. */
  created: boolean;
  /** It was made, or changed; false where it was this already. */
  changed: boolean;
}

/**
 * The most seconds a call asks the API to hold it for a run to end: the API holds one 90 seconds
 * at most, as the proxy in front of it gives up at 100. The rest of a longer wait is spent reading
 * the run.
 */
const HELD_SECONDS = 90;

/**
 * Commands that run in a sandbox on a timer: every so many minutes, hours or days, as a cron
 * expression says in a time zone, once at a time, or only when asked. The API keeps them, so a
 * run that finds its sandbox stopped starts it, by default, and stops it again when the command
 * ends, keeping its disk. A job on fresh sandboxes makes one from a template for each run
 * instead, and deletes it after a run that succeeds. Each takes the job's id or its name.
 */
class Jobs {
  /** A job's HTTP addresses: each starts a run when it is called, from anywhere, with its secret. */
  readonly triggers: JobTriggers;

  constructor(private readonly http: Http) {
    this.triggers = new JobTriggers(http);
  }

  /**
   * Makes a job: the sandbox it runs in (target.sandbox, its id or name), or a template to make a
   * fresh sandbox from for each run (target.template, its id or name, and target.size, else the
   * template's); what it runs, through
   * sh -c, and every ("15m", "1h", "1d"), cron ("0 7 * * 1-5", in timeZone), at, once
   * ("2026-11-04T09:00:00Z"), or none of them for one that runs only when asked. A run gets
   * 600000 ms unless timeoutMs says, up to six hours. One that may start the sandbox needs a key
   * that may start and stop it; ifStopped "skip" runs only while it runs. after "delete", with at
   * only, deletes the sandbox once the run's command exits 0, and needs a key that may delete it.
   * A fresh run's sandbox is deleted after a run that succeeds; after one that fails it is kept,
   * stopped, for keepFailedFor ("0", "30m", "24h" by default, up to "7d"), then deleted, unless
   * keepSandbox() keeps it for good. ifStopped and after are for a sandbox you keep only.
   * retries (0 to 5, 0 by default) tries a run that failed or ran out of time again, after 30
   * seconds, then 2 minutes, 8, 32 and about 2 hours, each try a run of its own with its attempt;
   * the last fails for good (failedForGood). alerts says who is told when a run fails for good and
   * when the job works again: "email" by default, its maker and the organization's owners and
   * admins; "webhook", the events job.run_failed and job.recovered; "both"; or "none". failingSince
   * says since when a job has been failing, null while it works. maxMonthlySpendMicros (from
   * 10000, $0.01) is the most its runs may cost in a calendar month (UTC), at the list price of the
   * running time they cause: reached, the job pauses itself, says why in pausedReason, and mails as
   * alerts says; spentThisMonthMicros is what they cost so far. Null, the default: no limit.
   */
  async create(job: CreateJob): Promise<Job> {
    return (await this.http.json<Job>({ method: "POST", path: "/v1/jobs", body: job })).body;
  }

  /**
   * The organization's jobs, oldest first, each with its last run; with sandbox, only those that
   * run in it, and with template, only those that make their fresh sandboxes from it (each by its
   * id or name).
   */
  async list(options: { sandbox?: string; template?: string } = {}): Promise<Job[]> {
    return (await this.http.json<{ jobs: Job[] }>({ method: "GET", path: "/v1/jobs", query: { sandbox: options.sandbox, template: options.template }, replay: true })).body.jobs;
  }

  /** A job, with its next run and its last. */
  async get(idOrName: string): Promise<Job> {
    return (await this.http.json<Job>({ method: "GET", path: this.path(idOrName), replay: true })).body;
  }

  /** Changes a job. What is left out is as it was; enabled false pauses it, and drops a retry that waits. */
  async update(idOrName: string, changes: UpdateJob): Promise<Job> {
    return (await this.http.json<Job>({ method: "PATCH", path: this.path(idOrName), body: changes, replay: true })).body;
  }

  /** Pauses a job: it does not run on its timer until resumed. A run under way goes on to its end. */
  async pause(idOrName: string): Promise<Job> {
    return await this.update(idOrName, { enabled: false });
  }

  /** Resumes a paused job, clearing why it paused itself. */
  async resume(idOrName: string): Promise<Job> {
    return await this.update(idOrName, { enabled: true });
  }

  /** Deletes a job and its runs. A run under way goes on to its end. */
  async delete(idOrName: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: this.path(idOrName), replay: true });
  }

  /**
   * Makes the job of this name, or changes it to exactly this body: whatever it leaves out goes
   * back to its default, as on a new job. The same body twice changes nothing. Answers the job,
   * whether it was made (created), and whether it changed: what agental job apply does for each
   * job of a file.
   */
  async put(name: string, job: PutJob): Promise<JobPut> {
    const answer = await this.http.json<Job>({ method: "PUT", path: this.path(name), body: job, replay: true });
    const created = answer.status === 201;
    return { job: answer.body, created, changed: created || answer.headers.get("agental-changed") !== "false" };
  }

  /**
   * Makes a run now, by the job's own rules, paused or not; its next run does not move. inputs
   * gives values for the job's inputs over their defaults; one it does not name is refused with
   * unknown_input, and one it needs and was not given with input_required. Without wait it
   * answers as the run begins. With wait, in seconds, the API holds the call until the run ends,
   * and after that it is read until it has ended or the wait runs out; it answers the run as it
   * last read it, with its stdout and stderr: read finishedAt to know which.
   */
  async run(idOrName: string): Promise<JobRun>;
  async run(idOrName: string, options: JobRunOptions & JobRunInputs & { wait: number }): Promise<JobRunWithOutput>;
  async run(idOrName: string, options?: JobRunOptions & JobRunInputs): Promise<JobRun | JobRunWithOutput>;
  async run(idOrName: string, options: JobRunOptions & JobRunInputs = {}): Promise<JobRun | JobRunWithOutput> {
    return await this.made(`${this.path(idOrName)}/run`, options.inputs === undefined ? undefined : { inputs: options.inputs }, options);
  }

  /**
   * Runs the job again now with what one of its runs was given, its secret inputs too; an input
   * the job no longer names is left out. wait is as run() takes it.
   */
  async runAgain(idOrName: string, runId: string): Promise<JobRun>;
  async runAgain(idOrName: string, runId: string, options: JobRunOptions & { wait: number }): Promise<JobRunWithOutput>;
  async runAgain(idOrName: string, runId: string, options?: JobRunOptions): Promise<JobRun | JobRunWithOutput>;
  async runAgain(idOrName: string, runId: string, options: JobRunOptions = {}): Promise<JobRun | JobRunWithOutput> {
    return await this.made(`${this.path(idOrName)}/runs/${encodeURIComponent(runId)}/again`, undefined, options);
  }

  /** A run made at path: answered as it begins, or, with wait, held by the API and then read until it ends or the wait runs out. */
  private async made(path: string, body: unknown, options: JobRunOptions): Promise<JobRun | JobRunWithOutput> {
    const deadline = options.wait === undefined ? 0 : Date.now() + options.wait * 1000;
    const held = options.wait === undefined ? undefined : Math.max(0, Math.min(HELD_SECONDS, Math.floor(options.wait)));
    const answer = await this.http.json<JobRun | JobRunWithOutput>({
      method: "POST",
      path,
      ...(held === undefined ? {} : { query: { wait: String(held) } }),
      ...(body === undefined ? {} : { body }),
      ...(options.signal ? { signal: options.signal } : {}),
    });
    // 200 is the run ended within the wait, with its output.
    if (options.wait === undefined || answer.status === 200) {
      return answer.body;
    }
    const started = answer.body;
    for (;;) {
      const run = await this.runOutput(started.jobId, started.id);
      if (run.finishedAt !== null || Date.now() + this.http.pollIntervalMs >= deadline) {
        return run;
      }
      await sleep(this.http.pollIntervalMs, options.signal);
    }
  }

  /**
   * Its runs, the latest first: 100 unless limit says, at most 500. Each try of a run its retries
   * make is a run of its own: attempt is 1 for the first, and failedForGood marks the one with no
   * tries left.
   */
  async runs(idOrName: string, options: { limit?: number } = {}): Promise<JobRun[]> {
    return (await this.http.json<{ runs: JobRun[] }>({ method: "GET", path: `${this.path(idOrName)}/runs`, query: { limit: options.limit?.toString() }, replay: true })).body.runs;
  }

  /**
   * One run, with the last 262,144 characters its command wrote to stdout and to stderr;
   * stdoutCut and stderrCut say where that is the end of more.
   */
  async runOutput(idOrName: string, runId: string): Promise<JobRunWithOutput> {
    return (await this.http.json<JobRunWithOutput>({ method: "GET", path: `${this.path(idOrName)}/runs/${encodeURIComponent(runId)}`, replay: true })).body;
  }

  /**
   * Keep it: makes the sandbox of a failed fresh run, kept stopped until keepUntil, an ordinary
   * sandbox of yours, out of the job: it is no longer deleted when keepFailedFor passes. Answers
   * the run, with sandboxKept true. A run in a sandbox you keep is refused with not_fresh, one
   * still running with run_running, and one whose sandbox is gone with sandbox_gone.
   */
  async keepSandbox(idOrName: string, runId: string): Promise<JobRun> {
    return (await this.http.json<JobRun>({ method: "POST", path: `${this.path(idOrName)}/runs/${encodeURIComponent(runId)}/keep-sandbox`, replay: true })).body;
  }

  /**
   * The calls of the job's addresses that were refused in the last 7 days, the latest first, 100
   * at most, each with why: a secret or signature that was not right, too many calls, the job
   * paused, an input it needs not given. What answers "my webhook did not fire".
   */
  async calls(idOrName: string): Promise<RefusedJobCall[]> {
    return (await this.http.json<{ calls: RefusedJobCall[] }>({ method: "GET", path: `${this.path(idOrName)}/calls`, replay: true })).body.calls;
  }

  /** Running time and list cost by job, for the runs due in a window: this month in UTC unless since and until say. */
  async usage(window: { since?: string | Date; until?: string | Date } = {}): Promise<JobUsage> {
    return (await this.http.json<JobUsage>({ method: "GET", path: "/v1/usage/jobs", query: { since: iso(window.since), until: iso(window.until) }, replay: true })).body;
  }

  private path(idOrName: string): string {
    return `/v1/jobs/${encodeURIComponent(idOrName)}`;
  }
}

/**
 * A job's HTTP addresses. POST to a trigger's url starts a run of its job, from anywhere, with no
 * API key: the caller sends the trigger's secret as Authorization: Bearer, or signs the body with
 * it as GitHub (X-Hub-Signature-256), Stripe (Stripe-Signature) or any sender of an HMAC-SHA256
 * header does. The fields of a JSON body that the job names in its inputs are given to the run,
 * and the whole request is a file its command reads at $AGENTAL_REQUEST. A run a call starts has
 * startedBy "http". Each takes the job's id or its name.
 */
class JobTriggers {
  constructor(private readonly http: Http) {}

  /** The job's triggers, oldest first. Their secrets are never shown again. */
  async list(idOrName: string): Promise<JobTrigger[]> {
    return (await this.http.json<{ triggers: JobTrigger[] }>({ method: "GET", path: this.path(idOrName), replay: true })).body.triggers;
  }

  /**
   * Gives the job an HTTP address: signature "bearer" unless given ("github", "stripe" or
   * "hmac-sha256", whose header is X-Signature unless given); respond "accepted", answered at
   * once with the run's id, or "wait", held until the run ends, up to 60 seconds; ratePerMinute 60
   * unless given, 600 at most. Answers it with its secret, which is shown this once: keep it.
   * Needs a key that may change the job.
   */
  async create(idOrName: string, trigger: CreateJobTrigger = {}): Promise<JobTriggerWithSecret> {
    return hidingShownOnce((await this.http.json<JobTriggerWithSecret>({ method: "POST", path: this.path(idOrName), body: trigger })).body, "secret");
  }

  /** Changes how a trigger answers and how many calls a minute it takes. Its address and its secret stay. */
  async update(idOrName: string, triggerId: string, changes: UpdateJobTrigger): Promise<JobTrigger> {
    return (await this.http.json<JobTrigger>({ method: "PATCH", path: `${this.path(idOrName)}/${encodeURIComponent(triggerId)}`, body: changes, replay: true })).body;
  }

  /** Gives a trigger a new secret, at once: the old one no longer calls it. Its address stays. Answers the new secret, shown this once. */
  async rotate(idOrName: string, triggerId: string): Promise<JobTriggerWithSecret> {
    return hidingShownOnce((await this.http.json<JobTriggerWithSecret>({ method: "POST", path: `${this.path(idOrName)}/${encodeURIComponent(triggerId)}/rotate` })).body, "secret");
  }

  /** Deletes a trigger: its address no longer starts a run. */
  async delete(idOrName: string, triggerId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `${this.path(idOrName)}/${encodeURIComponent(triggerId)}`, replay: true });
  }

  private path(idOrName: string): string {
    return `/v1/jobs/${encodeURIComponent(idOrName)}/triggers`;
  }
}

class Sandboxes {
  constructor(private readonly http: Http) {}

  /**
   * Makes a sandbox and waits until it is running. If the create fails part way or its
   * answer is lost, it is sent again with the same key, which gives the same machine back
   * and never a second one. What it paid in burst fees is in the sandbox's burstFeeMicros.
   */
  async create(options: CreateOptions = {}): Promise<Sandbox> {
    const { capabilities, idempotencyKey } = options;
    if (capabilities !== undefined) await requireCapabilities(this.http, idempotencyKey);
    const body = {
      ...(capabilities === undefined ? {} : { capabilities }),
      // The API derives an omitted name from the key, even on a retry from another process.
      name: options.name ?? (capabilities === undefined ? made("sbx") : undefined),
      ...(options.template ? { templateId: typeof options.template === "string" ? options.template : options.template.id } : {}),
      ...(options.size ? { size: options.size } : {}),
      ...(options.region === undefined ? {} : Array.isArray(options.region) ? { regions: options.region } : { region: options.region }),
      ...(options.waitForRoom !== undefined ? { waitForRoom: options.waitForRoom } : {}),
      ...(options.snapshotId !== undefined ? { snapshotId: options.snapshotId } : {}),
      ...(options.image !== undefined ? { image: options.image } : {}),
      ...(options.ttlSeconds !== undefined ? { ttlSeconds: options.ttlSeconds } : {}),
      ...(options.onTimeout !== undefined ? { onTimeout: options.onTimeout } : {}),
      ...(options.network ? { network: options.network } : {}),
      ...(options.spot !== undefined ? { spot: options.spot } : {}),
      ...(options.egress ? { egress: options.egress } : {}),
      ...(options.tailnet !== undefined ? { tailnet: options.tailnet } : {}),
      ...(options.connections !== undefined ? { connections: options.connections } : {}),
      ...(options.user !== undefined ? { user: options.user } : {}),
      ...(options.userConnections !== undefined ? { userConnections: options.userConnections } : {}),
      ...(options.sshKeys !== undefined ? { sshKeys: options.sshKeys } : {}),
      ...(options.tags !== undefined ? { tags: options.tags } : {}),
      ...(options.metadata !== undefined ? { metadata: options.metadata } : {}),
    };
    const { info, burstFeeMicros } = await makeSandbox(this.http, "/v1/sandboxes", body, idempotencyKey ?? made("sdk"), options.timeoutMs ?? CREATE_TIMEOUT_MS, options);
    return new Sandbox(this.http, info, burstFeeMicros);
  }

  /** One of your sandboxes, by its id or its name, as list shows them. */
  async get(id: string): Promise<Sandbox> {
    const { body } = await this.http.json<SandboxInfo>({ method: "GET", path: `/v1/sandboxes/${encodeURIComponent(id)}`, replay: true });
    return new Sandbox(this.http, body);
  }

  /**
   * Every sandbox of yours that matches the filter, stopped ones included, oldest first. With
   * no filter, every sandbox. It reads a page of 200 at a time and follows them to the end.
   * Tags and metadata are judged as the sandbox shows them: its template's count, and its own
   * value for a key wins over its template's.
   */
  async list(filter: SandboxFilter = {}): Promise<Sandbox[]> {
    const found: Sandbox[] = [];
    let cursor: string | null = null;
    do {
      const page: SandboxPage = await this.page(filter, { limit: 200, ...(cursor === null ? {} : { cursor }) });
      found.push(...page.sandboxes);
      cursor = page.nextCursor;
    } while (cursor !== null);
    return found;
  }

  /**
   * One page of the sandboxes that match the filter: up to limit of them, and nextCursor to pass
   * as cursor, with the same sort, for the page after it. Sorted by anything but created, a
   * sandbox that changes while the pages are read can be missed or met twice.
   */
  async page(filter: SandboxFilter = {}, options: { sort?: SandboxSort; limit?: number; cursor?: string } = {}): Promise<SandboxPage> {
    const query = filterQuery(filter);
    const many = (name: string, value: string | undefined) => {
      if (value !== undefined) {
        query[name] = value;
      }
    };
    many("sort", options.sort);
    many("limit", options.limit === undefined ? undefined : String(options.limit));
    many("cursor", options.cursor);
    const { body } = await this.http.json<{ sandboxes: SandboxInfo[]; nextCursor?: string | null }>({ method: "GET", path: "/v1/sandboxes", query, replay: true });
    // An API from before pages answers every sandbox at once, and no nextCursor.
    return { sandboxes: body.sandboxes.map((info) => new Sandbox(this.http, info)), nextCursor: body.nextCursor ?? null };
  }

  /**
   * How many sandboxes the filter finds and what they cost: an hour as each is charged now, and
   * since midnight UTC today; what the running among them would cost stopped; and, for each field
   * in facets (status, size, region, templateId, tag, outbound, metadataKeys, metadata.<key>), the
   * count and hourly cost of each value. Money is in millionths of a US dollar. Spent is for the
   * sandboxes found, not the account: the account's whole month is on billing.
   */
  async summary(filter: SandboxFilter = {}, options: { facets?: readonly string[] } = {}): Promise<SandboxSummary> {
    const query = filterQuery(filter);
    if (options.facets !== undefined && options.facets.length > 0) {
      query["facets"] = options.facets.join(",");
    }
    const { body } = await this.http.json<SandboxSummary>({ method: "GET", path: "/v1/sandbox-summary", query, replay: true });
    return body;
  }

  /**
   * The mail of one sandbox, by the sandbox's id, without reading the sandbox. It asks
   * nothing by itself. It is the way in for a key made with only email.read and
   * email.send on this sandbox, which may read and send its mail and is refused
   * everything else, get(id) included.
   */
  email(id: string): Email {
    return new Email(this.http, `/v1/sandboxes/${encodeURIComponent(id)}/email`);
  }
}

class Snapshots {
  constructor(private readonly http: Http) {}

  /** Every snapshot you have, those of sandboxes since deleted included. */
  async list(): Promise<Snapshot[]> {
    return (await this.http.json<{ snapshots: Snapshot[] }>({ method: "GET", path: "/v1/snapshots", replay: true })).body.snapshots;
  }

  async get(id: string): Promise<Snapshot> {
    return (await this.http.json<Snapshot>({ method: "GET", path: `/v1/snapshots/${encodeURIComponent(id)}`, replay: true })).body;
  }

  async delete(id: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/snapshots/${encodeURIComponent(id)}` });
  }
}

/**
 * Your API keys. A key may do what it was made to do and nothing else, and a key used to
 * make one makes only a weaker one. Using any of these takes a key with key.manage.
 */
class ApiKeys {
  constructor(private readonly http: Http) {}

  /** Every key of the account, oldest first. Their secrets are never given. */
  async list(): Promise<ApiKey[]> {
    return (await this.http.json<{ apiKeys: ApiKey[] }>({ method: "GET", path: "/v1/api-keys", replay: true })).body.apiKeys;
  }

  async get(id: string): Promise<ApiKey> {
    return (await this.http.json<ApiKey>({ method: "GET", path: this.path(id), replay: true })).body;
  }

  /**
   * Makes a key with a preset, or with the actions named, and limited by the rest: to some
   * sandboxes and templates, until expiresAt, and to the addresses in allowFrom. The
   * answer holds secret, the one time it is given. It is sent once, so a lost answer is
   * not sent again.
   */
  async create(key: CreateApiKey): Promise<CreatedApiKey> {
    if (key.actions?.includes("sandbox.delegate")) {
      throw new AgentalError("Only a signed-in organization owner can issue sandbox.delegate in the console.");
    }
    // What is left out is not sent: JSON has no undefined.
    const body = { ...key, expiresAt: iso(key.expiresAt) };
    return hidingShownOnce((await this.http.json<CreatedApiKey>({ method: "POST", path: "/v1/api-keys", body })).body, "secret");
  }

  /**
   * Replaces the addresses and ranges a key may be used from, from its next request. It is
   * the one thing about a key that changes after it is made. An empty list is anywhere.
   */
  async setAllowFrom(id: string, allowFrom: string[]): Promise<ApiKey> {
    return (await this.http.json<ApiKey>({ method: "PUT", path: `${this.path(id)}/allow-from`, body: { allowFrom }, replay: true })).body;
  }

  /** Deletes a key. Whatever holds it is refused from its next request, and the sandboxes it made stay the account's. */
  async delete(id: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: this.path(id) });
  }

  /** How long the sandboxes a key made ran, and what that comes to at the list price. Without since, everything they ever ran. */
  async usage(id: string, window: { since?: string | Date; until?: string | Date } = {}): Promise<ApiKeyUsage> {
    const query = { since: iso(window.since), until: iso(window.until) };
    return (await this.http.json<ApiKeyUsage>({ method: "GET", path: `${this.path(id)}/usage`, query, replay: true })).body;
  }

  private path(id: string): string {
    return `/v1/api-keys/${encodeURIComponent(id)}`;
  }
}

/**
 * The organizations the key's person is in, and the team the key acts in. A key acts in the
 * organization it was made in, for good: its person's own or a team. What a key may do of a
 * team's is held by its actions, members.read and members.admin (or account.read and
 * account.admin), and by its person's role in the team.
 */
class Organizations {
  constructor(private readonly http: Http) {}

  /** Every organization the key's person is in, with their role in each, their own first. */
  async list(): Promise<Organization[]> {
    return (await this.http.json<{ organizations: Organization[] }>({ method: "GET", path: "/v1/organizations", replay: true })).body.organizations;
  }

  /** The one the key acts in. */
  async current(): Promise<Organization> {
    const [list, me] = await Promise.all([this.list(), this.http.json<Me>({ method: "GET", path: "/v1/me", replay: true })]);
    const found = list.find((organization) => organization.id === me.body.activeOrganizationId);
    if (!found) {
      throw new Error(`The key acts in ${me.body.activeOrganizationId}, which is not among its person's organizations.`);
    }
    return found;
  }

  /**
   * Makes a team, with the key's person as its owner. The key goes on acting where it was made:
   * a key for the team is made in the console, or with the CLI's agental org use.
   */
  async createTeam(name: string): Promise<Team> {
    return (await this.http.json<{ organization: Team }>({ method: "POST", path: "/v1/organizations", body: { kind: "team", name } })).body.organization;
  }

  /** Renames a team. Only an owner does. */
  async rename(id: string, name: string): Promise<Team> {
    return (await this.http.json<Team>({ method: "PATCH", path: this.path(id), body: { name }, replay: true })).body;
  }

  /**
   * How an organization's members must sign in to reach it: requireTwoFactor, and requireSso, whether everyone must
   * sign in through its single sign-on (Business). Every member reads it. Requiring single sign-on is turned on only by
   * an owner signed in through it whose account has two-factor sign-in on, in the console, and off by an owner signed
   * in with a code: never by a key.
   */
  async signInRules(id: string): Promise<SignInRules> {
    return (await this.http.json<SignInRules>({ method: "GET", path: `${this.path(id)}/sign-in-rules`, replay: true })).body;
  }

  /**
   * Requires two-factor sign-in of everyone in the organization: from the next request, anyone
   * in it whose account has it off, an owner included, is refused there while signed in, with
   * 403 two_factor_required, until they turn it on. API keys and what is running are not held.
   * Only an owner does, and one whose own account has two-factor on. A key cannot stop requiring it: an owner does, signed in, with a code.
   * With notice, it starts seven days from now, at the answer's startsAt: those without two-factor
   * are emailed now and reminded a day before, and nobody is refused until then. With notice false
   * while a notice runs, it starts at once; without the option a running notice is left as it is.
   * The day is never moved later.
   */
  async requireTwoFactor(id: string, options: { notice?: boolean } = {}): Promise<SignInRules> {
    return (await this.http.json<SignInRules>({ method: "PUT", path: `${this.path(id)}/sign-in-rules`, body: { requireTwoFactor: true, ...(options.notice === undefined ? {} : { notice: options.notice }) }, replay: true })).body;
  }

  /**
   * A team's single sign-on: its OIDC connection (never its client secret), its domains with the TXT record that proves
   * each, the redirect URI to give the app at the identity provider, and what the team's plan includes. Owners and
   * admins read it, and a key with members.read. There is no method to change it: an owner sets it up, proves its
   * domains and removes it in the console, signed in, since it changes how every member signs in; a key is refused.
   */
  async sso(id: string): Promise<Sso> {
    return (await this.http.json<Sso>({ method: "GET", path: `${this.path(id)}/sso`, replay: true })).body;
  }

  /**
   * A team's SCIM tokens, with the base URL its identity provider is given: each token's name, first characters and last
   * use, never the token itself, which is shown once, when an owner makes it in the console. Owners and admins read it, and a
   * key with members.read. There is no method to make or revoke one: an owner signed in does that in the console.
   */
  async scimTokens(id: string): Promise<ScimTokens> {
    return (await this.http.json<ScimTokens>({ method: "GET", path: `${this.path(id)}/sso/scim-tokens`, replay: true })).body;
  }

  /** A team's members, the earliest first. Every member reads them. */
  async members(id: string): Promise<Member[]> {
    return (await this.http.json<{ members: Member[] }>({ method: "GET", path: `${this.path(id)}/members`, replay: true })).body.members;
  }

  /** Changes a member's role: an owner any, an admin up to admin and never an owner's. */
  async setRole(id: string, userId: string, role: TeamRole): Promise<TeamRole> {
    const path = `${this.path(id)}/members/${encodeURIComponent(userId)}`;
    return (await this.http.json<{ userId: string; role: TeamRole }>({ method: "PATCH", path, body: { role }, replay: true })).body.role;
  }

  /**
   * Removes a member, or the key's person themself. The keys they made in the team go on
   * working, as a member's, unless revokeKeys revokes them in the same request.
   */
  async removeMember(id: string, userId: string, options: { revokeKeys?: boolean } = {}): Promise<{ revokedKeys: number }> {
    const path = `${this.path(id)}/members/${encodeURIComponent(userId)}`;
    const query = options.revokeKeys ? { revokeKeys: "true" } : {};
    return (await this.http.json<{ revokedKeys: number }>({ method: "DELETE", path, query })).body;
  }

  /** The invites of the team the key acts in, for its owners and admins. */
  async invites(): Promise<Invite[]> {
    return (await this.http.json<{ invites: Invite[] }>({ method: "GET", path: "/v1/invites", replay: true })).body.invites;
  }

  /** Invites an email address to the team the key acts in, as a member or an admin. The team's plan has to allow members. */
  async invite(email: string, options: { role?: "member" | "admin" } = {}): Promise<Invite> {
    return (await this.http.json<Invite>({ method: "POST", path: "/v1/invites", body: { email, role: options.role ?? "member" } })).body;
  }

  /** Revokes an open invite: its link answers 410 from then on. */
  async revokeInvite(inviteId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/invites/${encodeURIComponent(inviteId)}` });
  }

  private path(id: string): string {
    return `/v1/organizations/${encodeURIComponent(id)}`;
  }
}

/**
 * An Enterprise organization's own servers: added here, joined by running on the server the
 * line add gives, and placed on like agental's. Only an owner or an admin uses these, or is
 * refused with role_required. Adding a server and giving it a new join token also take an
 * Enterprise contract in its pilot or active (enterprise_required); the rest do not, so an
 * organization whose contract has ended can still read, drain and remove its servers.
 */
class Servers {
  constructor(private readonly http: Http) {}

  /** The organization's own servers. */
  async list(): Promise<Server[]> {
    return (await this.http.json<{ servers: Server[] }>({ method: "GET", path: "/v1/servers", replay: true })).body.servers;
  }

  /**
   * Adds a server by a label of your own, which no other server of the organization may have
   * (server_label_taken). It takes no sandbox until its agent joins: run join.installCommand as
   * root on it. disk is the disk for sandboxes, a path under /dev as /dev/nvme1n1, which has to hold
   * nothing; the line names it, and without it has /dev/DISK in its place, to put in by hand.
   * The token is given this once, and the request is sent once, so a lost answer is not sent
   * again: find the server by its label in list(), and give it another token with newJoinToken.
   */
  async add(label: string, options: { disk?: string } = {}): Promise<ServerToJoin> {
    const { body } = await this.http.json<ServerToJoin>({ method: "POST", path: "/v1/servers", body: { label, ...(options.disk === undefined ? {} : { disk: options.disk }) } });
    hidingShownOnce(body.join, "token", "installCommand");
    return body;
  }

  async get(id: string): Promise<Server> {
    return (await this.http.json<Server>({ method: "GET", path: this.path(id), replay: true })).body;
  }

  /**
   * How used a server was: its memory, CPU and disk, read every minute and kept 15 days, which
   * placement and offload go by. since and until are Dates, or ISO times in UTC ending in Z.
   * Without since, the 24 hours before until; without until, now.
   * everyMinutes is how many minutes a point covers; left out, 1 for a day or less, 5 for up to
   * 5 days, 15 past that. A window of too many points is refused with invalid_request.
   */
  async readings(id: string, window: { since?: string | Date; until?: string | Date; everyMinutes?: 1 | 5 | 15 | 60 } = {}): Promise<ServerReadings> {
    const query = { since: iso(window.since), until: iso(window.until), everyMinutes: window.everyMinutes?.toString() };
    return (await this.http.json<ServerReadings>({ method: "GET", path: `${this.path(id)}/readings`, query, replay: true })).body;
  }

  /**
   * A new join token for a server that has not joined; one that has is refused with
   * box_already_joined. The token it had stops working at once, so this is sent once. disk, as
   * for add, is put in the install line.
   */
  async newJoinToken(id: string, options: { disk?: string } = {}): Promise<ServerToJoin> {
    const { body } = await this.http.json<ServerToJoin>({ method: "POST", path: `${this.path(id)}/join-token`, ...(options.disk === undefined ? {} : { body: { disk: options.disk } }) });
    hidingShownOnce(body.join, "token", "installCommand");
    return body;
  }

  /** Takes a server out of placement: it takes no new sandbox. Nothing on it is stopped or moved. */
  async drain(id: string): Promise<Server> {
    return (await this.http.json<Server>({ method: "POST", path: `${this.path(id)}/drain`, replay: true })).body;
  }

  /** Puts a drained server back into placement: it takes new sandboxes again. A server opens by itself when it first joins. */
  async open(id: string): Promise<Server> {
    return (await this.http.json<Server>({ method: "POST", path: `${this.path(id)}/open`, replay: true })).body;
  }

  /**
   * Says a server is gone for good, once its agent has been away for 24 hours and it takes no
   * new sandbox (drain it first); before then it is refused with box_not_lost. This cannot be
   * undone: its sandboxes are said lost and are made again nowhere, and its agent's key stops
   * working. What is on its disks stays there. label is the server's, to confirm which one;
   * reason is kept, to be read back later. sandboxesWaiting are still being seen to, within a
   * few minutes. It is sent once: a second is refused with box_declared_lost.
   */
  async declareGone(id: string, confirm: { label: string; reason: string }): Promise<{ gone: true; sandboxesWaiting: number }> {
    const body = { label: confirm.label, reason: confirm.reason };
    return (await this.http.json<{ gone: true; sandboxesWaiting: number }>({ method: "POST", path: `${this.path(id)}/declare-gone`, body })).body;
  }

  /**
   * Removes a server that holds nothing: one with a sandbox, or a machine kept for a snapshot,
   * is refused with box_not_empty, and one that joined and does not answer with
   * box_unreachable. Then run uninstallCommand on it: your disks are left as they are.
   */
  async remove(id: string): Promise<{ removed: true; uninstallCommand: string }> {
    return (await this.http.json<{ removed: true; uninstallCommand: string }>({ method: "DELETE", path: this.path(id) })).body;
  }

  /**
   * The cores of the organization's servers, day by day for a month, as they are billed: each
   * day's joined cores by server, what the contract commits to, and the cores past it. month is
   * a calendar month, UTC, as "2026-11". Without it, the month running now: the cores
   * subscription's own month where one runs, as its invoice counts the days, else the calendar
   * month. A day with no server joined is left out.
   */
  async coreDays(month?: string): Promise<CoreDays> {
    return (await this.http.json<CoreDays>({ method: "GET", path: "/v1/core-days", query: { month }, replay: true })).body;
  }

  /**
   * Says the organization's key keyId, of its own bucket, is lost for good: no server of it holds
   * the key any more, and there is no copy. Every archive sealed under it is then lost, since
   * nobody, agental included, can open it: each such sandbox is said lost and cannot be started.
   * This cannot be undone. Refused with key_still_held while a server still holds the key: a
   * server's ownBucket.keyIds says which it holds.
   */
  async ownKeyLost(keyId: string): Promise<{ sandboxesLost: string[] }> {
    return (await this.http.json<{ sandboxesLost: string[] }>({ method: "POST", path: `/v1/own-bucket/keys/${encodeURIComponent(keyId)}/lost`, body: {} })).body;
  }

  private path(id: string): string {
    return `/v1/servers/${encodeURIComponent(id)}`;
  }
}

/**
 * Whether a new sandbox that names no region is made on agental's servers when none of the
 * organization's own has room under overPercent: how used, in memory, CPU or disk, a server of
 * its own may be and still take one. One whose size or image can run only on agental's servers is
 * made there too, even while the organization's own have room. For an owner or an admin of an Enterprise organization.
 */
class OffloadSetting {
  constructor(private readonly http: Http) {}

  async get(): Promise<Offload> {
    return (await this.http.json<Offload>({ method: "GET", path: "/v1/offload", replay: true })).body;
  }

  /** Turns offload on or off. overPercent left out stays as it was: 80 to begin with. */
  async set(setting: { enabled: boolean; overPercent?: number }): Promise<Offload> {
    return (await this.http.json<Offload>({ method: "PUT", path: "/v1/offload", body: setting, replay: true })).body;
  }

  /**
   * The sandboxes offload made on agental's servers because the organization's own were busy,
   * newest first, with when, their size and the line in force; count is how many in all. since is
   * a Date or an ISO time in UTC; left out, 7 days ago. limit is 1 to 500, 100 left out.
   */
  async sent(window: { since?: string | Date; limit?: number } = {}): Promise<OffloadSent> {
    const query = { since: iso(window.since), limit: window.limit?.toString() };
    return (await this.http.json<OffloadSent>({ method: "GET", path: "/v1/offload/sent", query, replay: true })).body;
  }

  /**
   * How busy the organization's own servers were together, as offload reads them, from the
   * readings kept 15 days: the fleet's load in points, and for each line how many times and
   * minutes it was at or over it. since and until are Dates or ISO times in UTC; without since,
   * the 7 days before until; without until, now. lines left out are 70 to 90 by 5 and the line
   * offload is set to. method says how it is worked out.
   */
  async load(window: { since?: string | Date; until?: string | Date; everyMinutes?: 1 | 5 | 15 | 60; lines?: number[] } = {}): Promise<OffloadLoad> {
    const query = { since: iso(window.since), until: iso(window.until), everyMinutes: window.everyMinutes?.toString(), lines: window.lines?.join(",") };
    return (await this.http.json<OffloadLoad>({ method: "GET", path: "/v1/offload/load", query, replay: true })).body;
  }
}

/**
 * When the organization's own servers take a new version of agental's agent: inside a weekly window,
 * or at once with none. A security release reaches them outside it too. For an owner or an admin
 * of an Enterprise organization.
 */
class UpdateWindowSetting {
  constructor(private readonly http: Http) {}

  async get(): Promise<UpdateWindow> {
    return (await this.http.json<UpdateWindow>({ method: "GET", path: "/v1/update-window", replay: true })).body;
  }

  /**
   * Sets the window: from hour (0 to 23, on the clock of timeZone, an IANA zone) on day, for hours
   * (1 to 12, 4 left out). null takes it away, so that the servers take a new agent at once.
   */
  async set(window: { day: "monday" | "tuesday" | "wednesday" | "thursday" | "friday" | "saturday" | "sunday"; hour: number; timeZone: string; hours?: number } | null): Promise<UpdateWindow> {
    return (await this.http.json<UpdateWindow>({ method: "PUT", path: "/v1/update-window", body: { window }, replay: true })).body;
  }
}

/**
 * The agental API.
 *
 * ```ts
 * const agental = new Agental(); // reads AGENTAL_API_KEY
 * const sandbox = await agental.sandboxes.create();
 * const { stdout } = await sandbox.exec("uname -a");
 * await sandbox.delete();
 * ```
 */
export class Agental {
  readonly sandboxes: Sandboxes;
  readonly snapshots: Snapshots;
  /** What sandboxes are made as and held to: a start, the variables and files every sandbox on one gets, and what it may reach. */
  readonly templates: Templates;
  /** Your organization's images, built from a Dockerfile that starts FROM agental, for sandboxes and templates to start from. */
  readonly images: Images;
  /** Your organization's buckets: files kept until you delete them, which the sandboxes of the templates that name them read and write as S3. */
  readonly buckets: Buckets;
  /** The account's API keys: what each may do, which sandboxes and templates it reaches, until when, and from where. */
  readonly apiKeys: ApiKeys;
  /** The account's secrets, sealed here before they are sent so that only agental's servers can open them: templates and sandboxes use them. */
  readonly secrets: AccountSecrets;
  /** The organization's SSH public keys, each logging in as root to the sandboxes of every template or of picked ones, and taken out of each once removed. */
  readonly sshKeys: OrgSshKeys;
  /** The organization's audit log: who did what in it (Business and Enterprise). */
  readonly auditLog: AuditLog;
  /** The account's Tailscale OAuth client, its secret sealed here: sandboxes join the account's tailnet with it. */
  readonly tailscale: Tailscale;
  /** The account's AI subscriptions (Claude, ChatGPT, Copilot, Grok Build), signed in on agental's servers and kept sealed: templates and sandboxes pick them per agent. */
  readonly subscriptions: Subscriptions;
  /** The account's connections to accounts at other services (GitHub, or through OAuth apps of yours), and your users': sandboxes act in them without ever holding the token. */
  readonly connections: Connections;
  /** The organizations the key's person is in, and the members and invites of a team. */
  readonly organizations: Organizations;
  /** Actions on many sandboxes at once: a preview fixes the set, a bulk action acts on exactly it. */
  readonly bulkActions: BulkActions;
  /** Commands that run in a sandbox on a timer, or when asked. */
  readonly jobs: Jobs;
  /** An Enterprise organization's own servers: added, joined, read, drained and removed, and the cores they are billed by. */
  readonly servers: Servers;
  /** Whether new sandboxes go to agental's servers when the organization's own are busy, and how busy that is. */
  readonly offload: OffloadSetting;
  /** When the organization's own servers take a new agent: a weekly window, or at once. */
  readonly updateWindow: UpdateWindowSetting;
  private readonly http: Http;

  constructor(options: AgentalOptions = {}) {
    this.http = new Http(options);
    this.sandboxes = new Sandboxes(this.http);
    this.snapshots = new Snapshots(this.http);
    this.templates = new Templates(this.http);
    this.images = new Images(this.http);
    this.buckets = new Buckets(this.http);
    this.apiKeys = new ApiKeys(this.http);
    this.secrets = new AccountSecrets(this.http, undefined, undefined, this.http.sealing);
    this.sshKeys = new OrgSshKeys(this.http);
    this.auditLog = new AuditLog(this.http);
    this.subscriptions = new Subscriptions(this.http, undefined, this.http.sealing);
    this.connections = new Connections(this.http, undefined, this.http.sealing);
    this.tailscale = new Tailscale(this.http, undefined, this.http.sealing);
    this.organizations = new Organizations(this.http);
    this.bulkActions = new BulkActions(this.http);
    this.jobs = new Jobs(this.http);
    this.servers = new Servers(this.http);
    this.offload = new OffloadSetting(this.http);
    this.updateWindow = new UpdateWindowSetting(this.http);
  }

  /** Every job's runs in the organization, the latest first: 100 unless limit says, at most 500; job (its id or name) and outcome narrow them. */
  async jobRuns(options: { limit?: number; job?: string; outcome?: JobRunOutcome } = {}): Promise<JobRun[]> {
    const query = { limit: options.limit?.toString(), job: options.job, outcome: options.outcome };
    return (await this.http.json<{ runs: JobRun[] }>({ method: "GET", path: "/v1/job-runs", query, replay: true })).body.runs;
  }

  /** The regions sandboxes can be made in now, the default first, with the sizes each has room for. */
  async regions(): Promise<Region[]> {
    return (await this.http.json<{ regions: Region[] }>({ method: "GET", path: "/v1/regions", replay: true })).body.regions;
  }

  /** Who the key belongs to: the account's id, name and address, its role, and whether it is closed. */
  async me(): Promise<Me> {
    return (await this.http.json<Me>({ method: "GET", path: "/v1/me", replay: true })).body;
  }

  /** Every port given an address, across the account's sandboxes that the key reaches. A sandbox's own are in its routes(). */
  async hostRoutes(): Promise<HostRoute[]> {
    return (await this.http.json<{ routes: HostRoute[] }>({ method: "GET", path: "/v1/endpoints", replay: true })).body.routes;
  }

  /** Hides a port's address: it answers not found from then on. There is no undoing it; give the port an address again instead. */
  async hideHostRoute(routeId: string): Promise<HostRoute> {
    return (await this.http.json<HostRoute>({ method: "POST", path: `/v1/endpoints/${encodeURIComponent(routeId)}/hide`, replay: true })).body;
  }

  /** Whether the organization's endpoints are counted, whether turning that on needs informed, and how many days figures are kept. */
  async organizationEndpointAnalytics(): Promise<OrganizationEndpointAnalytics> {
    return (await this.http.json<OrganizationEndpointAnalytics>({ method: "GET", path: "/v1/endpoint-analytics", replay: true })).body;
  }

  /**
   * Turns the organization's endpoint analytics on or off. Off deletes every endpoint's figures at once. On Enterprise or with a
   * server of your own, on is refused with 409 notice_required until informed is true. Show the full notice from that
   * response before passing informed. It describes traffic and visitor figures kept by agental, including page names,
   * retention limits and the 30-day error logs. The SDK never opts in for you.
   */
  async setOrganizationEndpointAnalytics(enabled: boolean, options: { informed?: boolean } = {}): Promise<OrganizationEndpointAnalytics> {
    const body = { enabled, ...(options.informed === undefined ? {} : { informed: options.informed }) };
    return (await this.http.json<OrganizationEndpointAnalytics>({ method: "PUT", path: "/v1/endpoint-analytics", body, replay: true })).body;
  }

  /** @deprecated The old name of organizationEndpointAnalytics(). */
  async organizationSiteAnalytics(): Promise<OrganizationEndpointAnalytics> {
    return await this.organizationEndpointAnalytics();
  }

  /** @deprecated The old name of setOrganizationEndpointAnalytics(). */
  async setOrganizationSiteAnalytics(enabled: boolean, options: { informed?: boolean } = {}): Promise<OrganizationEndpointAnalytics> {
    return await this.setOrganizationEndpointAnalytics(enabled, options);
  }

  /** The sizes on offer, the regions, and how many of your sandboxes are creating, running or stopped. */
  async sizes(): Promise<Catalog> {
    return (await this.http.json<Catalog>({ method: "GET", path: "/v1/sizes", replay: true })).body;
  }

  /**
   * Makes a size of your organization's own, used by its name wherever a size is asked. On an
   * Enterprise contract, by an owner or an admin. memoryGb is whole GiB, diskGb at least 20; where
   * left out is both when your organization has a server of its own, agental's otherwise. A size
   * never changes: a different shape is a new size, under a new name.
   */
  async createSize(size: NewCustomSize): Promise<CustomSize> {
    // Not replayed: a second try after a lost answer would be refused as size_name_taken.
    return (await this.http.json<CustomSize>({ method: "POST", path: "/v1/sizes", body: size })).body;
  }

  /**
   * Retires one of your organization's sizes: nothing new takes it from now, and what was made with
   * it keeps it. Its name stays taken. Refused as size_in_use while a template or a job makes
   * sandboxes of it.
   */
  async retireSize(name: string): Promise<CustomSize> {
    return (await this.http.json<CustomSize>({ method: "DELETE", path: `/v1/sizes/${encodeURIComponent(name)}`, replay: true })).body;
  }

  /** What applies to every account here: how many sandboxes, how long one runs, whether ports get public addresses. */
  async policy(): Promise<Policy> {
    const { body } = await this.http.json<Policy>({ method: "GET", path: "/v1/policy", replay: true });
    return { ...body, sandboxCapabilities: body.sandboxCapabilities === true, imageSecurity: body.imageSecurity ?? false, softwareUpdates: body.softwareUpdates ?? false };
  }

  /**
   * What is sold: the list price an hour of each size, the plans, the free one first, the
   * top-ups offered with what each adds, the range a top-up may be, and the free plan's monthly
   * allowance and what it runs at once before the account has paid. Each plan says how many people it
   * takes and how it is billed: prepaid, or postpaid (Business) with its usage fee. It needs no key.
   */
  async prices(): Promise<Prices> {
    return (await this.http.json<Prices>({ method: "GET", path: "/v1/billing/plans", replay: true })).body;
  }

  /**
   * Where the account stands: its plan, the free one included, what it has used this month at list price,
   * what is left of its credits, and whether it may run a sandbox. On the free plan, `free` says whether a
   * card is saved, whether the account has paid for anything, and its monthly allowance and how much of it is used. In a
   * month billed after it, Business's, `postpaid` says what the month's invoice comes to so far. Amounts are millionths of a US dollar.
   */
  async billing(): Promise<Billing> {
    return (await this.http.json<Billing>({ method: "GET", path: "/v1/billing", replay: true })).body;
  }

  /**
   * Starts a purchase, or a card saved, and gives the address of the page, for a person to
   * open: a plan; a top-up of credits that do not expire, any whole number of US dollars from
   * 15 to 100,000; or `{ card: true }`, which saves a card for the free plan and charges
   * nothing. Once the card is saved, the account has the free plan's monthly allowance, once a card, and may
   * run sandboxes; an account with a card saved already is refused with 409 card_saved.
   * A top-up adds exactly what it costs. An upgrade can charge the saved card at once.
   * If the bank needs confirmation, open the returned url. An upgrade takes effect once paid.
   * A plan change that needs no page returns null for url and true for changed.
   * To go back to the free plan, cancel the plan in the billing portal.
   */
  async checkout(purchase: { plan: "pro" | "business" } | { topUp: number } | { card: true }): Promise<Checkout> {
    return (await this.http.json<Checkout>({ method: "POST", path: "/v1/billing/checkout", body: purchase })).body;
  }

  /**
   * Sets the auto-reload, or turns it off with null: when the month's credits and the top-ups run
   * out, it charges the plan's default card or, if none is set, the account's default card.
   * The top-up is this many US dollars plus tax. Credits are added at once. We charge at
   * most three times a day and wait a day after a decline. A default card is required.
   */
  async setAutoReload(dollars: number | null): Promise<AutoReload> {
    return (await this.http.json<AutoReload>({ method: "PUT", path: "/v1/billing/auto-reload", body: { dollars } })).body;
  }

  /**
   * The account's invoices, newest first, read from the payment provider: a plan's months, top-ups
   * and auto-reloads, drafts left out. A paid one carries agental's own invoice: its number, euros
   * and the credit notes that correct it (its PDF by invoicePdf). 25 unless limit says otherwise,
   * 100 at most; pass a page's next as startingAfter for the page after it. An admin is given no
   * pageUrl or pdfUrl.
   */
  async invoices(options: { limit?: number; startingAfter?: string } = {}): Promise<BillingInvoices> {
    const query = { limit: options.limit === undefined ? undefined : String(options.limit), startingAfter: options.startingAfter };
    return (await this.http.json<BillingInvoices>({ method: "GET", path: "/v1/billing/invoices", query, replay: true })).body;
  }

  /** The PDF of one of agental's invoices or credit notes, by its 10-digit number, as it was made when it was issued. An owner's to read. */
  async invoicePdf(number: string): Promise<Uint8Array> {
    const response = await this.http.send({ method: "GET", path: `/v1/billing/invoices/${encodeURIComponent(number)}/pdf`, headers: { Accept: "application/pdf" }, replay: true });
    return new Uint8Array(await response.arrayBuffer());
  }

  /** Every invoice, newest first, read a page at a time as they are asked for. */
  async *allInvoices(options: { limit?: number } = {}): AsyncGenerator<BillingInvoice, void, void> {
    let startingAfter: string | undefined;
    for (;;) {
      const page = await this.invoices({ ...options, ...(startingAfter === undefined ? {} : { startingAfter }) });
      yield* page.invoices;
      if (page.next === null) {
        return;
      }
      startingAfter = page.next;
    }
  }

  /** The card the account pays with now, the one an auto-reload charges: its brand, last four, expiry and wallet, or null when no usable default card is available. */
  async card(): Promise<BillingCard> {
    return (await this.http.json<BillingCard>({ method: "GET", path: "/v1/billing/card", replay: true })).body;
  }

  /** Who the account's invoices are made out to: the email they go to, the name and address on them, and its tax ids. Null before it has bought anything. An owner's to read: an admin is refused with 403. */
  async billingDetails(): Promise<BillingDetails> {
    return (await this.http.json<BillingDetails>({ method: "GET", path: "/v1/billing/details", replay: true })).body;
  }

  /** The account's mail: the handle every address of its sandboxes carries, what its plan allows, and what it has had of that today. */
  async email(): Promise<AccountEmail> {
    return (await this.http.json<AccountEmail>({ method: "GET", path: "/v1/email", replay: true })).body;
  }

  /**
   * How close your account runs to its plan's limits. `now` is where it stands: how many units
   * it runs and may run at once (runningUnits; a tiny sandbox is 1, a small 2, a medium 4, a
   * large 8, an xlarge 16), what it started in the last 15 minutes against its free starts, what it has spent on burst
   * fees this month against its budget, and what one sandbox of each size would cost to start
   * now. Over the range, today (UTC) unless from and to say otherwise: what it ran against its
   * running count (series, atRunningCountMs), each burst, what did not start and why
   * (refused), and how fast what started ran (speed). A range covers 90 days at most.
   *
   * Where `now.enforced` is true, a create, fork or start past the running count throws an
   * `ApiError` 429 `running_limit_reached`; one past the free starts costs a burst fee,
   * and is refused with `burst_budget_reached` past the monthly budget.
   * On the free plan, until the account has paid for something (`now.unpaid`), the running
   * count is `free.unpaidUnits` of prices(). Amounts are millionths of a US dollar.
   */
  async limits(range: LimitsRange = {}): Promise<Limits> {
    const iso = (at: Date | string | undefined): string | undefined => (at instanceof Date ? at.toISOString() : at);
    const query = { from: iso(range.from), to: iso(range.to), step: range.step, range: range.range };
    return (await this.http.json<Limits>({ method: "GET", path: "/v1/limits", query, replay: true })).body;
  }

  /**
   * Your account's last full month priced on every plan: the same use at list price, each
   * plan's burst fees worked out again against its free starts, and its price and included
   * credits (Free: your allowance). Your own plan (yours) is the month as charged. A plan
   * that would have refused the month (outcome not_allowed, why: size, running_count,
   * members, budget), or any plan in a month whose creates or starts were refused (unknown),
   * has no amount. period is null where that month is not known whole. Amounts are
   * millionths of a US dollar, before tax.
   */
  async replayLastMonth(): Promise<PlanReplay> {
    return (await this.http.json<PlanReplay>({ method: "GET", path: "/v1/burst/replay", replay: true })).body;
  }

  /**
   * Sets the most the account spends on burst fees in a month, in millionths of a US dollar:
   * 0 refuses every start that would cost one. null gives it the default again,
   * defaultBudgetMicros. It answers with where the account stands now, as limits().now.
   */
  async setLimitsBudget(budgetMicros: number | null): Promise<LimitsNow> {
    return (await this.http.json<LimitsNow>({ method: "PUT", path: "/v1/limits/budget", body: { budgetMicros }, replay: true })).body;
  }

  /**
   * Whether the account may send sandboxes out through residential addresses, and what it
   * still needs: plan (Business or an Enterprise contract), card (one saved), use_case (setEgressUseCase()).
   * With what a GB costs, what it has spent this month, its budget, and why its residential
   * connections are refused now, if they are. Amounts are millionths of a US dollar.
   */
  async egress(): Promise<EgressAccount> {
    return (await this.http.json<EgressAccount>({ method: "GET", path: "/v1/egress", replay: true })).body;
  }

  /**
   * Tells us what the account's sandboxes will use residential addresses for, in a few
   * sentences (20 to 2,000 characters): said once for the whole account. Sent again, it
   * replaces what was sent. An owner's key only. Only where policy() says residentialEgress.
   */
  async setEgressUseCase(useCase: string): Promise<EgressAccount> {
    return (await this.http.json<EgressAccount>({ method: "PUT", path: "/v1/egress/use-case", body: { useCase }, replay: true })).body;
  }

  /**
   * Sets the most the account's residential traffic costs in a month, in millionths of a US
   * dollar: 0 refuses all of it. null gives it the default again, defaultBudgetMicros. An
   * owner's key only. Only where policy() says residentialEgress.
   */
  async setEgressBudget(budgetMicros: number | null): Promise<EgressAccount> {
    return (await this.http.json<EgressAccount>({ method: "PUT", path: "/v1/egress/budget", body: { budgetMicros }, replay: true })).body;
  }

  /**
   * Running time and what it comes to at the list price, by sandbox, by key, by day and by hour, and the mail of the same
   * window. With apiKeyId, one key or several, only the sandboxes those keys made, "console" standing for those made in
   * the console: the keys stay the whole account's. With sandboxId, one sandbox or several (at most 500), only those
   * sandboxes, keys and members included. On a busy account it has a line for every sandbox that ran: usageTotal() gives
   * the totals alone.
   */
  async usage(options: { since?: string | Date; until?: string | Date; apiKeyId?: string | string[]; sandboxId?: string | string[] } = {}): Promise<Usage> {
    const keys = options.apiKeyId;
    const sandboxes = options.sandboxId;
    const query = {
      since: iso(options.since),
      until: iso(options.until),
      apiKeyId: Array.isArray(keys) ? keys.join(",") : keys,
      sandboxId: Array.isArray(sandboxes) ? sandboxes.join(",") : sandboxes,
    };
    return (await this.http.json<Usage>({ method: "GET", path: "/v1/usage", query, replay: true })).body;
  }

  /**
   * The totals of usage() and nothing else: running time and its list cost, with stopped time, snapshots and mail. The
   * same size however many sandboxes ran. Without since, this UTC month to date. With apiKeyId or sandboxId, as usage()
   * narrows: with sandboxId, only those sandboxes' totals.
   */
  async usageTotal(options: { since?: string | Date; until?: string | Date; apiKeyId?: string | string[]; sandboxId?: string | string[] } = {}): Promise<UsageTotal> {
    const keys = options.apiKeyId;
    const sandboxes = options.sandboxId;
    const query = {
      since: iso(options.since),
      until: iso(options.until),
      apiKeyId: Array.isArray(keys) ? keys.join(",") : keys,
      sandboxId: Array.isArray(sandboxes) ? sandboxes.join(",") : sandboxes,
    };
    return (await this.http.json<UsageTotal>({ method: "GET", path: "/v1/usage/total", query, replay: true })).body;
  }

  /**
   * Usage by UTC day and nothing else: each day's running time and list cost, with stopped time, snapshots and mail beside
   * it, as usage() gives its days, and the snapshots kept. Lighter than usage() on a busy account. Without since, this
   * UTC month to date. With sandboxId, as usage() narrows: only those sandboxes' days.
   */
  async usageByDay(window: { since?: string | Date; until?: string | Date; sandboxId?: string | string[] } = {}): Promise<UsageDays> {
    const sandboxes = window.sandboxId;
    const query = { since: iso(window.since), until: iso(window.until), sandboxId: Array.isArray(sandboxes) ? sandboxes.join(",") : sandboxes };
    return (await this.http.json<UsageDays>({ method: "GET", path: "/v1/usage/days", query, replay: true })).body;
  }

  /**
   * What each of your sandboxes read at one moment: now, unless at says another. A sandbox
   * that was stopped then has a null reading, and so has one on a server that did not
   * answer, which complete says. Only where policy() says metrics.
   */
  async metrics(moment: { at?: string | Date } = {}): Promise<MetricsAtMoment> {
    return (await this.http.json<MetricsAtMoment>({ method: "GET", path: "/v1/metrics", query: { at: iso(moment.at) }, replay: true })).body;
  }

  /**
   * How many of your sandboxes were running at each step between two moments. Without
   * since, the last 24 hours. It is counted from the record of what ran, so it answers
   * wherever sandboxes run, and a sandbox deleted since is still counted.
   */
  async runningOverTime(window: { since?: string | Date; until?: string | Date; stepSeconds?: number } = {}): Promise<RunningOverTime> {
    const query = { since: iso(window.since), until: iso(window.until), stepSeconds: window.stepSeconds?.toString() };
    return (await this.http.json<RunningOverTime>({ method: "GET", path: "/v1/metrics/running", query, replay: true })).body;
  }

  /**
   * The OTLP/HTTP collector your sandboxes' metrics and lifecycle events are sent to, with
   * the names of its headers and how the last export went. Null when none is set. Only
   * where policy() says telemetry.
   */
  async getTelemetry(): Promise<Telemetry | null> {
    return (await this.http.json<{ telemetry: Telemetry | null }>({ method: "GET", path: "/v1/telemetry", replay: true })).body.telemetry;
  }

  /**
   * Sets the collector your sandboxes' metrics and lifecycle events are sent to, in place of
   * the one set before. endpoint is its base address, https on port 443 or 4318. headers are
   * sent with each export, such as the collector's API key, and their values are never
   * shown again. Nothing is sent now: testTelemetry() does that. From the next whole minute
   * it is sent the metrics every minute, and each event as it happens.
   */
  async setTelemetry(collector: { endpoint: string; headers?: Record<string, string> }): Promise<Telemetry> {
    const body = { endpoint: collector.endpoint, ...(collector.headers ? { headers: collector.headers } : {}) };
    return (await this.http.json<{ telemetry: Telemetry }>({ method: "PUT", path: "/v1/telemetry", body, replay: true })).body.telemetry;
  }

  /**
   * Sends your collector one empty export, with its headers, and says what it answered. ok
   * is false when it refused, did not answer in 10 seconds, or is at an address that is not
   * sent to. Nothing else is changed.
   */
  async testTelemetry(): Promise<TelemetryTest> {
    return (await this.http.json<TelemetryTest>({ method: "POST", path: "/v1/telemetry/test" })).body;
  }

  /** Removes your collector, with its headers, and nothing more is sent to it. When none is set it throws an ApiError with the status 404. */
  async deleteTelemetry(): Promise<void> {
    await this.http.send({ method: "DELETE", path: "/v1/telemetry" });
  }

  /**
   * The Claude Managed Agents self-hosted environments connected to your account. Each
   * session of one runs its tool calls in a sandbox of your own. Their keys and signing
   * secrets are never shown. Only where policy() says managedAgents.
   */
  async listClaudeConnections(): Promise<ClaudeConnection[]> {
    return (await this.http.json<{ data: ClaudeConnection[] }>({ method: "GET", path: "/v1/claude/connections", replay: true })).body.data;
  }

  /**
   * Connects a self-hosted environment from the Claude Console: its id, its environment key,
   * and, for a turn to start at once, its webhook's signing secret. The key and secret are
   * kept sealed and never shown again, and the key never goes into a sandbox. Each session
   * gets a sandbox on templateId (the account's default when left out), stopped between turns
   * and deleted once it has slept keepDays (7). Set the answer's webhookUrl as the
   * environment's webhook for session.status_run_started in the Claude Console.
   */
  async connectClaude(connection: { environmentId: string; environmentKey: string; webhookSecret?: string; templateId?: string | null; keepDays?: number }): Promise<ClaudeConnection> {
    return (await this.http.json<{ connection: ClaudeConnection }>({ method: "POST", path: "/v1/claude/connections", body: connection })).body.connection;
  }

  /** One connected environment. */
  async getClaudeConnection(id: string): Promise<ClaudeConnection> {
    return (await this.http.json<{ connection: ClaudeConnection }>({ method: "GET", path: `/v1/claude/connections/${encodeURIComponent(id)}`, replay: true })).body.connection;
  }

  /** The sessions of a connected environment that have run here, the latest active first: each one's sandbox, whether it runs or sleeps, when a sleeping one's sandbox is deleted, and why its last turn was not served. */
  async listClaudeSessions(id: string): Promise<ClaudeSession[]> {
    return (await this.http.json<{ data: ClaudeSession[] }>({ method: "GET", path: `/v1/claude/connections/${encodeURIComponent(id)}/sessions`, replay: true })).body.data;
  }

  /** Changes a connection: a new key or signing secret (null forgets it), another template (null for the default), or keepDays. What is left out stays as it was. */
  async updateClaudeConnection(id: string, change: { environmentKey?: string; webhookSecret?: string | null; templateId?: string | null; keepDays?: number }): Promise<ClaudeConnection> {
    return (await this.http.json<{ connection: ClaudeConnection }>({ method: "PATCH", path: `/v1/claude/connections/${encodeURIComponent(id)}`, body: change, replay: true })).body.connection;
  }

  /** Disconnects an environment: its key and signing secret are forgotten, and no more of its work is claimed. Its sessions' sandboxes are left as they are. */
  async disconnectClaude(id: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/claude/connections/${encodeURIComponent(id)}` });
  }

  /**
   * Preview runner sizes and capacity for a connected owner/name repository without starting jobs or changing settings.
   * Only eligible jobs in the sample count. Standard public GitHub runners have zero list cost.
   * Requires an owner's or admin's whole-organization account.admin key.
   */
  async auditRunsOnRepository(repository: string, options: CiAuditOptions = {}): Promise<CiAudit> {
    return (await this.http.json<CiAudit>({ method: "POST", path: "/v1/runs-on/audit", body: { ...options, repository } })).body;
  }

  /**
   * GitHub Actions jobs on sandboxes: each repository's pool, how many sandboxes of each size it
   * keeps and the template they are made on. available is false where jobs do not run on
   * sandboxes here. GitHub itself is connected in the console.
   */
  async runsOnRepositories(): Promise<RunsOnRepositories> {
    return (await this.http.json<RunsOnRepositories>({ method: "GET", path: "/v1/runs-on/repositories", replay: true })).body;
  }

  /**
   * Sets a repository's pool, given as owner/name: poolMax, 1 to 100 jobs of each size at once;
   * templateId, one of your templates; and size, what a plain runs-on: agental job gets. Each is
   * null for the default and left out to keep what was set. The template is used only where GitHub
   * says the repository is private and runs no workflows from fork pull requests.
   */
  async setRunsOnRepository(repository: string, settings: { poolMax?: number | null; templateId?: string | null; size?: "tiny" | "small" | "medium" | "large" | "xlarge" | null }): Promise<RunsOnRepository> {
    return (await this.http.json<RunsOnRepository>({ method: "PUT", path: `/v1/runs-on/repositories/${repoPath(repository)}`, body: settings, replay: true })).body;
  }

  /**
   * The organization's GitHub Actions jobs that asked for agental, newest first: of one repository
   * (owner/name) or all, heard of since a time, at most limit (1 to 500, 50 by default). Never older
   * than the history the organization keeps.
   */
  async runsOnJobs(options: { repository?: string; since?: string; limit?: number } = {}): Promise<RunsOnJobs> {
    const query = new URLSearchParams();
    if (options.repository !== undefined) query.set("repository", options.repository);
    if (options.since !== undefined) query.set("since", options.since);
    if (options.limit !== undefined) query.set("limit", String(options.limit));
    const search = query.size > 0 ? `?${query}` : "";
    return (await this.http.json<RunsOnJobs>({ method: "GET", path: `/v1/runs-on/jobs${search}`, replay: true })).body;
  }

  /**
   * What the sandboxes GitHub Actions jobs ran on came to, by repository, the costliest first: running time and its list
   * cost, with stopped time beside it. Without since, this UTC month to date.
   */
  async runsOnUsage(window: { since?: string | Date; until?: string | Date } = {}): Promise<RunsOnUsage> {
    const query = { since: iso(window.since), until: iso(window.until) };
    return (await this.http.json<RunsOnUsage>({ method: "GET", path: "/v1/runs-on/usage", query, replay: true })).body;
  }

  /** Puts a repository's pool back to the defaults. Its sandboxes are kept. When it has no settings it throws an ApiError with the status 404. */
  async resetRunsOnRepository(repository: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/runs-on/repositories/${repoPath(repository)}` });
  }

  /**
   * How long your sandboxes' history is kept: the output of their commands, their agent
   * conversations and their events. keepDays is 1, 7, 30 or 90, or null to keep it until the
   * sandbox is deleted; 30 until you choose. retained lists what is kept and how the period applies.
   */
  async getDataRetention(): Promise<DataRetention> {
    return (await this.http.json<DataRetention>({ method: "GET", path: "/v1/data-retention", replay: true })).body;
  }

  /**
   * Sets how long your sandboxes' history is kept: 1, 7, 30 or 90 days, or null until the
   * sandbox is deleted. A fixed period keeps explicitly saved episode results and their
   * output from command completion, even after sandbox deletion. A change immediately
   * removes results outside that period. Passing null immediately removes results from
   * deleted sandboxes. Other expired history goes within the hour. Deletions are final.
   */
  async setDataRetention(keepDays: 1 | 7 | 30 | 90 | null): Promise<DataRetention> {
    return (await this.http.json<DataRetention>({ method: "PATCH", path: "/v1/data-retention", body: { keepDays }, replay: true })).body;
  }

  /** The address your organization's billing emails are copied to, beside its owner, or null for none. An owner sets it in the console, Billing, and it gets nothing until its inbox confirms it. */
  async getBillingEmailCopy(): Promise<string | null> {
    return (await this.http.json<{ address: string | null }>({ method: "GET", path: "/v1/billing/email-copy", replay: true })).body.address;
  }

  /**
   * What needs your attention now, the most pressing first, each with where it is put right: stored data
   * due to be deleted, a sandbox failed, a job failing or paused by itself, a webhook failing or turned off, credits
   * running low, a CI pool too small. Worked out on each call; an empty list when nothing does. Billing items come only
   * to an owner or admin. New kinds are added as features are: read an unknown one by its title and detail.
   */
  async listInsights(): Promise<Insight[]> {
    return (await this.http.json<{ insights: Insight[] }>({ method: "GET", path: "/v1/insights", replay: true })).body.insights;
  }

  /** The webhooks your account's events are posted to, each with its tries of the last 30 days. Their secrets are not given. */
  async listWebhooks(): Promise<Webhook[]> {
    return (await this.http.json<{ webhooks: Webhook[] }>({ method: "GET", path: "/v1/webhooks", replay: true })).body.webhooks;
  }

  /**
   * Adds a webhook. url is posted each event it takes, and has to be on the public internet.
   * events names the kinds it takes, such as sandbox.stopped or limits.burst_ended, a group
   * of them by its name and .*, such as "limits.*", which takes the group's kinds added later
   * too, or "*" for every one and any added later, which is what it takes when events is left
   * out. A * anywhere else is refused. The answer holds
   * signingSecret, the one time it is given: each post's X-Agental-Signature is checked
   * against it with verifyWebhook. It is sent once, so a lost answer is not sent again.
   */
  async createWebhook(webhook: { url: string; events?: string[]; description?: string }): Promise<Webhook> {
    return hidingShownOnce((await this.http.json<Webhook>({ method: "POST", path: "/v1/webhooks", body: webhook })).body, "signingSecret");
  }

  /** One webhook, with its recent delivery attempts (up to 100 per page; pass `before: webhook.deliveriesNext` for older ones). */
  async getWebhook(id: string, options: { limit?: number; before?: string } = {}): Promise<Webhook> {
    const query: Record<string, string> = {};
    if (options.limit !== undefined) query["limit"] = String(options.limit);
    if (options.before !== undefined) query["before"] = options.before;
    return (
      await this.http.json<Webhook>({
        method: "GET",
        path: `/v1/webhooks/${encodeURIComponent(id)}`,
        ...(Object.keys(query).length > 0 ? { query } : {}),
        replay: true,
      })
    ).body;
  }

  /**
   * Changes a webhook's url, events or description, and keeps what is left out. A changed url
   * is used from the next try on. enabled turns it off (false) or on again (true), as
   * disableWebhook and enableWebhook do.
   */
  async updateWebhook(id: string, changes: { url?: string; events?: string[]; description?: string; enabled?: boolean }): Promise<Webhook> {
    return (await this.http.json<Webhook>({ method: "PATCH", path: `/v1/webhooks/${encodeURIComponent(id)}`, body: changes, replay: true })).body;
  }

  /**
   * Turns a webhook off: it is posted nothing, and the events still owed to it are given up.
   * A webhook also turns itself off when an event fails its last try and none of its tries
   * has been taken for 3 days; its disabledAt and disabledReason say when and why.
   */
  async disableWebhook(id: string): Promise<Webhook> {
    return await this.updateWebhook(id, { enabled: false });
  }

  /** Turns a webhook on again. It is posted the events made from now on; none given up while it was off is sent. */
  async enableWebhook(id: string): Promise<Webhook> {
    return await this.updateWebhook(id, { enabled: true });
  }

  /** Gives a webhook a new signing secret, in its signingSecret, once. The old one stops working at once. */
  async rotateWebhookSecret(id: string): Promise<Webhook> {
    return hidingShownOnce((await this.http.json<Webhook>({ method: "POST", path: `/v1/webhooks/${encodeURIComponent(id)}/rotate` })).body, "signingSecret");
  }

  /** Deletes a webhook, the events still owed to it, and its tries. */
  async deleteWebhook(id: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/webhooks/${encodeURIComponent(id)}` });
  }

  /**
   * What agental keeps about your account and the person behind it: the account, its keys by
   * name, billing, payments, usage, and what it has made. Secrets are named, never given. It
   * needs a key made in your own organization: one made in a team is refused with
   * session_required. Your sessions and your keys in teams are only in the export you download
   * signed in to the console, and only there can you close your account.
   */
  async exportAccount(): Promise<AccountExport> {
    return (await this.http.json<AccountExport>({ method: "GET", path: "/v1/me/export", replay: true })).body;
  }
}

/** owner/name as a path: each part encoded, the slash between them kept. */
function repoPath(repository: string): string {
  const [owner, name, ...rest] = repository.split("/");
  if (!owner || !name || rest.length > 0) {
    throw new TypeError(`A repository is owner/name, as acme/app, and not ${JSON.stringify(repository)}.`);
  }
  return `${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
}
