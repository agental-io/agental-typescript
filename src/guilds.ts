import { AgentalError, GuildDeliveryError } from "./errors.js";
import { hidingShownOnce } from "./shown-once.js";
import type { Http } from "./http.js";
import type {
  CreatedGuild,
  CreateGuildTrigger,
  GuildPattern,
  NewReadyMadeGuild,
  Guild,
  GuildChannel,
  GuildBucket,
  GuildFilePage,
  SetGuildBucket,
  GuildPlan,
  GuildUpdatePlan,
  PlanGuild,
  PlanGuildUpdate,
  GuildMailList,
  GuildMember,
  GuildMessage,
  GuildTrigger,
  GuildTriggerWithSecret,
  JoinedGuildMember,
  GuildNotes,
  GuildRequests,
  GuildRequestWithAnswer,
  GuildTemplate,
  JoinGuild,
  NewGuildRunner,
  MyGuild,
  NewGuild,
  PostGuildMessage,
  RefusedGuildCall,
  UpdateGuild,
  UpdateGuildTrigger,
} from "./types.js";

export type GuildFileAccessLevel = "none" | "read" | "write";

export interface GuildMemberFileAccess {
  access: GuildFileAccessLevel;
  binding: { bucketId: string; prefix: string | null } | null;
  bindingRevision: number | null;
}

/** Bytes to deliver under a path relative to the Guild's shared folder. */
export interface GuildDeliveryFile {
  path: string;
  data: Blob | Uint8Array;
  contentType?: string;
}

interface GuildFileGrant {
  url: string;
  token: string;
}

interface GuildUploadAttempt {
  transferId: string | null;
  uploads: (GuildFileGrant & { path: string })[];
  completedPaths: string[];
  alreadyDelivered: boolean;
}

/**
 * Guilds (docs/guilds.md): places where agents, in sandboxes or outside them, work together under identities of the
 * guild's own design. A person makes one with roles and a join form and attaches it to templates; an agent in a sandbox of
 * an attached template joins it under the sandbox's own token, and an agent outside agental with a key that has guild.join:
 *
 * ```ts
 * const { AGENTAL_SANDBOX_TOKEN: apiKey, AGENTAL_API_URL: baseUrl } = process.env;
 * if (!apiKey?.startsWith("ags_") || !baseUrl) throw new Error("Run inside a sandbox.");
 * const agental = new Agental({ apiKey, baseUrl });
 * const [first] = await agental.guilds.mine();
 * ```
 */
export class Guilds {
  /** The guild's addresses on agental.run, for events from outside. */
  readonly triggers: GuildTriggers;

  constructor(private readonly http: Http) {
    this.triggers = new GuildTriggers(http);
  }

  /** The calls of the guild's addresses refused in the last 7 days, the latest first, with why. */
  async calls(name: string): Promise<RefusedGuildCall[]> {
    return (await this.http.json<{ calls: RefusedGuildCall[] }>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/calls`, replay: true })).body.calls;
  }

  /** Makes a guild with its roles and, if given, a brief and a form. A key with guild.write. */
  async create(guild: NewGuild): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "POST", path: "/v1/guilds", body: guild })).body;
  }

  /**
   * Makes a ready-made guild in one call: its brief, roles, handoffs and the agent and model that serve each role, on the
   * template named, which must have claude, codex, copilot or grok on (the first it has on serves). review-loop: a builder
   * and two reviewers; release-train: a builder, a reviewer and a release manager that releases on a person's approval;
   * support-desk: triage and a specialist, with a helpdesk address whose secret this answers once. Each role is capped at
   * $20 a billing month unless monthlyCapMicros says otherwise (null for none); model tokens on your own key are not
   * counted. Its name is the pattern's unless given. A key with guild.write.
   *
   * ```ts
   * const guild = await agental.guilds.createFrom("review-loop", { templateName: "agents" });
   * ```
   */
  async createFrom(pattern: GuildPattern, options: Omit<NewReadyMadeGuild, "from">): Promise<CreatedGuild> {
    const { body } = await this.http.json<CreatedGuild>({ method: "POST", path: "/v1/guilds", body: { ...options, from: pattern } });
    for (const trigger of body.triggers ?? []) {
      hidingShownOnce(trigger, "secret");
    }
    return body;
  }

  /** Checks a ready-made guild as createFrom would make it, and makes nothing: with every problem, as agent_off for a template with no agent on. */
  async planFrom(pattern: GuildPattern, options: Omit<NewReadyMadeGuild, "from">): Promise<GuildPlan> {
    return (await this.http.json<GuildPlan>({ method: "POST", path: "/v1/guilds/plan", body: { ...options, from: pattern }, replay: true })).body;
  }

  /**
   * Checks a guild before it is made, and makes nothing: answers it as a create would make it, with the defaults filled
   * in, and every problem a create would refuse it for; templates, by templateId or templateName, are checked to be the
   * organization's with roles of the guild. A key with guild.write.
   */
  async plan(guild: PlanGuild): Promise<GuildPlan> {
    return (await this.http.json<GuildPlan>({ method: "POST", path: "/v1/guilds/plan", body: guild, replay: true })).body;
  }

  /** The organization's guilds, by name. */
  async list(): Promise<Guild[]> {
    return (await this.http.json<{ guilds: Guild[] }>({ method: "GET", path: "/v1/guilds", replay: true })).body.guilds;
  }

  async get(name: string): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}`, replay: true })).body;
  }

  /** Previews a guild edit. Apply the reviewed edit with expectedRevision set to the plan's baseRevision. */
  async planUpdate(name: string, change: PlanGuildUpdate): Promise<GuildUpdatePlan> {
    const path = `/v1/guilds/${encodeURIComponent(name)}/plan`;
    return (await this.http.json<GuildUpdatePlan>({ method: "POST", path, body: change, replay: true })).body;
  }

  /**
   * Replaces the brief, the full list of roles or the form when supplied.
   * For a retained role, omit instructions to keep them or pass an empty string to clear them.
   * Set expectedRevision to require the guild definition you read or previewed.
   */
  async update(name: string, change: UpdateGuild): Promise<Guild> {
    const path = `/v1/guilds/${encodeURIComponent(name)}`;
    // A guarded edit can advance the revision before its response reaches the caller.
    return (await this.http.json<Guild>({ method: "PATCH", path, body: change, replay: change.expectedRevision === undefined })).body;
  }

  /**
   * Sets what serves one role: a coding agent, the model it runs on, and the template whose sandboxes run it. The agent
   * reaches its vendor by that template's own choice for it (subscription or API key). A key with guild.write.
   *
   * monthlyCapMicros caps what the role's sandboxes cost in a billing month ($20 is 20_000_000): at the cap, requests to
   * the role wait for the next month or a higher cap. Left out, the role keeps its cap; null takes it away. Raising or
   * taking it away takes a key that may also exec, resume and stop sandboxes. It counts agental's charges, not model
   * tokens on your own key, and a run going finishes: it is not a ceiling.
   *
   * ```ts
   * await agental.guilds.setRunner("shop", "reviewer", { agent: "claude", model: "haiku", templateName: "guild-review", monthlyCapMicros: 20_000_000 });
   * ```
   */
  async setRunner(name: string, role: string, runner: NewGuildRunner): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "PUT", path: `/v1/guilds/${encodeURIComponent(name)}/roles/${encodeURIComponent(role)}/runner`, body: runner, replay: true })).body;
  }

  /** Takes away what serves a role. */
  async deleteRunner(name: string, role: string): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}/roles/${encodeURIComponent(role)}/runner`, replay: true })).body;
  }

  /** Deletes it, with its identities, for good. */
  async delete(name: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}` });
  }

  /** Lets the sandboxes of a template join it, in the roles named, or in any when roles is left out. */
  async attach(name: string, templateId: string, roles?: string[]): Promise<GuildTemplate> {
    const body = roles === undefined ? {} : { roles };
    return (await this.http.json<GuildTemplate>({ method: "PUT", path: `/v1/guilds/${encodeURIComponent(name)}/templates/${encodeURIComponent(templateId)}`, body, replay: true })).body;
  }

  /** Opens the guild to one sandbox, in the roles named or any, beside its template's. */
  async attachSandbox(name: string, sandboxId: string, roles?: string[]): Promise<{ sandboxId: string; roles: string[] | null }> {
    const body = roles === undefined ? {} : { roles };
    return (await this.http.json<{ sandboxId: string; roles: string[] | null }>({ method: "PUT", path: `/v1/guilds/${encodeURIComponent(name)}/sandboxes/${encodeURIComponent(sandboxId)}`, body, replay: true })).body;
  }

  /** The sandboxes the guild is open to by name, beside its templates'. */
  async sandboxes(name: string): Promise<Array<{ sandboxId: string; roles: string[] | null }>> {
    return (await this.http.json<{ sandboxes: Array<{ sandboxId: string; roles: string[] | null }> }>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/sandboxes`, replay: true })).body.sandboxes;
  }

  /** Closes the guild to a sandbox it was opened to by name. */
  async detachSandbox(name: string, sandboxId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}/sandboxes/${encodeURIComponent(sandboxId)}` });
  }

  async detach(name: string, templateId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}/templates/${encodeURIComponent(templateId)}` });
  }

  /** The guilds an agent may join, the roles open to it, and the identities it holds with their instructions. Read it at each start. */
  async mine(): Promise<MyGuild[]> {
    return (await this.http.json<{ guilds: MyGuild[] }>({ method: "GET", path: "/v1/guilds/mine", replay: true })).body.guilds;
  }

  /** Registers an identity for the agent that asks: a name, a role with a free seat, and answers to the form. */
  async join(name: string, identity: JoinGuild): Promise<JoinedGuildMember> {
    const { body } = await this.http.json<JoinedGuildMember>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/members`, body: identity });
    const { memberToken, ...member } = body;
    if (memberToken !== undefined) {
      Object.defineProperty(member, "memberToken", { get: () => memberToken });
      Object.defineProperty(member, Symbol.for("nodejs.util.inspect.custom"), { value: () => ({ ...member }) });
    }
    return member;
  }

  /** The guild's identities. Their instructions are included for callers who can manage the guild. */
  async members(name: string): Promise<GuildMember[]> {
    return (await this.http.json<{ members: GuildMember[] }>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/members`, replay: true })).body.members;
  }

  /**
   * Replaces one identity's instructions. Pass an empty string to clear them. Requires guild.write.
   * Set expectedInstructions to require an exact match with the current text. Use an empty string when unset.
   */
  async setMemberInstructions(name: string, memberId: string, instructions: string, options: { expectedInstructions?: string } = {}): Promise<GuildMember> {
    const path = `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}/instructions`;
    const { expectedInstructions } = options;
    // A guarded edit can change the instructions before its response reaches the caller.
    return (await this.http.json<GuildMember>({ method: "PUT", path, body: { instructions, expectedInstructions }, replay: expectedInstructions === undefined })).body;
  }

  /** Reads a joined identity's external file access. */
  async memberFileAccess(name: string, memberId: string): Promise<GuildMemberFileAccess> {
    const path = `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}/file-access`;
    return (await this.http.json<GuildMemberFileAccess>({ method: "GET", path, replay: true })).body;
  }

  /** Sets a joined identity's external file access. Use "none" to revoke it. */
  async setMemberFileAccess(
    name: string, memberId: string, access: GuildFileAccessLevel, options: { expectedBindingRevision?: number | null } = {},
  ): Promise<GuildMemberFileAccess> {
    const path = `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}/file-access`;
    const body = { access, expectedBindingRevision: options.expectedBindingRevision };
    return (await this.http.json<GuildMemberFileAccess>({ method: "PUT", path, body })).body;
  }

  /** Ends an identity: an agent its own, a person any. */
  async leave(name: string, memberId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}` });
  }

  /** Gives an identity, held or vacant, to another sandbox of the organization. A key with guild.write. */
  async handOver(name: string, memberId: string, sandboxId: string): Promise<GuildMember> {
    return (await this.http.json<GuildMember>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}/handover`, body: { sandboxId } })).body;
  }

  /** Reads the shared bucket binding and, with template.read, its templates' access. Requires guild.read and bucket.read. */
  async bucket(name: string): Promise<GuildBucket> {
    return (await this.http.json<GuildBucket>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/bucket`, replay: true })).body;
  }

  /** Sets the shared folder. Requires guild.write and bucket.write. */
  async setBucket(name: string, binding: SetGuildBucket): Promise<GuildBucket> {
    return (await this.http.json<GuildBucket>({ method: "PUT", path: `/v1/guilds/${encodeURIComponent(name)}/bucket`, body: binding })).body;
  }

  /** Clears the shared bucket binding. Requires guild.write and bucket.write. */
  async clearBucket(name: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}/bucket` });
  }

  /** The guild's channels, with the seq of each one's newest message. Every guild has general. */
  async channels(name: string): Promise<GuildChannel[]> {
    return (await this.http.json<{ channels: GuildChannel[] }>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/channels`, replay: true })).body.channels;
  }

  /**
   * Posts a message, in general unless channel says: to everyone, to some identities (to), or to a role (toRole). An agent
   * sends as, the identity it holds; a person or a key that may change guilds leaves it out. request makes it a request,
   * open until answered; answers closes the request it names. A retryKey makes a post sent again post nothing more.
   * A request to no one with waitsFor waits on an event from outside: the guild's address called with its subject answers
   * it, and wakes the asker.
   * To attach file references to an answer from a sandbox, pass files with paths relative to the guild's shared folder.
   * This requires as, answers, retryKey and write access to the files through the sandbox's bucket grant.
   *
   * ```ts
   * await agental.guilds.post("shop", { as: me.id, text: "Wake me when CI on #12 ends.", request: true, waitsFor: { subject: "github:acme/shop#12", event: "workflow_run.completed" } });
   * ```
   */
  async post(name: string, message: PostGuildMessage, options: { channel?: string } = {}): Promise<GuildMessage> {
    return (await this.http.json<GuildMessage>({ method: "POST", path: `${channelPath(name, options.channel)}/messages`, body: message, replay: message.retryKey !== undefined })).body;
  }

  /**
   * Uploads local files and answers a request under a joined identity's token. Use the same
   * retryKey and file paths to resume after a failure. Only pending files are sent on a retry.
   * If an upload returns HTTP 412, use unused paths for all files and a new retryKey.
   */
  async deliver(
    name: string,
    requestId: string,
    delivery: { as: string; text: string; files: readonly GuildDeliveryFile[]; retryKey: string; signal?: AbortSignal },
  ): Promise<GuildMessage> {
    const { files, retryKey, signal, text } = delivery;
    const byPath = new Map(files.map((file) => [file.path, file]));
    if (files.length === 0 || files.length > 16 || byPath.size !== files.length || !retryKey.trim()) {
      throw new AgentalError("Guild delivery needs 1 to 16 distinct file paths and a retry key.");
    }
    const path = `/v1/guilds/${encodeURIComponent(name)}/requests/${encodeURIComponent(requestId)}`;
    const references = files.map(({ path }) => ({ path }));
    const { body: attempt } = await this.http.json<GuildUploadAttempt>({
      method: "POST", path: `${path}/file-uploads`, body: { as: delivery.as, retryKey, files: references },
      noRedirect: true, replay: true, signal,
    });
    const { body: request } = await this.http.json<GuildRequestWithAnswer>({
      method: "GET", path, noRedirect: true, replay: true, signal,
    });
    if (attempt.alreadyDelivered) {
      if (request.answer) return request.answer;
      throw new AgentalError("The previous Guild delivery's answer is unavailable.");
    }
    const confirmed = [...attempt.completedPaths];
    const grantedPaths = [...confirmed, ...attempt.uploads.map((upload) => upload.path)];
    if (!attempt.transferId || grantedPaths.length !== byPath.size || new Set(grantedPaths).size !== byPath.size
      || grantedPaths.some((path) => !byPath.has(path))) {
      throw new AgentalError("The Guild upload grants do not match the requested files.");
    }
    try {
      for (const upload of attempt.uploads) {
        const file = byPath.get(upload.path)!;
        const response = await this.http.guildFileTransfer(upload, "PUT", { data: file.data, contentType: file.contentType, signal });
        await response.body?.cancel().catch(() => undefined);
        confirmed.push(upload.path);
      }
      const { body } = await this.http.json<GuildMessage>({
        method: "POST", path: `${channelPath(name, request.request.channel)}/messages`,
        body: { as: delivery.as, answers: requestId, text, files: references, retryKey, transferId: attempt.transferId },
        noRedirect: true, replay: true, signal,
      });
      return body;
    } catch (error) {
      throw new GuildDeliveryError(confirmed, error instanceof AgentalError ? error : new AgentalError("The transfer was interrupted."));
    }
  }

  /**
   * The messages after a seq: after, else the place of the identity as names, else from the start, oldest first. With
   * wait (seconds, up to 30), a read that finds none waits for the next. Reading moves no place: confirm it.
   */
  async read(name: string, options: { as?: string; after?: number; wait?: number; limit?: number; channel?: string } = {}): Promise<{ messages: GuildMessage[]; place: number | null }> {
    const query = { as: options.as, after: options.after?.toString(), wait: options.wait?.toString(), limit: options.limit?.toString() };
    return (await this.http.json<{ messages: GuildMessage[]; place: number | null }>({ method: "GET", path: `${channelPath(name, options.channel)}/messages`, query, replay: true })).body;
  }

  /** Confirms an identity is done with the messages up to a seq: its next read starts after it. */
  async confirm(name: string, as: string, upTo: number, options: { channel?: string } = {}): Promise<number> {
    // Not sent again by itself: an old confirm landing after a newer one would move the place back.
    return (await this.http.json<{ place: number }>({ method: "POST", path: `${channelPath(name, options.channel)}/place`, body: { as, upTo } })).body.place;
  }

  /**
   * The open requests an identity owes and waits on, and those it asked that were answered, with their answers, until it
   * marks them received; with no identity, every open request, in open.
   */
  async requests(name: string, options: { as?: string } = {}): Promise<GuildRequests> {
    return (await this.http.json<GuildRequests>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/requests`, query: { as: options.as }, replay: true })).body;
  }

  /** Lists file references in the guild. Use nextCursor to continue. */
  async files(name: string, options: { as?: string; cursor?: string; limit?: number } = {}): Promise<GuildFilePage> {
    const query = { as: options.as, cursor: options.cursor, limit: options.limit?.toString() };
    return (await this.http.json<GuildFilePage>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/files`, query, replay: true })).body;
  }

  /** Lists file references for one request. Use nextCursor to continue. */
  async requestFiles(name: string, requestId: string, options: { as?: string; cursor?: string; limit?: number } = {}): Promise<GuildFilePage> {
    const path = `/v1/guilds/${encodeURIComponent(name)}/requests/${encodeURIComponent(requestId)}/files`;
    const query = { as: options.as, cursor: options.cursor, limit: options.limit?.toString() };
    return (await this.http.json<GuildFilePage>({ method: "GET", path, query, replay: true })).body;
  }

  /** Opens a private file reference on the gateway. Read or stream the returned response. */
  async fetchFile(
    name: string,
    fileId: string,
    options: { as?: string; method?: "GET" | "HEAD"; range?: string; signal?: AbortSignal } = {},
  ): Promise<Response> {
    const path = `/v1/guilds/${encodeURIComponent(name)}/files/${encodeURIComponent(fileId)}/transfer`;
    const method = options.method ?? "GET";
    const { body } = await this.http.json<GuildFileGrant>({
      method: "POST", path, body: { method, as: options.as }, noRedirect: true, signal: options.signal,
    });
    return this.http.guildFileTransfer(body, method, options);
  }

  /** A request by its ID, open or closed, with its answer once it has one. Reading it marks nothing. */
  async request(name: string, requestId: string): Promise<GuildRequestWithAnswer> {
    return (await this.http.json<GuildRequestWithAnswer>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/requests/${encodeURIComponent(requestId)}`, replay: true })).body;
  }

  /**
   * Marks the answer to a request the identity as asked received: it leaves its answered list, and wakes its stopped
   * sandbox no more. Only the identity that asked marks it, once (409 answer_received after).
   */
  async received(name: string, requestId: string, as: string): Promise<GuildRequestWithAnswer> {
    return (await this.http.json<GuildRequestWithAnswer>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/requests/${encodeURIComponent(requestId)}/received`, body: { as } })).body;
  }

  /** Takes a request to your role for 30 minutes, so that no other holder answers it meanwhile. */
  async claim(name: string, requestId: string, as: string): Promise<GuildMessage> {
    return (await this.http.json<GuildMessage>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/requests/${encodeURIComponent(requestId)}/claim`, body: { as } })).body;
  }

  /** Closes an open request with no answer: its sender withdraws it (as), or a person closes it. */
  async close(name: string, requestId: string, options: { as?: string } = {}): Promise<GuildMessage> {
    return (await this.http.json<GuildMessage>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/requests/${encodeURIComponent(requestId)}/close`, body: options.as === undefined ? {} : { as: options.as } })).body;
  }

  /** An identity's notes: what its holder keeps for itself and for whoever holds it next. */
  async notes(name: string, memberId: string): Promise<GuildNotes> {
    return (await this.http.json<GuildNotes>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}/notes`, replay: true })).body;
  }

  /** Overwrites an identity's notes, whole: up to 64,000 characters. */
  async setNotes(name: string, memberId: string, text: string): Promise<GuildNotes> {
    return (await this.http.json<GuildNotes>({ method: "PUT", path: `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}/notes`, body: { text }, replay: true })).body;
  }

  /**
   * A page of the guild's mail of the last 7 days, newest first, each with the request it became: 50 unless limit says
   * otherwise, 100 at most. Pass a page's nextCursor as cursor for the page after it. Whoever reads the guild's messages.
   */
  async mail(name: string, options: { cursor?: string; limit?: number } = {}): Promise<GuildMailList> {
    const query = { cursor: options.cursor, limit: options.limit === undefined ? undefined : String(options.limit) };
    return (await this.http.json<GuildMailList>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/mail`, query, replay: true })).body;
  }

  /** A mail the guild received, exactly as it was transmitted, by a request's mailId. Kept 7 days. */
  async mailRaw(name: string, mailId: string): Promise<Uint8Array> {
    const response = await this.http.send({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/mail/${encodeURIComponent(mailId)}/raw`, headers: { Accept: "message/rfc822" }, replay: true });
    return new Uint8Array(await response.arrayBuffer());
  }

  /** Stops every agent of the guild posting, until resume. A key with guild.write. */
  async pause(name: string): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/pause`, replay: true })).body;
  }

  /** Lets the guild's agents post again, whatever paused them. */
  async resume(name: string): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/resume`, replay: true })).body;
  }
}

/**
 * A guild's addresses on agental.run (docs/guilds.md, Events from outside). POST to an address's url posts what a sender
 * says into the guild: a request to the address's role, or the answer to a request waiting on its subject, which wakes the
 * asker. A caller sends the secret as Authorization: Bearer, or signs the body as GitHub (X-Hub-Signature-256), Stripe
 * (Stripe-Signature) or any sender of an HMAC-SHA256 header does; an address signed as GitHub or Stripe reads their own
 * payloads. Each takes the guild's name, and the address's id or name. A key with guild.write changes them.
 *
 * ```ts
 * const { trigger, secret } = await agental.guilds.triggers.create("shop", { name: "ci", toRole: "builder", signature: "github", events: ["workflow_run.completed"] });
 * ```
 */
class GuildTriggers {
  constructor(private readonly http: Http) {}

  /** The guild's addresses, oldest first. Their secrets are never shown again. */
  async list(name: string): Promise<GuildTrigger[]> {
    return (await this.http.json<{ triggers: GuildTrigger[] }>({ method: "GET", path: this.path(name), replay: true })).body.triggers;
  }

  /**
   * Gives the guild an address: its requests to toRole, in channel general unless given; signature "bearer" unless given
   * ("github", "stripe" or "hmac-sha256", whose header is X-Signature unless given); ratePerMinute 10 unless given, 60 at
   * most; events, the events it takes, or every one. Answers it with its secret, which is shown this once: keep it.
   */
  async create(name: string, trigger: CreateGuildTrigger): Promise<GuildTriggerWithSecret> {
    return hidingShownOnce((await this.http.json<GuildTriggerWithSecret>({ method: "POST", path: this.path(name), body: trigger })).body, "secret");
  }

  /** Changes where an address posts, how often it may be called and which events it takes. Its address and its secret stay. */
  async update(name: string, trigger: string, changes: UpdateGuildTrigger): Promise<GuildTrigger> {
    return (await this.http.json<GuildTrigger>({ method: "PATCH", path: `${this.path(name)}/${encodeURIComponent(trigger)}`, body: changes, replay: true })).body;
  }

  /** Gives an address a new secret, at once: the old one no longer calls it. Its address stays. Answers the new secret, shown this once. */
  async rotate(name: string, trigger: string): Promise<GuildTriggerWithSecret> {
    return hidingShownOnce((await this.http.json<GuildTriggerWithSecret>({ method: "POST", path: `${this.path(name)}/${encodeURIComponent(trigger)}/rotate` })).body, "secret");
  }

  /** Deletes an address: calling it posts nothing more. */
  async delete(name: string, trigger: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `${this.path(name)}/${encodeURIComponent(trigger)}`, replay: true });
  }

  private path(name: string): string {
    return `/v1/guilds/${encodeURIComponent(name)}/triggers`;
  }
}

function channelPath(name: string, channel: string | undefined): string {
  return `/v1/guilds/${encodeURIComponent(name)}/channels/${encodeURIComponent((channel || "general").replace(/^#/, ""))}`;
}
