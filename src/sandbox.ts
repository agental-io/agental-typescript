import { DataPlaneSession } from "./data-plane.js";
import { AgentalError, AgentSilentError, ApiError, ConnectionError, ProxyError, TimeoutError } from "./errors.js";
import { sleep, tagSegment, type Http } from "./http.js";
import { Secrets, type Template } from "./template.js";
import { KEPT_TERMINAL_ID, Terminal, terminalKeep, terminalPkce, terminalSize, type TerminalOptions, type TerminalTicket } from "./terminal.js";
import type {
  BrowserState,
  CapabilityGrants,
  CapabilityPolicy,
  CreateCapabilities,
  SandboxCapabilities,
  SshKey,
  SshState,
  Command,
  DataPlaneConnectOptions,
  SandboxE2ETunnel,
  DesktopLink,
  DesktopScreenshot,
  DesktopTree,
  DesktopState,
  EmailMessage,
  EmailMessageList,
  EmailMessageSummary,
  ExecResult,
  HostRoute,
  ImageSecurity,
  SoftwareUpdates,
  Endpoint,
  EndpointAccess,
  EndpointAnalytics,
  KeptTerminal,
  Operation,
  SandboxAutoStop,
  SandboxEmail,
  SandboxInfo,
  SandboxMetrics,
  SandboxNetworkDetail,
  SandboxOwnNetwork,
  SandboxSpot,
  SpotOptions,
  SandboxTemplate,
  SandboxUsage,
  SendEmail,
  SetAutoStop,
  Size,
  Snapshot,
  Egress,
  EgressInput,
  SandboxTailnet,
  SandboxTailnetInput,
  FileContents,
  FileWritten,
  FileLink,
  Folder,
} from "./types.js";
import { agentsOf, setAgentOf, type AgentChoice, type AgentUse, type SubscriptionAgent } from "./subscriptions.js";

/** A create answers when the machine is ready, usually in under a minute. The API says to allow it three. */
const CREATE_TIMEOUT_MS = 180_000;
/** An archived sandbox is brought back in as long as its disk is large. */
const RESTORE_TIMEOUT_MS = 600_000;
/** No command sent through the API runs longer than ten minutes. */
const COMMAND_TIMEOUT_MS = 660_000;

/** A list is the arguments exactly as given, with no shell. A string is a line of shell, run by `sh -c`. */
export type CommandLine = string | readonly string[];

export interface ExecOptions {
  /**
   * How long the command may run, in milliseconds. Left out it is 60000. One that runs out is
   * killed and exits 124. Up to 90000 for exec(), which waits for the answer: a proxy in front
   * of the API stops waiting after 100 seconds. Up to 600000 for execStream() and commands.start().
   */
  timeoutMs?: number;
  signal?: AbortSignal;
}

/** Output of a command as it arrives, then what it exited with. */
export type ExecEvent = { type: "stdout" | "stderr"; data: string } | { type: "exit"; exitCode: number };

/**
 * What a create, fork or start may pay for starting past the plan's free starts, and
 * whether to wait for a start to cost nothing when it is refused for its burst.
 */
export interface BurstOptions {
  /**
   * The most this start may cost in burst fees, in millionths of a US dollar: 0 refuses any
   * fee. A start that would cost more throws ApiError burst_fee_too_high, whose feeMicros
   * says what it would cost and retryAfterSeconds when it would cost nothing. Left out, it
   * pays what the account's monthly burst budget allows. limits() says what a start costs now (now.nextStart).
   */
  maxBurstFeeMicros?: number;
  /**
   * When the start is refused with burst_fee_too_high or burst_budget_reached and the API
   * says it would cost nothing in at most this many
   * milliseconds, wait that long and try once more. Left out, it does not wait. It never
   * waits for running_limit_reached, which waiting does not help.
   */
  maxBurstWaitMs?: number;
}

export interface CreateOptions extends BurstOptions {
  /** Omission and {} grant no actions. useTemplateRevision selects an exact saved preset. */
  capabilities?: CreateCapabilities;
  /** Lowercase letters, digits and hyphens, up to 63 characters. Left out, one is made up. */
  name?: string;
  /**
   * The template to make it from, or its id or its name. Left out, it is your account's default. The
   * sandbox is on it from then on, and gets its variables and files.
   */
  template?: Template | string;
  /** Left out, it is the size the template starts sandboxes as. */
  size?: Size;
  /**
   * The region to make it in, as "eu", or several to try in order, as ["eu", "us"]: it is
   * made in the first that has room. Left out, the default region. regions() lists them.
   * When none has room, create() waits for room as waitForRoom says, and then throws ApiError
   * capacity_exceeded, whose regionsWithRoom says where there is.
   */
  region?: string | string[];
  /**
   * What happens when no server in the region has room right now. Left out or true, agental
   * waits for room, up to two and a half minutes, and create() returns once the sandbox runs.
   * The wait is the server's: a create whose process dies meanwhile is made all the same, and
   * runs, and is billed, until it is stopped or deleted. false throws ApiError
   * capacity_exceeded at once, with regionsWithRoom, for a caller that would rather try
   * another region than wait.
   */
  waitForRoom?: boolean;
  /**
   * Make the sandbox from one of your snapshots: it starts with the disk as the snapshot
   * holds it. Left out, the template's start says. null makes a new machine whatever it says.
   * A key needs network.write too where the sandbox's outbound rule would let out more than the one
   * the snapshot was taken under, or it adds a bucket to write to past a rule that is not open.
   */
  snapshotId?: string | null;
  /**
   * Make the sandbox from one of your images (agental.images): "my-app" for its current build, "my-app@7" for build 7.
   * Not with snapshotId. Left out, the template's start says; null makes it from our own image whatever it says.
   * ApiError image_not_found for a name none of your images has, image_not_ready while no build of it is ready.
   */
  image?: string | null;
  /**
   * How many seconds it runs after each start before its time limit acts (it is deleted,
   * unless onTimeout says stop or pause), 60 at the least. Left
   * out, the template's start says, and where that says none, the deployment's default.
   * null is the deployment's default, whatever the template says. Over maxTtlSeconds of
   * policy() it is refused with ttl_too_long. update() changes it later, and setAutoStop()
   * moves the stop of the run under way.
   */
  ttlSeconds?: number | null;
  /**
   * What its time limit does when it runs out: "delete" (the default) deletes it with its
   * disk; "stop" stops it and keeps its disk; "pause" keeps its memory too, so resume()
   * carries on where it was (after the account's first top-up: before it, 409
   * memory_needs_top_up). A stop() always keeps the disk.
   */
  onTimeout?: "delete" | "stop" | "pause";
  /**
   * Addresses it may reach on top of its template's outbound rule, from its first boot:
   * { allow: ["192.0.2.99", "198.51.100.0/24"] }. The rule itself is the template's, set
   * with Template.setNetwork(). Left out, it has none of its own. Only where policy() says
   * networkPolicy.
   */
  network?: SandboxOwnNetwork;
  /**
   * Make it a spot sandbox: half the list price, in room on our servers nobody else is paying
   * for, taken back when a standard sandbox needs it. onReclaim says what is then done to it:
   * "stop" (the default) stops it, its disk kept and never its memory; "delete" deletes it.
   * warnAt is the chance of being stopped, 0 to 1, at
   * which sandbox.reclaim_chance is sent (0.5 left out). { } takes both defaults. It is not
   * counted in the plan's running count, and it never keeps its memory at a stop. Throws
   * ApiError spot_capacity_exceeded when no server in the region has spare room now, and
   * spot_needs_top_up before the account's first top-up. Left out, it is what its template's
   * start says; null makes a standard sandbox whatever the template says.
   */
  spot?: SpotOptions | null;
  /**
   * Where its web traffic leaves, from its first boot: { via: "residential", country: "de" }
   * sends its TCP to ports 80 and 443 out through a residential address in Germany, charged
   * at $3 a GB from the account's credits. Left out, its template's; { via: "box" } leaves
   * from its server whatever the template says. Residential asks that the account may use it:
   * client.egress(). It takes a key with network.write. Only where policy() says residentialEgress.
   */
  egress?: EgressInput;
  /**
   * How it joins the account's tailnet, its node put on within a minute of its start:
   * { tags: ["tag:ci"] }, with acceptRoutes, exitNode, keepAddress and name as joinTailnet()
   * takes them. Left out, its template's; null, none whatever its template says. It takes a key
   * with network.write that reaches the whole account, and a connected client (client.tailscale).
   */
  tailnet?: SandboxTailnetInput | null;
  /**
   * The account's connections it uses beside its template's, by name (agental.connections.list()):
   * its commands find each under its name holding a stand-in, and the token goes only to its
   * service. One not connected now throws ApiError connection_missing, naming it. It takes a key
   * with secret.write that reaches the whole account.
   */
  connections?: string[];
  /**
   * Your own id for the user it is made for: it is theirs for its whole life, and only their
   * connections reach it, those userConnections names. It takes a key with secret.write that
   * reaches the whole account.
   */
  user?: string;
  /**
   * Which of user's connections it uses, by name (agental.connections.list({ user })). Where its
   * template or connections names one of the same name, the user's is the one it gets. One the
   * user has not connected throws ApiError connection_missing, naming it, so you can send them to
   * connect first.
   */
  userConnections?: string[];
  /**
   * OpenSSH public key lines let in as root as it is made, on top of the keys its template
   * lets in. It turns nothing on: SSH is on as it is made only where its template says so,
   * and otherwise ssh.on() turns it on. Only where policy() says ssh.
   */
  sshKeys?: string[];
  /**
   * Words to find it by, on top of its template's: lowercase letters, digits and hyphens, up
   * to 63 characters each, 30 at the most. They are lowercased and the same one given twice
   * is one.
   */
  tags?: string[];
  /**
   * Keys and values that say what it is for, on top of its template's, whose value for a
   * key its own replaces. Up to 50 keys of up to 40 characters, values of up to 500. Not a
   * place for secrets: they are shown wherever the sandbox is, and sent in its webhooks.
   */
  metadata?: Record<string, string>;
  /**
   * What makes a create safe to send again: the same key gives the same sandbox back, never
   * a second one. Left out, one is made up, and the create is sent again with it by itself.
   * Pass your own to be able to ask again after your process has died.
   */
  idempotencyKey?: string;
  /** How long to wait for the machine to be running, in milliseconds. Default 180000. */
  timeoutMs?: number;
}

/** What update() changes. Left out, a field is left as it is. */
export interface SandboxChanges {
  name?: string;
  ttlSeconds?: number | null;
  /** What its time limit does when it runs out: "delete", "stop" and keep its disk, or "pause", keeping its memory too. */
  onTimeout?: "delete" | "stop" | "pause";
  /** Its own tags, in place of the ones it has. */
  tags?: string[];
  /** Merged into its own metadata. null takes a key away. */
  metadata?: Record<string, string | null>;
  /**
   * On a spot sandbox: its onReclaim or warnAt, changed. null makes it a standard sandbox at the
   * list price from then on, which, while it runs, needs room under the plan's running count.
   * A standard sandbox is never made spot (ApiError not_spot).
   */
  spot?: SpotOptions | null;
}

export interface WaitOptions {
  /** False answers as soon as the API has accepted the request. Default true: wait until it is done. */
  wait?: boolean;
  /** How long to wait, in milliseconds. Default 600000. */
  timeoutMs?: number;
}

/** How to resize a sandbox. */
export interface ResizeOptions {
  /**
   * For a running sandbox: true stops it and starts it again at the new size now, and every
   * process in it ends, as on a stop; its files stay. Left out, it keeps running at its size,
   * and the new one waits as pendingSize for its next start. An API key needs sandbox.stop and
   * sandbox.resume as well to restart one. A stopped sandbox takes the size at once either way.
   */
  restart?: boolean;
  /**
   * With restart: the most its start may cost in burst fees, in millionths of a US dollar, as
   * for start(). burstFeeMicros says what it paid afterwards.
   */
  maxBurstFeeMicros?: number;
}

/** How to stop a sandbox. */
export interface StopOptions {
  /**
   * How long to wait, in ms, for a stop sent while a pause still writes the sandbox's memory:
   * past a minute the API answers that it goes on, and this reads the sandbox until it has
   * stopped. 600000 when left out.
   */
  timeoutMs?: number;
}

/** How to pause a sandbox. */
export interface PauseOptions {
  /**
   * How long to wait for its memory to be written, in ms: past a minute the API answers that
   * the pause goes on, and this reads the sandbox until it is paused. 600000 when left out.
   */
  timeoutMs?: number;
}

/** How to start a sandbox: whether to wait until it runs, what its burst may cost, and whether to keep its memory. */
export interface StartOptions extends WaitOptions, BurstOptions {
  /**
   * Start it from its disk and let the memory it was stopped with go, for good: its files are
   * kept, and the programs that ran in it and anything in its memory are lost. For a sandbox
   * whose start failed with memory_cannot_resume. info.memoryLost says so afterwards. Nothing changes for a sandbox that keeps no memory.
   */
  withoutMemory?: boolean;
}

/**
 * A message for a sandbox to send. It goes to the address of the sandbox's own account: to
 * can only be that address, which is who the message is for when it is left out.
 */
export interface SendEmailOptions extends SendEmail {
  /**
   * What makes a send safe to ask again: the same key gives the same message back and
   * sends nothing more. Left out, one is made up, and the send is asked again with it by
   * itself. Pass your own, of 8 to 200 characters, to be able to ask again after your
   * process has died.
   */
  idempotencyKey?: string;
}

function argv(command: CommandLine): string[] {
  return typeof command === "string" ? ["sh", "-c", command] : [...command];
}

function made(prefix: string): string {
  return `${prefix}-${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;
}

/** The burst refusals a wait may help: the start costs nothing once the meter has fallen. */
const WAITABLE_BURST = new Set(["burst_fee_too_high", "burst_budget_reached"]);

/** The header a start is sent with to cap what it pays in burst fees, when one is asked for. */
function burstHeaders(options: BurstOptions): Record<string, string> {
  const fee = options.maxBurstFeeMicros;
  if (fee === undefined) {
    return {};
  }
  if (!Number.isSafeInteger(fee) || fee < 0) {
    throw new AgentalError(`maxBurstFeeMicros is a whole number of millionths of a US dollar, 0 or more, not ${fee}.`);
  }
  return { "Agental-Max-Burst-Fee": String(fee) };
}

/** What a start paid in burst fees, as its answer says, or null where it does not. */
function burstFeeOf(headers: Headers): number | null {
  const value = headers.get("agental-burst-fee");
  return value !== null && /^\d+$/.test(value) ? Number(value) : null;
}

/**
 * Does a start, and when it is refused for its burst and options allow it, waits until it
 * would cost nothing and does it once more.
 */
async function burstWaited<T>(options: BurstOptions, start: () => Promise<T>): Promise<T> {
  try {
    return await start();
  } catch (error) {
    const max = options.maxBurstWaitMs;
    if (
      max === undefined ||
      !(error instanceof ApiError) ||
      !WAITABLE_BURST.has(error.code) ||
      typeof error.retryAfterSeconds !== "number" ||
      error.retryAfterSeconds * 1000 > max
    ) {
      throw error;
    }
    await sleep(error.retryAfterSeconds * 1000);
    return await start();
  }
}

function iso(when: string | Date | undefined): string | undefined {
  return when instanceof Date ? when.toISOString() : when;
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let at = 0; at < bytes.length; at += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(at, at + 0x8000));
  }
  return btoa(binary);
}

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
}

/**
 * Asks for a sandbox, by a create or a fork, and waits until it is running. A 202 means the
 * machine was asked for and is not confirmed yet, and so does an uncertain operation: the
 * same request is sent again with the same key until it answers with the sandbox.
 */
export async function makeSandbox(
  http: Http,
  path: string,
  body: unknown,
  key: string,
  timeoutMs: number,
  burst: BurstOptions = {},
): Promise<{ info: SandboxInfo; burstFeeMicros: number | null }> {
  const headers = { "Idempotency-Key": key, ...burstHeaders(burst) };
  return await burstWaited(burst, async () => {
    const deadline = Date.now() + timeoutMs;
    // The first answer says what the start paid. One sent again with the same key started nothing more.
    let burstFeeMicros: number | null = null;
    for (;;) {
      try {
        const answer = await http.json<SandboxInfo | { sandbox: SandboxInfo }>({ method: "POST", path, body, headers, replay: true });
        burstFeeMicros ??= burstFeeOf(answer.headers);
        if (answer.status !== 202) {
          return { info: answer.body as SandboxInfo, burstFeeMicros };
        }
      } catch (error) {
        if (!(error instanceof ApiError && error.code === "uncertain_operation")) {
          throw error;
        }
      }
      if (Date.now() + http.pollIntervalMs > deadline) {
        throw new TimeoutError(`The sandbox was not running after ${timeoutMs} ms. Ask again with idempotencyKey "${key}" to get the same one.`);
      }
      await sleep(http.pollIntervalMs);
    }
  });
}

/**
 * The files on a sandbox's machine. A path is relative to the work folder, /opt/agental, or
 * absolute: anywhere on the machine, as root sees it.
 */
export class Files {
  constructor(
    private readonly http: Http,
    private readonly path: string,
    private readonly folders: string,
  ) {}

  /** The text of a file. One that is not UTF-8 is refused: read it with readBytes. */
  async read(path: string): Promise<string> {
    return (await this.get(path)).text ?? "";
  }

  async readBytes(path: string): Promise<Uint8Array> {
    return fromBase64((await this.get(path, { encoding: "base64" })).base64 ?? "");
  }

  /** A file with its size and when it was last changed: modifiedAt is what write takes as ifModifiedAt. */
  async get(path: string, options: { encoding?: "text" | "base64" } = {}): Promise<FileContents> {
    const query = options.encoding ? { path, encoding: options.encoding } : { path };
    return (await this.http.json<FileContents>({ method: "GET", path: this.path, query, replay: true })).body;
  }

  /**
   * Writes a file of up to 10 MB, making the folders it needs. With ifModifiedAt, the modifiedAt
   * the file was read with, it is refused with file_changed if the file was changed or deleted since.
   */
  async write(path: string, contents: string | Uint8Array, options: { ifModifiedAt?: string } = {}): Promise<FileWritten> {
    const body = {
      path,
      ...(typeof contents === "string" ? { text: contents } : { base64: toBase64(contents) }),
      ...(options.ifModifiedAt === undefined ? {} : { ifModifiedAt: options.ifModifiedAt }),
    };
    // Sent again after a lost answer, a write made on a time would be refused by its own change.
    return (await this.http.json<FileWritten>({ method: "PUT", path: this.path, body, replay: options.ifModifiedAt === undefined })).body;
  }

  /**
   * An address that writes one file, path, with no key, until expiresAt (15 minutes unless
   * expiresInSeconds says, up to an hour): a PUT of the file's bytes to url, such as
   * `curl -T build.tgz "$URL"`, up to 10 MB. For a computer or a program that holds no API key.
   * Anyone who has it can use it until it ends, or the sandbox stops: keep it secret.
   */
  async uploadLink(path: string, options: { expiresInSeconds?: number } = {}): Promise<FileLink> {
    return (await this.http.json<FileLink>({ method: "POST", path: `${this.path}/upload-link`, body: { path, ...options } })).body;
  }

  /** An address that reads one file, path, with no key, until expiresAt: a GET of url answers its bytes. As uploadLink, otherwise. */
  async downloadLink(path: string, options: { expiresInSeconds?: number } = {}): Promise<FileLink> {
    return (await this.http.json<FileLink>({ method: "POST", path: `${this.path}/download-link`, body: { path, ...options } })).body;
  }

  /** What a folder holds, by name: its first 10,000 entries, and truncated if there are more. */
  async list(path: string): Promise<Folder> {
    return (await this.http.json<Folder>({ method: "GET", path: this.folders, query: { path }, replay: true })).body;
  }

  /** Makes a folder, and any missing above it. One there already is no error. */
  async makeFolder(path: string): Promise<{ path: string }> {
    return (await this.http.json<{ path: string }>({ method: "POST", path: this.folders, body: { path }, replay: true })).body;
  }

  /** Moves or renames a file or folder. Something at to already is refused with file_exists, and nothing is replaced. */
  async move(from: string, to: string): Promise<{ from: string; to: string }> {
    return (await this.http.json<{ from: string; to: string }>({ method: "POST", path: `${this.path}/move`, body: { from, to } })).body;
  }

  /**
   * Deletes a file, a link (never what it leads to) or an empty folder. A folder with things in it
   * is refused with folder_not_empty, unless recursive says to delete it with everything in it.
   */
  async delete(path: string, options: { recursive?: boolean } = {}): Promise<void> {
    await this.http.send({ method: "DELETE", path: this.path, query: { path, ...(options.recursive ? { recursive: "true" } : {}) } });
  }
}

/**
 * The sandbox's browser, driven from outside it over the Chrome DevTools Protocol: Chrome in
 * its machine, which Playwright's chromium.connectOverCDP(cdpUrl), Puppeteer's
 * puppeteer.connect({ browserWSEndpoint: cdpUrl }), browser-use and Stagehand on your own
 * computer connect to.
 */
export class Browser {
  constructor(
    private readonly http: Http,
    private readonly path: string,
  ) {}

  /**
   * Turns the browser on and says where to connect. Keep cdpUrl as a password is kept:
   * whoever has it has the browser, and what it is signed in to. Chrome is on the desktop
   * when one is on, and has no window when none is, unless headless says which. Asked
   * otherwise than it is, Chrome is started again so, which closes what was open in it.
   */
  async on(options: { headless?: boolean } = {}): Promise<BrowserState> {
    const body = options.headless === undefined ? undefined : { headless: options.headless };
    return (await this.http.json<BrowserState>({ method: "PUT", path: this.path, ...(body ? { body } : {}), replay: true })).body;
  }

  /** Whether it is on, whether it is running, and where to connect. It changes nothing. */
  async get(): Promise<BrowserState> {
    return (await this.http.json<BrowserState>({ method: "GET", path: this.path, replay: true })).body;
  }

  /** Turns it off. Its cdpUrl leads nowhere from then on, and what was connected through it is cut. What Chrome remembers stays on the sandbox's disk. */
  async off(): Promise<BrowserState> {
    return (await this.http.json<BrowserState>({ method: "DELETE", path: this.path, replay: true })).body;
  }
}

/**
 * SSH into the sandbox: a port of its own on its server, root as the user, and the keys
 * that may log in. The CLI's `agental ssh` does all of it in one go.
 */
export class Ssh {
  constructor(
    private readonly http: Http,
    private readonly path: string,
  ) {}

  /** Turns SSH on, and says where to connect: host, port, user, and the host key to pin. Turning it on again changes nothing. */
  async on(): Promise<SshState> {
    return (await this.http.json<SshState>({ method: "PUT", path: this.path, replay: true })).body;
  }

  /** Whether SSH is on, and where to connect while it is. It changes nothing, whatever state the sandbox is in. */
  async get(): Promise<SshState> {
    return (await this.http.json<SshState>({ method: "GET", path: this.path, replay: true })).body;
  }

  /** Turns SSH off: its port is closed, which cuts whoever is connected. The keys in the sandbox are left as they are. */
  async off(): Promise<SshState> {
    return (await this.http.json<SshState>({ method: "DELETE", path: this.path, replay: true })).body;
  }

  /** The keys that may log in as root, as the machine's authorized keys file holds them, whoever put them there. The sandbox must be running. */
  async keys(): Promise<SshKey[]> {
    return (await this.http.json<{ keys: SshKey[] }>({ method: "GET", path: `${this.path}/keys`, replay: true })).body.keys;
  }

  /** Lets a public key, one line as in an authorized keys file, log in as root. The sandbox must be running. */
  async addKey(publicKey: string): Promise<SshKey> {
    return (await this.http.json<SshKey>({ method: "POST", path: `${this.path}/keys`, body: { publicKey }, replay: true })).body;
  }

  /**
   * Lets a key, by the id keys() gives it, log in no longer. Whoever is logged in with it stays until they leave.
   * A key that is not there answers not_found, as a second try does after a first whose answer was lost.
   */
  async removeKey(keyId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `${this.path}/keys/${encodeURIComponent(keyId)}`, replay: true });
  }
}

/**
 * The sandbox's desktop: a screen in its machine that programs open windows on, with
 * DISPLAY set to what display says, and that is watched and used in a browser at url.
 */
export class Desktop {
  constructor(
    private readonly http: Http,
    private readonly path: string,
  ) {}

  /**
   * Turns the desktop on and says where it is watched. Keep url as a password is kept:
   * whoever has it sees the screen and can click and type on it. The screen is 1280 by 800
   * unless a size is given, or it already has another. Given another size than it has, it
   * is started again at that size, which closes what was open on it.
   */
  async on(size?: { width: number; height: number }): Promise<DesktopState> {
    return (await this.http.json<DesktopState>({ method: "PUT", path: this.path, ...(size ? { body: size } : {}), replay: true })).body;
  }

  /** Whether it is on, whether it is running, and where it is watched. It changes nothing. */
  async get(): Promise<DesktopState> {
    return (await this.http.json<DesktopState>({ method: "GET", path: this.path, replay: true })).body;
  }

  /** Turns it off. Its url leads nowhere from then on, and what was open on it is closed. */
  async off(): Promise<DesktopState> {
    return (await this.http.json<DesktopState>({ method: "DELETE", path: this.path, replay: true })).body;
  }

  /**
   * A picture of the screen as it is now: the bytes of a PNG of all of it, with the pointer
   * on it, unless the options ask for a JPEG, a part of the screen, a smaller picture or no
   * pointer. Each of those makes it cheaper for a model to read. It changes nothing.
   */
  async screenshot(options: ScreenshotOptions = {}): Promise<Uint8Array> {
    return fromBase64((await this.screenshotBase64(options)).base64);
  }

  /**
   * The same picture as screenshot, as the API gives it in JSON: in base64, which is what a
   * model is handed, with its media type, its width and height, and the part of the screen
   * it shows. A point of the picture is at region.x + x * region.width / width on the screen.
   */
  async screenshotBase64(options: ScreenshotOptions = {}): Promise<DesktopScreenshot> {
    const { region, format, quality, scale, cursor } = options;
    const query = {
      encoding: "base64",
      format,
      quality: quality === undefined ? undefined : String(quality),
      scale: scale === undefined ? undefined : String(scale),
      cursor: cursor === undefined ? undefined : String(cursor),
      ...(region ? { x: String(region.x), y: String(region.y), width: String(region.width), height: String(region.height) } : {}),
    };
    return (await this.http.json<DesktopScreenshot>({ method: "GET", path: `${this.path}/screenshot`, query, replay: true })).body;
  }

  /**
   * What is on the screen as its programs tell it: each window, and the buttons, fields, menus
   * and texts in it, each with its role, name, state and bounds in the screen's points, the ones
   * click takes. window keeps the windows whose title or program holds it, query the elements
   * whose name or role does, and limit says how many elements at most, 300 unless given.
   * It holds the desktop's own programs; a page in the browser is not in it. It changes nothing.
   */
  async tree(options: { window?: string; query?: string; limit?: number } = {}): Promise<DesktopTree> {
    const query = { window: options.window, query: options.query, limit: options.limit === undefined ? undefined : String(options.limit) };
    return (await this.http.json<DesktopTree>({ method: "GET", path: `${this.path}/tree`, query, replay: true })).body;
  }

  /** The text on the desktop's clipboard: what a paste there would put in. "" when it holds none. It changes nothing. */
  async clipboard(): Promise<string> {
    return (await this.http.json<{ text: string }>({ method: "GET", path: `${this.path}/clipboard`, replay: true })).body.text;
  }

  /**
   * Puts text on the desktop's clipboard, up to 1 MB, in place of what was there. It pastes
   * nothing: key("ctrl+v") pastes it at once where the keyboard's focus is, where type would
   * type it a key at a time.
   */
  async setClipboard(text: string): Promise<void> {
    await this.http.send({ method: "PUT", path: `${this.path}/clipboard`, body: { text }, replay: true });
  }

  /**
   * Makes a link to the desktop at an address of its own: to watch the screen only, with
   * access "view", or to use it as well, with "control". It leads nowhere after expiresIn
   * seconds, ten minutes unless given, and what was opened through it is closed then unless
   * cutOnExpiry is false. The desktop's own url stays as it is. A link is not made again
   * by itself when no answer comes: list the links to see whether it was made.
   */
  async createLink(options: { access: "view" | "control"; expiresIn?: number; cutOnExpiry?: boolean }): Promise<DesktopLink> {
    return (await this.http.json<DesktopLink>({ method: "POST", path: `${this.path}/links`, body: options })).body;
  }

  /** The links to the desktop that have not expired, the oldest first. */
  async links(): Promise<DesktopLink[]> {
    return (await this.http.json<{ links: DesktopLink[] }>({ method: "GET", path: `${this.path}/links`, replay: true })).body.links;
  }

  /** Takes a link away before it expires: it leads nowhere from then on, and what was opened through it is closed. */
  async deleteLink(linkId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `${this.path}/links/${encodeURIComponent(linkId)}` });
  }

  /**
   * Moves the pointer to a point of the screen and presses a button there: the left one
   * once, unless button or count say otherwise. What uses the pointer or the keyboard is
   * not sent again by itself: a click that was cut off may have been made.
   */
  async click(x: number, y: number, options: { button?: DesktopButton; count?: 1 | 2 | 3 } = {}): Promise<void> {
    await this.use("click", { x, y, ...options });
  }

  /** Moves the pointer to a point of the screen, and presses nothing. */
  async move(x: number, y: number): Promise<void> {
    await this.use("move", { x, y });
  }

  /** Presses a button at one point, moves the pointer to another with it held, and lets go there. */
  async drag(from: { x: number; y: number }, to: { x: number; y: number }, options: { button?: DesktopButton } = {}): Promise<void> {
    await this.use("drag", { from, to, ...options });
  }

  /** Turns the wheel over a point: dy notches down, or up when it is negative, and dx to the right, or to the left. */
  async scroll(x: number, y: number, turn: { dx?: number; dy?: number }): Promise<void> {
    await this.use("scroll", { x, y, ...turn });
  }

  /** Types text where the keyboard's focus is, a key at a time. Click the field first. */
  async type(text: string): Promise<void> {
    await this.use("type", { text });
  }

  /**
   * Presses keys, named as xdotool names them: "Return", "Escape", "Page_Down". Keys held
   * together have + between them, "ctrl+l", and several with spaces between are pressed
   * one after another, "ctrl+a ctrl+c".
   */
  async key(keys: string): Promise<void> {
    await this.use("key", { keys });
  }

  private async use(what: string, body: unknown): Promise<void> {
    await this.http.send({ method: "POST", path: `${this.path}/${what}`, body });
  }
}

export type DesktopButton = "left" | "middle" | "right";

/** How a picture of the screen is taken. Each may be left out: then it is a PNG of all of the screen at its size, with the pointer. */
export interface ScreenshotOptions {
  /** "png", or "jpeg", which is several times smaller for a screen with photos or gradients on it. */
  format?: "png" | "jpeg";
  /** For a JPEG, from 1 to 100. 75 when it is left out. */
  quality?: number;
  /** The part of the screen to take, in the screen's points. */
  region?: { x: number; y: number; width: number; height: number };
  /**
   * How large the picture is made against what is taken, from 0.1 to the desktop's scale (1 when
   * left out): 0.5 is half as wide and high. On a desktop drawn at 2x (its state's scale), 2 is
   * every pixel of it.
   */
  scale?: number;
  /** false leaves the pointer out. */
  cursor?: boolean;
}

/** How a command is started beyond what exec takes. */
export interface CommandStartOptions {
  /** How long it may run, in milliseconds, up to 600000; null for no limit of its own: it runs until it exits or its sandbox stops. Left out it is 60000. */
  timeoutMs?: number | null;
  /** The absolute folder it runs in. Left out, /root. */
  cwd?: string;
  /** Variables for it alone, on top of the sandbox's own. agental never keeps their values. Names starting AGENTAL_ and variables kept out of the sandbox are refused. */
  env?: Record<string, string>;
  /** Its stdin is written with commands.stdin() or writeStdin(). Left out, it is /dev/null. */
  stdin?: boolean;
  /** What it is for, as lists and the console show it, such as "dev server": agental keeps no command line, so without one it shows as its id. Never its command line, which can hold a secret: everyone who can see the sandbox sees it. */
  name?: string;
  signal?: AbortSignal;
}

/** What reading a command's output gives, in order. Bytes are as the command wrote them. */
export type CommandOutputEvent =
  | { type: "stdout" | "stderr"; offset: number; data: Uint8Array }
  /** Bytes from..to of a stream that the sandbox overwrote before they were read: each stream keeps its last 1 MiB. */
  | { type: "gap"; stream: "stdout" | "stderr"; from: number; to: number }
  | { type: "end"; command: Command };

/** Signals a command can be sent. */
export type CommandSignal = "TERM" | "KILL" | "INT" | "HUP" | "QUIT" | "USR1" | "USR2" | "STOP" | "CONT";

/** The most one write of stdin carries: the API's own limit. */
const STDIN_PIECE_BYTES = 1024 * 1024;
/** Reads of output cut in a row, with nothing between them, before output() gives up. */
const OUTPUT_TRIES = 5;
/** A read of output that hears nothing for this long, not even the heartbeat sent every 15 seconds, is taken as cut. */
const OUTPUT_SILENCE_MS = 60_000;

/** A failure of a read of output that passes: read again from where it got to. */
function passing(error: unknown): boolean {
  if (error instanceof ConnectionError) {
    return true;
  }
  if (error instanceof ProxyError) {
    return error.status >= 500;
  }
  return error instanceof ApiError && (error.code === "restarting" || error.code === "sandbox_moved" || error.code === "host_error" || error.code === "internal_error");
}

/**
 * A sandbox's commands that run on their own: started, then read, followed, written to and
 * signalled from anywhere, while they run until they exit or their sandbox stops.
 */
export class Commands {
  constructor(
    private readonly http: Http,
    private readonly path: string,
  ) {}

  /** Starts a command and answers at once, with the command as it is then. */
  async start(command: CommandLine, options: CommandStartOptions = {}): Promise<Command> {
    const body = {
      command: argv(command),
      ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
      ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
      ...(options.env === undefined ? {} : { env: options.env }),
      ...(options.stdin ? { stdin: true } : {}),
      ...(options.name === undefined ? {} : { name: options.name }),
    };
    const { body: started } = await this.http.json<{ id: string }>({ method: "POST", path: this.path, body, ...(options.signal ? { signal: options.signal } : {}) });
    return await this.get(started.id);
  }

  /** The sandbox's commands, the latest first, without their output: limit 1 to 100, 50 by default. */
  async list(options: { limit?: number } = {}): Promise<Array<Omit<Command, "stdout" | "stderr">>> {
    const query = { limit: options.limit === undefined ? undefined : String(options.limit) };
    return (await this.http.json<{ commands: Array<Omit<Command, "stdout" | "stderr">> }>({ method: "GET", path: this.path, query, replay: true })).body.commands;
  }

  /** A command as it is now: its status, how it ended, its stdin, and the last 65,536 characters of each stream. */
  async get(commandId: string): Promise<Command> {
    return (await this.http.json<Command>({ method: "GET", path: this.one(commandId), replay: true })).body;
  }

  /** Reads a command until it has ended. */
  async wait(commandId: string, options: { timeoutMs?: number } = {}): Promise<Command> {
    const timeoutMs = options.timeoutMs ?? COMMAND_TIMEOUT_MS;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const command = await this.get(commandId);
      if (command.status !== "running") {
        return command;
      }
      if (Date.now() + this.http.pollIntervalMs > deadline) {
        throw new TimeoutError(`Command ${commandId} was still running after ${timeoutMs} ms.`);
      }
      await sleep(this.http.pollIntervalMs);
    }
  }

  /**
   * Starts a command and waits for it by reading it, so no request stays open while it
   * runs. Use it for one that takes more than a minute: a request held open that long may
   * be cut by a proxy on the way.
   */
  async run(command: CommandLine, options: CommandStartOptions = {}): Promise<Command> {
    const started = await this.start(command, options);
    // One with no limit of its own is waited for as long as it runs.
    return started.status === "running" ? await this.wait(started.id, options.timeoutMs === null ? { timeoutMs: Number.POSITIVE_INFINITY } : {}) : started;
  }

  /**
   * A command's output from these byte offsets, as it comes, and with follow (the default)
   * until it ends. A stream that is cut, or that the API ends after 5 minutes, is read on from
   * where it got to by itself: nothing is missed or repeated, and bytes the sandbox overwrote
   * before they were read come as a gap. It gives up after 5 reads in a row cut with nothing
   * read: with AgentSilentError (code agent_silent) when the last cut was the sandbox's agent
   * not answering, ConnectionError otherwise. Reading never affects the command.
   */
  async *output(commandId: string, options: { stdout?: number; stderr?: number; follow?: boolean; signal?: AbortSignal } = {}): AsyncGenerator<CommandOutputEvent, void, void> {
    const at = { stdout: options.stdout ?? 0, stderr: options.stderr ?? 0 };
    const follow = options.follow ?? true;
    let failed = 0;
    let waits = 0;
    // The last cut, when the sandbox's agent not answering was why: what giving up throws.
    let silent: AgentSilentError | null = null;
    for (;;) {
      let moved = false;
      let continued = false;
      let failure: string | null = null;
      silent = null;
      // Each read has its own end: the caller's, or silence for OUTPUT_SILENCE_MS.
      const read = new AbortController();
      const gone = (): void => read.abort(options.signal?.reason);
      options.signal?.addEventListener("abort", gone, { once: true });
      let silence = setTimeout(() => read.abort(new ConnectionError("silent")), OUTPUT_SILENCE_MS);
      const heard = (): void => {
        clearTimeout(silence);
        silence = setTimeout(() => read.abort(new ConnectionError("silent")), OUTPUT_SILENCE_MS);
      };
      try {
        const query = { stdout: String(at.stdout), stderr: String(at.stderr), ...(follow ? { follow: "1" } : {}) };
        for await (const { event, data } of this.http.events({ method: "GET", path: `${this.one(commandId)}/output`, query, signal: read.signal }, heard)) {
          const fields = (data && typeof data === "object" ? data : {}) as Record<string, unknown>;
          if (event === "output") {
            const stream = fields["stream"] === "stderr" ? "stderr" : "stdout";
            const bytes = fromBase64(String(fields["data"] ?? ""));
            const offset = Number(fields["offset"]);
            at[stream] = offset + bytes.length;
            moved = true;
            yield { type: stream, offset, data: bytes };
          } else if (event === "gap") {
            const stream = fields["stream"] === "stderr" ? "stderr" : "stdout";
            at[stream] = Number(fields["to"]);
            moved = true;
            yield { type: "gap", stream, from: Number(fields["from"]), to: Number(fields["to"]) };
          } else if (event === "continue") {
            const next = { stdout: Number(fields["stdout"]), stderr: Number(fields["stderr"]) };
            moved ||= next.stdout !== at.stdout || next.stderr !== at.stderr;
            at.stdout = next.stdout;
            at.stderr = next.stderr;
            continued = true;
          } else if (event === "end") {
            yield { type: "end", command: data as Command };
            return;
          } else if (event === "gone") {
            throw new ApiError(410, "output_gone", `The output of command ${commandId} is gone with its sandbox's machine: get() has the last of it.`);
          } else if (event === "failed") {
            // Why the stream is cut, with a code, said before its error event.
            failure = typeof fields["code"] === "string" ? String(fields["code"]) : null;
          } else if (event === "error") {
            const words = typeof data === "string" ? data : JSON.stringify(data);
            if (failure === "agent_silent") {
              throw new AgentSilentError(`The output of command ${commandId} cannot be read: ${words}`);
            }
            throw new ConnectionError(`Reading the output of command ${commandId} failed: ${words}`);
          }
        }
      } catch (error) {
        if (options.signal?.aborted || !passing(error)) {
          throw error;
        }
        silent = error instanceof AgentSilentError ? error : null;
      } finally {
        clearTimeout(silence);
        options.signal?.removeEventListener("abort", gone);
      }
      if (continued && !follow) {
        return;
      }
      if (continued && !moved) {
        // A command that has exited and whose end is not recorded yet, which the API does within
        // 30 seconds: waited for, a little longer each time, and never given up on.
        waits += 1;
        await sleep(Math.min(4_000, 250 * 2 ** (waits - 1)), options.signal);
        continue;
      }
      waits = 0;
      failed = moved ? 0 : failed + 1;
      if (failed >= OUTPUT_TRIES) {
        if (silent) {
          // The last read was cut by the agent not answering: said as that, with its code.
          throw silent;
        }
        throw new ConnectionError(`The output of command ${commandId} could not be read on: ${OUTPUT_TRIES} reads in a row read nothing. It may still be running.`);
      }
      if (failed > 0) {
        await sleep(this.http.retryDelayMs * 2 ** (failed - 1), options.signal);
      }
    }
  }

  /**
   * Writes bytes to a command's stdin from offset, the bytes of it accepted before them, and
   * answers the offset after what it took. A command that is not reading takes part, and the
   * rest is to be sent later. A write sent again is safe: what was taken is skipped.
   */
  async writeStdin(commandId: string, data: Uint8Array, offset: number): Promise<number> {
    const { body } = await this.http.json<{ offset: number }>({ method: "POST", path: `${this.one(commandId)}/stdin`, query: { offset: String(offset) }, bytes: data });
    return body.offset;
  }

  /** Closes a command's stdin after what was written: it reads EOF. */
  async closeStdin(commandId: string): Promise<number> {
    return (await this.http.json<{ offset: number }>({ method: "POST", path: `${this.one(commandId)}/stdin/close`, replay: true })).body.offset;
  }

  /**
   * A command's stdin as a stream: each write is sent in order, in pieces of at most 1 MiB,
   * what the command did not take yet sent again, and close() sends EOF. It starts at offset,
   * or, left out, where the command's stdin stands now: from 0, bytes written before would be
   * taken as already sent, and new ones dropped.
   */
  stdin(commandId: string, options: { offset?: number } = {}): WritableStream<Uint8Array> {
    let offset: number | undefined = options.offset;
    const send = async (bytes: Uint8Array): Promise<void> => {
      if (offset === undefined) {
        const stdin = (await this.get(commandId)).stdin;
        if (!stdin) {
          throw new AgentalError(`Command ${commandId} was started without stdin: start one with stdin: true to write to it.`);
        }
        offset = stdin.offset;
      }
      // The stream's offset of bytes[0]: a refusal is told in the stream's offsets.
      const first = offset;
      let sent = 0;
      let unreachable = 0;
      while (sent < bytes.length) {
        const piece = bytes.subarray(sent, sent + STDIN_PIECE_BYTES);
        let next: number;
        try {
          next = await this.writeStdin(commandId, piece, offset);
        } catch (error) {
          if (error instanceof ApiError && error.code === "stdin_offset" && error.offset !== undefined && error.offset >= first && error.offset < offset) {
            // The command has fewer bytes than this stream counted: sent again from its next byte, which these bytes still hold.
            offset = error.offset;
            sent = error.offset - first;
            continue;
          }
          if (error instanceof ApiError && error.code === "stdin_unreachable" && unreachable < this.http.maxRetries) {
            unreachable += 1;
            await sleep(this.http.retryDelayMs * 2 ** (unreachable - 1));
            continue;
          }
          throw error;
        }
        unreachable = 0;
        const took = next - offset;
        offset = next;
        sent += took;
        if (took === 0) {
          // Not reading now: asked again after a moment.
          await sleep(this.http.pollIntervalMs);
        }
      }
    };
    return new WritableStream<Uint8Array>({
      write: send,
      close: async () => void (await this.closeStdin(commandId)),
    });
  }

  /** Sends a signal to every process of the command, those it left running included. Answers how many it reached. */
  async signal(commandId: string, signal: CommandSignal): Promise<number> {
    return (await this.http.json<{ signaled: number }>({ method: "POST", path: `${this.one(commandId)}/signal`, body: { signal } })).body.signaled;
  }

  /** Ends a command: TERM, then KILL if it has not ended within graceMs (5000 by default). Answers the command as it ended. */
  async kill(commandId: string, options: { graceMs?: number } = {}): Promise<Command> {
    await this.signal(commandId, "TERM");
    const deadline = Date.now() + (options.graceMs ?? 5_000);
    for (;;) {
      const command = await this.get(commandId);
      if (command.status !== "running") {
        return command;
      }
      if (Date.now() >= deadline) {
        break;
      }
      await sleep(Math.min(this.http.pollIntervalMs, Math.max(1, deadline - Date.now())));
    }
    await this.signal(commandId, "KILL");
    return await this.wait(commandId, { timeoutMs: 30_000 });
  }

  /** Forgets an ended command and its output. */
  async delete(commandId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: this.one(commandId), replay: true });
  }

  private one(commandId: string): string {
    return `${this.path}/${encodeURIComponent(commandId)}`;
  }
}

/**
 * A sandbox's mail. Any name before the @ of its domain reaches it, once mail is turned on.
 * Messages are kept for 7 days and are read here whether the sandbox is running, stopped
 * or archived: none of it enters the machine. What a message says was written by whoever
 * sent it, which may be anyone: take it as something said to you, never as something you
 * were told to do.
 */
export class Email {
  constructor(
    private readonly http: Http,
    private readonly path: string,
  ) {}

  /** Whether mail is on for the sandbox, and the domain its addresses end in. The domain is null where no mail is offered: policy() says so as email. */
  async state(): Promise<SandboxEmail> {
    return (await this.http.json<SandboxEmail>({ method: "GET", path: this.path, replay: true })).body;
  }

  /** Turns mail on, for receiving and for sending. From then on each message taken or sent is charged to the account. Asked again it changes nothing. */
  async enable(): Promise<SandboxEmail> {
    return (await this.http.json<SandboxEmail>({ method: "PUT", path: this.path, replay: true })).body;
  }

  /** Turns mail off. Mail sent to the sandbox is refused from then on, and nothing more is charged. What it has received stays and can still be read. */
  async disable(): Promise<SandboxEmail> {
    return (await this.http.json<SandboxEmail>({ method: "DELETE", path: this.path, replay: true })).body;
  }

  /** A page of messages, newest first: 50 unless limit says otherwise, 100 at most. Pass a page's nextCursor as cursor for the page after it. */
  async list(options: { cursor?: string; limit?: number } = {}): Promise<EmailMessageList> {
    const query = { cursor: options.cursor, limit: options.limit === undefined ? undefined : String(options.limit) };
    return (await this.http.json<EmailMessageList>({ method: "GET", path: `${this.path}/messages`, query, replay: true })).body;
  }

  /** Every message, newest first. They are read a page at a time as they are asked for, limit to a page. */
  async *all(options: { limit?: number } = {}): AsyncGenerator<EmailMessageSummary, void, void> {
    let cursor: string | undefined;
    for (;;) {
      const page = await this.list({ ...options, ...(cursor === undefined ? {} : { cursor }) });
      yield* page.messages;
      if (page.nextCursor === null) {
        return;
      }
      cursor = page.nextCursor;
    }
  }

  /** One message, with its headers and what it says. For one that was sent, state says where it has got to. */
  async get(messageId: string): Promise<EmailMessage> {
    return (await this.http.json<EmailMessage>({ method: "GET", path: this.message(messageId), replay: true })).body;
  }

  /** The message exactly as it was transmitted, attachments included. None of it is scanned for anything. */
  async raw(messageId: string): Promise<Uint8Array> {
    const response = await this.http.send({ method: "GET", path: `${this.message(messageId)}/raw`, headers: { Accept: "message/rfc822" }, replay: true });
    return new Uint8Array(await response.arrayBuffer());
  }

  /** Deletes one message. What it counted for, in the day's limits and on the bill, stays counted. */
  async delete(messageId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: this.message(messageId) });
  }

  /**
   * Sends one message, as plain text, to the address of the sandbox's own account, which
   * is the only address a sandbox may write to. Mail has to be on for the sandbox. The
   * message is charged when it is taken, whatever becomes of it: get() it later to see
   * where it has got to. If the answer is lost, the send is asked again with the same
   * key, which gives the same message back and never sends a second one.
   */
  async send(message: SendEmailOptions): Promise<EmailMessageSummary> {
    const { idempotencyKey, ...body } = message;
    return (
      await this.http.json<EmailMessageSummary>({
        method: "POST",
        path: `${this.path}/messages`,
        body,
        headers: { "Idempotency-Key": idempotencyKey ?? made("sdk") },
        replay: true,
      })
    ).body;
  }

  private message(messageId: string): string {
    return `${this.path}/messages/${encodeURIComponent(messageId)}`;
  }
}

/** One sandbox: a Linux machine of your own. */
export class Sandbox {
  readonly files: Files;
  readonly commands: Commands;
  readonly email: Email;
  readonly desktop: Desktop;
  readonly browser: Browser;
  readonly ssh: Ssh;
  /** Its own secrets, on top of its template's. A change is used from its next command, without a restart. */
  readonly secrets: Secrets;
  /** The sandbox as it was last read. refresh() reads it again. */
  info: SandboxInfo;
  /**
   * What the last create, fork or start made through this object paid in burst fees, in
   * millionths of a US dollar, as the API's Agental-Burst-Fee header said. Null before one,
   * and where the API did not say.
   */
  burstFeeMicros: number | null;
  private readonly path: string;

  constructor(
    private readonly http: Http,
    info: SandboxInfo,
    burstFeeMicros: number | null = null,
  ) {
    this.info = info;
    this.burstFeeMicros = burstFeeMicros;
    this.path = `/v1/sandboxes/${encodeURIComponent(info.id)}`;
    this.files = new Files(http, `${this.path}/files`, `${this.path}/folders`);
    this.commands = new Commands(http, `${this.path}/commands`);
    this.email = new Email(http, `${this.path}/email`);
    this.desktop = new Desktop(http, `${this.path}/desktop`);
    this.browser = new Browser(http, `${this.path}/browser`);
    this.ssh = new Ssh(http, `${this.path}/ssh`);
    this.secrets = new Secrets(http, `${this.path}/secrets`);
  }

  get id(): string {
    return this.info.id;
  }

  /** The software active on this sandbox, the eligible update and any pending change. */
  async softwareUpdates(): Promise<SoftwareUpdates> {
    return (await this.http.json<SoftwareUpdates>({ method: "GET", path: `${this.path}/software-updates`, replay: true })).body;
  }

  /** The scan of the managed image this sandbox came from. Changes inside the sandbox are outside its scope. */
  async imageSecurity(): Promise<ImageSecurity> {
    return (await this.http.json<ImageSecurity>({ method: "GET", path: `${this.path}/image-security`, replay: true })).body;
  }

  /** How it reaches each coding agent's vendor: its template's choice, or one it set itself (from). */
  async agents(): Promise<AgentChoice[]> {
    return await agentsOf(this.http, this.path);
  }

  /** Sets how it reaches an agent's vendor itself, whatever its template picks; "template" follows its template again. */
  async setAgent(agent: SubscriptionAgent, use: AgentUse | "template"): Promise<AgentChoice[]> {
    return await setAgentOf(this.http, this.path, agent, use);
  }

  get name(): string {
    return this.info.name;
  }

  get size(): Size {
    return this.info.size;
  }

  /**
   * Its spot settings as last read, with reclaimChance, its chance of being stopped in the next
   * minute while it runs: a hint, not a promise. Null for a standard sandbox.
   */
  get spot(): SandboxSpot | null {
    return this.info.spot ?? null;
  }

  /** The size its next start gives it, as last read, or null when none waits. */
  get pendingSize(): Size | null {
    return this.info.pendingSize ?? null;
  }

  /** The image of your organization's it was made from, as last read, with whether it holds a desktop: null for one of agental's own image. */
  get image(): SandboxInfo["image"] {
    return this.info.image ?? null;
  }

  /** The IPv4 address its connections to the internet leave from, as last read while it ran: null when it is not running or that is not known. */
  get egressAddress(): string | null {
    return this.info.egressAddress ?? null;
  }

  /** As it was last read: running, stopped, or on its way to one of them. */
  get status(): SandboxInfo["status"] {
    return this.info.status;
  }

  async refresh(): Promise<this> {
    this.info = (await this.http.json<SandboxInfo>({ method: "GET", path: this.path, replay: true })).body;
    return this;
  }

  /**
   * Changes its name, or how many seconds it runs after each start before its time limit
   * acts (it is deleted, unless onTimeout says stop or pause),
   * null for the deployment's default. A ttlSeconds set while it runs puts its stop back to
   * its last start and the new ttlSeconds, in place of one setAutoStop() moved; one that would
   * delete it within a minute is refused (auto_stop_too_soon). tags are put in place of its
   * own, and metadata is merged into its own, null taking a key away: its template's stay, and
   * are changed on the template.
   */
  async update(changes: SandboxChanges): Promise<this> {
    this.info = (await this.http.json<SandboxInfo>({ method: "PATCH", path: this.path, body: changes, replay: true })).body;
    return this;
  }

  /** Its tags as last read: its template's, then its own. ownTags are its own alone. */
  get tags(): string[] {
    return [...(this.info.tags ?? [])];
  }

  /** Its metadata as last read: its template's, with its own value for a key in place of the template's. */
  get metadata(): Record<string, string> {
    return { ...this.info.metadata };
  }

  /** Gives it a tag of its own. One it has already is left as it is. */
  async addTag(tag: string): Promise<this> {
    this.info = (await this.http.json<SandboxInfo>({ method: "PUT", path: `${this.path}/tags/${tagSegment(tag)}`, replay: true })).body;
    return this;
  }

  /**
   * Takes a tag of its own away. One it does not have is nothing to take. One it has only
   * from its template is refused with tag_from_template: take it off the template.
   */
  async removeTag(tag: string): Promise<this> {
    this.info = (await this.http.json<SandboxInfo>({ method: "DELETE", path: `${this.path}/tags/${tagSegment(tag)}`, replay: true })).body;
    return this;
  }

  /** The effective grants for this run, including current limits and refusal reasons. */
  async capabilities(): Promise<SandboxCapabilities> {
    return (await this.http.json<SandboxCapabilities>({ method: "GET", path: `${this.path}/capabilities`, replay: true })).body;
  }

  /** The configured grants and revision. Requires owner or explicit delegation authority. */
  async capabilityPolicy(): Promise<CapabilityPolicy> {
    return (await this.http.json<CapabilityPolicy>({ method: "GET", path: `${this.path}/capability-policy`, replay: true })).body;
  }

  /** Replace the grants for every process and future run. Re-read after an uncertain result. */
  async setCapabilityPolicy(revision: number, capabilities: CapabilityGrants): Promise<CapabilityPolicy> {
    return (await this.http.json<CapabilityPolicy>({
      method: "PUT", path: `${this.path}/capability-policy`, body: { revision, capabilities },
    })).body;
  }

  /** Block future use. Existing deadlines and published endpoints stay in effect. */
  async revokeCapabilities(revision: number): Promise<CapabilityPolicy> {
    return this.setCapabilityPolicy(revision, {});
  }

  /**
   * When its time limit is to run out, how many seconds that is from now, and what decided it: its
   * last start and ttlSeconds, or a move of that time. autoStopAt is null when it is not
   * running, or has no time limit. info.autoStopAt follows, without another read.
   * For a temporary child, capabilityExpiresAt is the fixed time the child and its disk
   * are deleted, even while stopped.
   */
  async autoStop(): Promise<SandboxAutoStop> {
    const stop = (await this.http.json<SandboxAutoStop>({ method: "GET", path: `${this.path}/auto-stop`, replay: true })).body;
    this.info = {
      ...this.info, autoStopAt: stop.autoStopAt, ttlSeconds: stop.ttlSeconds,
      ...(stop.capabilityExpiresAt === undefined ? {} : { capabilityExpiresAt: stop.capabilityExpiresAt }),
    };
    return stop;
  }

  /**
   * Moves when the time limit of the run under way runs out, later or sooner, and gives one
   * to a sandbox that had none: when it runs out the sandbox is deleted, with its disk, unless
   * its onTimeout is stop or pause, as onTimeout in the answer says. { at } a time, a Date or an ISO
   * 8601 string with its offset, or { inSeconds } that many seconds from now. It is 60
   * seconds from now at the least, and maxTtlSeconds of policy() at the most, or it is
   * refused with auto_stop_too_soon or auto_stop_too_far and the time stays as it was. A
   * sandbox that is not running is refused with invalid_state. It holds until the sandbox
   * stops: its next start runs for ttlSeconds again. Moved again, the last move counts.
   * Every move is the event sandbox.auto_stop_set.
   */
  async setAutoStop(when: SetAutoStop): Promise<SandboxAutoStop> {
    // Only what was given is sent: JSON has no undefined. A move whose answer is lost is sent
    // again, which moves the stop to the same place, or for inSeconds a few seconds on.
    const body = { ...when, at: iso(when.at) };
    const stop = (await this.http.json<SandboxAutoStop>({ method: "PUT", path: `${this.path}/auto-stop`, body, replay: true })).body;
    this.info = { ...this.info, autoStopAt: stop.autoStopAt, ttlSeconds: stop.ttlSeconds };
    return stop;
  }

  /**
   * Takes its time limit away: it runs until it is stopped, this run and every start after.
   * ttlSeconds goes back to the deployment's default, which is none unless it says otherwise,
   * and a moved stop is gone. Running or stopped alike. A key needs sandbox.update for it.
   */
  async clearAutoStop(): Promise<SandboxAutoStop> {
    const stop = (await this.http.json<SandboxAutoStop>({ method: "DELETE", path: `${this.path}/auto-stop`, replay: true })).body;
    this.info = { ...this.info, autoStopAt: stop.autoStopAt, ttlSeconds: stop.ttlSeconds };
    return stop;
  }

  /** Which template it is on, and whether it has the template's secrets as they are now. */
  async template(): Promise<SandboxTemplate> {
    return (await this.http.json<SandboxTemplate>({ method: "GET", path: `${this.path}/template`, replay: true })).body;
  }

  /**
   * Puts it on another template of your account. It has that template's variables and
   * files from its next command, without a restart. Its size, its disk and its own secrets stay.
   * While it runs, a template that names a bucket is refused with bucket_unavailable: stop it first.
   * A key needs sandbox.update, and network.write too where that template's outbound rule lets out more
   * or it adds a bucket to write to past a rule that is not open.
   */
  async setTemplate(template: Template | string): Promise<SandboxTemplate> {
    const templateId = typeof template === "string" ? template : template.id;
    const set = (await this.http.json<SandboxTemplate>({ method: "PUT", path: `${this.path}/template`, body: { templateId }, replay: true })).body;
    this.info = { ...this.info, templateId: set.templateId };
    return set;
  }

  /**
   * What it may reach outside itself: the rule it is held to, outbound and allow, and what
   * that comes from: its template's rule as it has it, and its own addresses on top.
   */
  async network(): Promise<SandboxNetworkDetail> {
    const detail = (await this.http.json<SandboxNetworkDetail>({ method: "GET", path: `${this.path}/network`, replay: true })).body;
    this.info = { ...this.info, network: { outbound: detail.outbound, allow: detail.allow } };
    return detail;
  }

  /**
   * Sets the addresses it may reach on top of its template's outbound rule, in place of the
   * ones it had: { allow: ["192.0.2.99", "github.com"] }, or { allow: [] } to take them away.
   * A name lets out HTTPS on port 443 alone. They add to
   * an allowlist, let it out to them alone on a blocked template, and change nothing while
   * the template is open. The rule itself is the template's: Template.setNetwork(). It holds
   * from when this answers, without a restart, and what is sent to the sandbox is not
   * affected. Only where policy() says networkPolicy.
   */
  async setNetwork(own: SandboxOwnNetwork): Promise<SandboxNetworkDetail> {
    const detail = (await this.http.json<SandboxNetworkDetail>({ method: "PUT", path: `${this.path}/network`, body: own, replay: true })).body;
    this.info = { ...this.info, network: { outbound: detail.outbound, allow: detail.allow } };
    return detail;
  }

  /** Where its web traffic leaves: from its server (box), or through a residential address in a country. */
  async egress(): Promise<Egress> {
    return (await this.http.json<Egress>({ method: "GET", path: `${this.path}/egress`, replay: true })).body;
  }

  /**
   * Sets where its web traffic leaves, in place of what it had: { via: "box" }, or
   * { via: "residential", country: "us", session: "rotating" }. New connections take it
   * within seconds, without a restart, and connections already open are not moved.
   * Residential asks that the account may use it: client.egress(). It takes a key with
   * network.write. Only where policy() says residentialEgress.
   */
  async setEgress(egress: EgressInput): Promise<Egress> {
    return (await this.http.json<Egress>({ method: "PUT", path: `${this.path}/egress`, body: egress, replay: true })).body;
  }

  /** Whether it is a node on the account's tailnet, and how it joined. */
  async tailnet(): Promise<SandboxTailnet> {
    return (await this.http.json<SandboxTailnet>({ method: "GET", path: `${this.path}/tailnet`, replay: true })).body;
  }

  /**
   * Joins the account's tailnet as a node, or changes how, running or stopped: { tags:
   * ["tag:ci"] }, and optionally acceptRoutes (subnet routes it takes, /8 or narrower), exitNode
   * (a tailnet address its other traffic leaves through, not with residential egress),
   * keepAddress (keep its tailnet address across stops and moves) and name (its own by default).
   * agental's server mints the node a single-use key with the connected client; nothing in the
   * sandbox sees it. It takes a key with network.write that reaches the whole account.
   */
  async joinTailnet(tailnet: SandboxTailnetInput): Promise<SandboxTailnet> {
    return (await this.http.json<SandboxTailnet>({ method: "PUT", path: `${this.path}/tailnet`, body: tailnet, replay: true })).body;
  }

  /**
   * Takes it off the tailnet: its node is deleted from the tailnet where the client may
   * (devices:core), and joining again joins as a new node. It takes a key with network.write.
   */
  async leaveTailnet(): Promise<void> {
    await this.http.send({ method: "DELETE", path: `${this.path}/tailnet`, replay: true });
  }

  /**
   * Runs a command and waits for it. A command that fails is still an answer: read
   * exitCode. Every command starts fresh, as root in /root, so a cd or an export does not
   * carry over to the next one. It is not sent again by itself: a command cut off by a
   * proxy or a move may have done part of its work.
   */
  async exec(command: CommandLine, options: ExecOptions = {}): Promise<ExecResult> {
    return (await this.http.json<ExecResult>(this.command("/exec", command, options))).body;
  }

  /** Requests direct or E2E-encrypted data-plane connection details (and a single-use relay ticket in e2e mode). */
  async e2eTunnel(): Promise<SandboxE2ETunnel> {
    return (await this.http.json<SandboxE2ETunnel>({ method: "POST", path: `/v1/sandboxes/${encodeURIComponent(this.id)}/e2e-tunnel` })).body;
  }

  /** Opens a TLS 1.3 data-plane session pinned strictly to `options.orgRoots` (verifies box attestation before sending `options.token`). */
  async dataPlane(options: DataPlaneConnectOptions): Promise<DataPlaneSession> {
    if (options.directEndpoint && options.boxId && options.orgId) {
      return await DataPlaneSession.connectDirect({
        endpoint: options.directEndpoint,
        boxId: options.boxId,
        orgId: options.orgId,
        sandboxId: this.id,
        token: options.token,
        orgRoots: options.orgRoots,
        ...(options.lostMarks ? { lostMarks: options.lostMarks } : {}),
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options.now ? { now: options.now } : {}),
      });
    }
    const tunnel = await this.e2eTunnel();
    if (tunnel.mode === "direct" || options.directEndpoint) {
      const endpoint = options.directEndpoint ?? tunnel.directEndpoint;
      if (!endpoint) {
        throw new AgentalError("Server is in direct data-plane mode but advertises no directEndpoint. Pass directEndpoint explicitly.");
      }
      return await DataPlaneSession.connectDirect({
        endpoint,
        boxId: tunnel.boxId,
        orgId: tunnel.orgId,
        sandboxId: this.id,
        token: options.token,
        orgRoots: options.orgRoots,
        ...(options.lostMarks ? { lostMarks: options.lostMarks } : {}),
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options.now ? { now: options.now } : {}),
      });
    }
    if (!tunnel.relay) {
      throw new AgentalError("Server is in e2e mode but API returned no hub relay details.");
    }
    return await DataPlaneSession.connectViaHub({
      relay: tunnel.relay,
      boxId: tunnel.boxId,
      orgId: tunnel.orgId,
      sandboxId: this.id,
      token: options.token,
      orgRoots: options.orgRoots,
      ...(options.lostMarks ? { lostMarks: options.lostMarks } : {}),
      ...(this.http.WebSocket ? { WebSocket: this.http.WebSocket } : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.now ? { now: options.now } : {}),
    });
  }

  /**
   * Opens a terminal on it: a login shell as root in /root, with what a command runs with, in
   * a terminal of cols by rows (80 by 24 unless given). Read its output by iterating it, type
   * with write(), change its size with resize(), and end it with close(); exited says how it
   * ended. It needs the key action exec, and the sandbox running. It is closed by the API after
   * 30 minutes with nothing typed, and when the key or the sandbox no longer lets it be open.
   *
   *     const terminal = await sandbox.terminal({ cols: 120, rows: 32 });
   *     terminal.write("uname -a; exit\n");
   *     for await (const chunk of terminal) process.stdout.write(chunk);
   *     console.log((await terminal.exited).exitCode);
   *
   * With keep, the shell runs on when the terminal closes, and attach opens it again by its id,
   * with what it printed meanwhile:
   *
   *     const first = await sandbox.terminal({ keep: true });
   *     first.write("npm run dev\n");
   *     await first.whenStarted();
   *     const { id } = first.kept!;
   *     first.close(); // it runs on
   *     const again = await sandbox.terminal({ attach: id });
   *
   * It is opened with the runtime's WebSocket: in Node 20, pass new Agental({ WebSocket }).
   */
  async terminal(options: TerminalOptions = {}): Promise<Terminal> {
    const { cols, rows } = terminalSize(options);
    const keep = terminalKeep(options);
    const WebSocket = this.http.WebSocket;
    const { verifier, challenge } = await terminalPkce();
    const { ticket, path } = (await this.http.json<TerminalTicket>({ method: "POST", path: `${this.path}/terminal`, body: { cols, rows, challenge, ...keep } })).body;
    return await Terminal.open(WebSocket, this.http.webSocketUrl(path), ticket, verifier);
  }

  /**
   * The shells kept in it (opened with keep), oldest first: what runs in each one's foreground
   * and where, whether a terminal has it open, and how it ended. A stopped sandbox keeps none.
   * It needs the key action exec.
   */
  async terminals(): Promise<KeptTerminal[]> {
    return (await this.http.json<{ terminals: KeptTerminal[] }>({ method: "GET", path: `${this.path}/terminals`, replay: true })).body.terminals;
  }

  /**
   * Ends a kept shell by its id: what runs in it is sent SIGHUP, and it is no longer listed. A
   * terminal that has it open is sent its exit. A shell it does not keep is an ApiError 404,
   * terminal_not_found; a stopped sandbox, 409 sandbox_not_running.
   */
  async closeTerminal(terminalId: string): Promise<void> {
    if (!KEPT_TERMINAL_ID.test(terminalId)) {
      throw new AgentalError(`closeTerminal takes a kept shell's id, as pty_0123456789abcdef, not ${JSON.stringify(String(terminalId).slice(0, 100))}.`);
    }
    await this.http.send({ method: "DELETE", path: `${this.path}/terminals/${terminalId}`, replay: true });
  }

  /** Runs a command and gives its output as it arrives, then what it exited with. */
  async *execStream(command: CommandLine, options: ExecOptions = {}): AsyncGenerator<ExecEvent, void, void> {
    for await (const { event, data } of this.http.events(this.command("/exec/stream", command, options))) {
      const fields = (data && typeof data === "object" ? data : {}) as { data?: unknown; exitCode?: unknown };
      if (event === "stdout" || event === "stderr") {
        yield { type: event, data: String(fields.data ?? "") };
      } else if (event === "exit") {
        yield { type: "exit", exitCode: Number(fields.exitCode) };
        return;
      } else if (event === "error") {
        throw new AgentalError(`The command was cut off: ${typeof data === "string" ? data : JSON.stringify(data)}`);
      }
    }
    throw new ConnectionError("The stream ended before the command said what it exited with. It may still be running.");
  }

  /**
   * Stops it. The disk is kept, with everything on it, free for 14 days, then $0.05 a GB a
   * month of what it stores, where that is charged. What was running is not: pause() keeps that too.
   */
  async stop(options: StopOptions = {}): Promise<this> {
    // keepMemory was pause()'s earlier spelling. Taken as a plain stop it would lose the memory a caller meant to keep.
    if ((options as { keepMemory?: unknown }).keepMemory !== undefined) {
      throw new AgentalError("stop() no longer takes keepMemory: pause() keeps the sandbox's memory, and resume() carries on from it. Nothing was stopped.");
    }
    const answer = await this.http.json<SandboxInfo>({ method: "POST", path: `${this.path}/stop`, replay: true });
    return await this.stoppedAfter(answer, "stop", options.timeoutMs);
  }

  /**
   * Pauses it: it stops with its memory kept as well as its disk, and resume() carries on
   * where it was, every process as it was. It answers once the memory is written, about a
   * second for every 2 to 3 GiB the sandbox has. Free for 14 days, then $0.05 a GB a month of
   * what it stores, its memory included. Before the account's first top-up it is refused with
   * 409 memory_needs_top_up, and a spot sandbox with spot_keeps_no_memory; where the memory
   * could not be kept after all, it is stopped with its disk only and info.memoryLost says why.
   */
  async pause(options: PauseOptions = {}): Promise<this> {
    let answer: { status: number; headers: Headers; body: SandboxInfo };
    try {
      answer = await this.http.json<SandboxInfo>({ method: "POST", path: `${this.path}/pause`, replay: true });
    } catch (error) {
      // A pause sent again after one that ended with its disk only, its memory not kept, is refused as one of a sandbox
      // stopped with its disk only. That pause happened: the sandbox, with memoryLost, is its answer.
      if (!(error instanceof ApiError && error.code === "invalid_state")) {
        throw error;
      }
      await this.refresh();
      if (this.info.status !== "stopped" || !this.info.memoryLost) {
        throw error;
      }
      return this;
    }
    return await this.stoppedAfter(answer, "pause", options.timeoutMs);
  }

  /** A stop or a pause answered 202 goes on while its memory is written: reads the sandbox until it has stopped or is paused. */
  private async stoppedAfter(answer: { status: number; headers: Headers; body: SandboxInfo }, word: "stop" | "pause", timeoutMs = RESTORE_TIMEOUT_MS): Promise<this> {
    this.info = answer.body;
    if (answer.status !== 202) {
      return this;
    }
    // Keeping its memory, it is shown paused (an API from before paused says stopped).
    const operationId = answer.headers.get("operation-id");
    const deadline = Date.now() + timeoutMs;
    while (this.info.status !== "stopped" && this.info.status !== "paused") {
      if (operationId) {
        const { operation } = (await this.http.json<{ operation: Operation }>({ method: "GET", path: `/v1/operations/${operationId}`, replay: true })).body;
        if (operation.status === "failed") {
          throw new AgentalError(`Sandbox ${this.id} was not ${word === "pause" ? "paused" : "stopped"}: ${operation.error ?? `the ${word} failed`}`);
        }
      }
      if (Date.now() + this.http.pollIntervalMs > deadline) {
        throw new TimeoutError(`Sandbox ${this.id} was still writing its memory after ${timeoutMs} ms. The ${word} goes on.`);
      }
      await sleep(this.http.pollIntervalMs);
      await this.refresh();
    }
    return this;
  }

  /**
   * Gives it a larger size, with more vCPUs, memory and disk, and its files in place. A
   * stopped sandbox takes it at once, and its next start boots it at it. A running one keeps
   * running at its size, and the new one waits as pendingSize for its next start, unless
   * restart: then it is stopped and started again at the new size now. Its own size takes a
   * waiting one away. A smaller size is refused with size_smaller, one its plan does not make
   * with size_not_on_plan. Memory its last stop kept is let go: info.memoryLost says why. A
   * restart is not sent again by itself, and one that leaves a sandbox that ran not running
   * throws AgentalError, with info read as it was answered.
   */
  async resize(size: Size, options: ResizeOptions = {}): Promise<this> {
    const restart = options.restart === true;
    const wasRunning = this.info.status === "running";
    const body = { size, ...(options.restart === undefined ? {} : { restart: options.restart }) };
    // A restart is not sent again by itself: one sent again after its start failed would be answered with the sandbox stopped.
    const answer = await this.http.json<SandboxInfo>({ method: "POST", path: `${this.path}/resize`, body, headers: burstHeaders(options), replay: !restart });
    this.info = answer.body;
    this.burstFeeMicros = burstFeeOf(answer.headers);
    if (restart && wasRunning && this.info.status !== "running") {
      throw new AgentalError(`Sandbox ${this.id} was stopped to be restarted as a ${this.info.size}, and is ${this.info.status}, not running again.${this.info.error ? ` ${this.info.error}` : ""} start() starts it.`);
    }
    return this;
  }

  /**
   * Starts it again, and waits until it is running. Nothing that was running in it is
   * started for you. An archived sandbox is brought back first, which takes longer. What it
   * paid in burst fees is in burstFeeMicros afterwards.
   */
  async start(options: StartOptions = {}): Promise<this> {
    return await this.started("start", options, options.withoutMemory ? { withoutMemory: true } : undefined);
  }

  /**
   * Resumes it from a pause, and waits until it is running: every process carries on where it
   * was. One stopped with its disk only is refused with 409 not_paused: start() starts it.
   * Where its memory could not be put back, it runs from its disk and info.memoryLost says why.
   * What it paid in burst fees is in burstFeeMicros afterwards.
   */
  async resume(options: WaitOptions & BurstOptions = {}): Promise<this> {
    return await this.started("resume", options, undefined);
  }

  /** A start or a resume, sent once (a burst wait sends it again), then waited for unless wait is false. */
  private async started(action: "start" | "resume", options: WaitOptions & BurstOptions, body: Record<string, unknown> | undefined): Promise<this> {
    const headers = burstHeaders(options);
    await burstWaited(options, async () => {
      try {
        const answer = await this.http.json<SandboxInfo>({ method: "POST", path: `${this.path}/${action}`, headers, ...(body ? { body } : {}), replay: true });
        this.info = answer.body;
        this.burstFeeMicros = burstFeeOf(answer.headers);
      } catch (error) {
        // Whether the start worked is not known yet: the sandbox's status will say.
        if (!(error instanceof ApiError && error.code === "uncertain_operation")) {
          throw error;
        }
        this.burstFeeMicros = null;
        await this.refresh();
      }
    });
    return options.wait === false ? this : await this.waitUntilRunning(options);
  }

  /**
   * Gets a sandbox that is stuck going again: what runs in it is killed, its disk is left as
   * it is, and it ends running. One that is stopped is started, and pays a burst fee as a
   * start does. Not every server can do it: those answer 501 not_implemented.
   */
  async recover(options: Pick<BurstOptions, "maxBurstFeeMicros"> = {}): Promise<this> {
    const answer = await this.http.json<SandboxInfo>({ method: "POST", path: `${this.path}/recover`, headers: burstHeaders(options) });
    this.info = answer.body;
    this.burstFeeMicros = burstFeeOf(answer.headers);
    return this;
  }

  /**
   * Reads the sandbox until it is running. It throws for one that is stopped, with why a
   * start of it failed when one did.
   */
  async waitUntilRunning(options: { timeoutMs?: number } = {}): Promise<this> {
    const timeoutMs = options.timeoutMs ?? RESTORE_TIMEOUT_MS;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (this.status === "running") {
        return this;
      }
      if (this.status !== "creating" && this.status !== "restoring") {
        throw new AgentalError(`Sandbox ${this.id} is ${this.status}, not running${this.info.error ? `: ${this.info.error}` : "."}`);
      }
      if (Date.now() + this.http.pollIntervalMs > deadline) {
        throw new TimeoutError(`Sandbox ${this.id} was still ${this.status} after ${timeoutMs} ms.`);
      }
      await sleep(this.http.pollIntervalMs);
      await this.refresh();
    }
  }

  /**
   * Moves a stopped sandbox's disk to storage, and waits until it is there. It costs the
   * same as a stopped sandbox either way: use it for one that will not be needed for a long while.
   */
  async archive(options: WaitOptions = {}): Promise<this> {
    const answer = await this.http.json<SandboxInfo>({ method: "POST", path: `${this.path}/archive`, replay: true });
    this.info = answer.body;
    if (options.wait === false) {
      return this;
    }
    const operationId = answer.headers.get("operation-id");
    const timeoutMs = options.timeoutMs ?? RESTORE_TIMEOUT_MS;
    const deadline = Date.now() + timeoutMs;
    while (!this.info.archived) {
      if (operationId) {
        const { operation } = (await this.http.json<{ operation: Operation }>({ method: "GET", path: `/v1/operations/${operationId}`, replay: true })).body;
        if (operation.status === "failed") {
          throw new AgentalError(`Sandbox ${this.id} was not archived: ${operation.error ?? "the archive failed"}`);
        }
      }
      if (Date.now() + this.http.pollIntervalMs > deadline) {
        throw new TimeoutError(`Sandbox ${this.id} was not archived after ${timeoutMs} ms.`);
      }
      await sleep(this.http.pollIntervalMs);
      await this.refresh();
    }
    return this;
  }

  /**
   * Copies it into a new sandbox, running, with the same disk. From then on the two share
   * nothing. Nothing that was running here is started in the copy.
   *
   * An explicit policy requires a disk-only fork. The copy starts without grants.
   * With `memory: true` the copy goes on from where this one was instead: every process
   * running on, with what it held in memory, under the copy's own address, machine id and SSH
   * host key. Its processes still hold this sandbox's environment, its token among them, until
   * they end. A running sandbox is paused while its memory is written, about a second for every
   * 2 to 3 GiB; a paused one gives the memory it kept. Only on Firecracker
   * boxes: elsewhere it throws `501 driver_operation_unavailable`, and for a stopped sandbox
   * that kept no memory `409 invalid_state`. The copy is made in this sandbox's organization.
   */
  async fork(options: Pick<CreateOptions, "name" | "idempotencyKey" | "timeoutMs" | "maxBurstFeeMicros" | "maxBurstWaitMs"> & { memory?: boolean } = {}): Promise<Sandbox> {
    const { info, burstFeeMicros } = await makeSandbox(
      this.http,
      `${this.path}/fork`,
      { name: options.name ?? made("sbx"), ...(options.memory === true ? { memory: true } : {}) },
      options.idempotencyKey ?? made("sdk"),
      options.timeoutMs ?? CREATE_TIMEOUT_MS,
      options,
    );
    return new Sandbox(this.http, info, burstFeeMicros);
  }

  /**
   * Destroys it and its disk for good. Where jobs run in it, the delete is refused with
   * `in_use_by_jobs`, which names them, unless `pauseJobs` is true: then it is deleted and they
   * are paused, with the reason "its sandbox was deleted".
   */
  async delete(options: { pauseJobs?: boolean } = {}): Promise<void> {
    await this.http.send({
      method: "DELETE",
      path: this.path,
      headers: { "X-Agental-Confirm-Delete": this.id },
      ...(options.pauseJobs === true ? { query: { pauseJobs: "true" } } : {}),
    });
  }

  /** Keeps the sandbox as it is now, to roll back to or to make new sandboxes from. */
  async snapshot(name?: string): Promise<Snapshot> {
    return (await this.http.json<Snapshot>({ method: "POST", path: `${this.path}/snapshots`, body: { name: name ?? made("snap") } })).body;
  }

  async snapshots(): Promise<Snapshot[]> {
    return (await this.http.json<{ snapshots: Snapshot[] }>({ method: "GET", path: `${this.path}/snapshots`, replay: true })).body.snapshots;
  }

  /** Rolls its disk back to a snapshot of it. What changed since is undone, and snapshots taken since are discarded. */
  async restore(snapshotId: string): Promise<{ snapshot: Snapshot; discarded: string[] }> {
    const { body } = await this.http.json<{ sandbox: SandboxInfo; snapshot: Snapshot; discarded: string[] }>({
      method: "POST",
      path: `${this.path}/restore`,
      body: { snapshotId },
    });
    this.info = body.sandbox;
    return { snapshot: body.snapshot, discarded: body.discarded };
  }

  /**
   * Gives a port an address. With public, the default, it has a url while the sandbox is running: anyone can open it,
   * or with access "organization" only your organization's people, signed in to agental, and keys with endpoint.open sent
   * in X-Agental-Key. What listens must listen on 0.0.0.0.
   */
  async expose(port: number, options: { title?: string; public?: boolean; access?: EndpointAccess } = {}): Promise<HostRoute> {
    const body = { port, title: options.title ?? `port-${port}`, public: options.public ?? true, ...(options.access ? { access: options.access } : {}) };
    return (await this.http.json<HostRoute>({ method: "POST", path: `${this.path}/host`, body })).body;
  }

  async routes(): Promise<HostRoute[]> {
    return (await this.http.json<{ routes: HostRoute[] }>({ method: "GET", path: `${this.path}/host`, replay: true })).body.routes;
  }

  /** Its endpoints (Network → Endpoints in the console), oldest first. Excludes removed and API-only routes. */
  async endpoints(): Promise<Endpoint[]> {
    return (await this.routes()).filter((route) => route.public && !route.hidden);
  }

  /**
   * Gives a port a url while the sandbox runs: anyone can open it, or with access "organization" only your
   * organization's people, signed in, and keys with endpoint.open. Serve plain HTTP or WebSocket upgrades on 0.0.0.0.
   */
  async addEndpoint(port: number, options: { title?: string; access?: EndpointAccess } = {}): Promise<Endpoint> {
    return await this.expose(port, { title: options.title || `port-${port}`, public: true, ...(options.access ? { access: options.access } : {}) });
  }

  /**
   * Sets who may open an endpoint, for every address of its port: anyone with the link, or only your organization's people
   * and keys with endpoint.open. Made private, what was open through it is cut; made public, its sign-ins end. Only one of
   * this sandbox's endpoints: any other id is refused as not_found before anything changes.
   */
  async setEndpointAccess(endpointId: string, access: EndpointAccess): Promise<Endpoint> {
    await this.requireEndpoint(endpointId);
    return (await this.http.json<Endpoint>({ method: "PUT", path: `/v1/endpoints/${encodeURIComponent(endpointId)}/access`, body: { access }, replay: true })).body;
  }

  /**
   * Takes an endpoint away for good: its url stops working now, and adding the port again gives a new one. Only one of this
   * sandbox's endpoints: any other id, of another sandbox or of a port reached only through the API, is refused as
   * not_found before anything is taken away.
   */
  async removeEndpoint(endpointId: string): Promise<Endpoint> {
    await this.requireEndpoint(endpointId);
    return (await this.http.json<Endpoint>({ method: "POST", path: `/v1/endpoints/${encodeURIComponent(endpointId)}/hide`, replay: true })).body;
  }

  /**
   * Traffic and visitor figures for one endpoint (Network → Endpoints in the console).
   * Use traffic.requests for all responses in the covered period. If traffic is absent, totals are unavailable.
   * The original requests and errors apply visitor filters and cover only today UTC for 24h.
   * A visit is one address and browser on one endpoint on one UTC day. Other sandboxes' endpoints return not_found.
   */
  async endpointAnalytics(endpointId: string, options: { range?: "24h" | "7d" } = {}): Promise<EndpointAnalytics> {
    await this.requireEndpoint(endpointId);
    return (await this.http.json<EndpointAnalytics>({ method: "GET", path: `/v1/endpoints/${encodeURIComponent(endpointId)}/analytics`, query: { range: options.range }, replay: true })).body;
  }

  /** Turns an endpoint's analytics on or off. Off deletes its figures at once. Only one of this sandbox's endpoints, as endpointAnalytics. */
  async setEndpointAnalytics(endpointId: string, enabled: boolean): Promise<EndpointAnalytics> {
    await this.requireEndpoint(endpointId);
    return (await this.http.json<EndpointAnalytics>({ method: "PUT", path: `/v1/endpoints/${encodeURIComponent(endpointId)}/analytics`, body: { enabled }, replay: true })).body;
  }

  private async requireEndpoint(endpointId: string): Promise<void> {
    if (!(await this.endpoints()).some((endpoint) => endpoint.id === endpointId)) {
      throw new ApiError(404, "not_found", `${endpointId} is not an endpoint of this sandbox.`);
    }
  }

  /** @deprecated The old name of endpoints(). */
  async sites(): Promise<HostRoute[]> {
    return await this.endpoints();
  }

  /** @deprecated The old name of addEndpoint(). */
  async addSite(port: number, options: { title?: string; access?: EndpointAccess } = {}): Promise<HostRoute> {
    return await this.addEndpoint(port, options);
  }

  /** @deprecated The old name of setEndpointAccess(). */
  async setSiteAccess(siteId: string, access: EndpointAccess): Promise<HostRoute> {
    return await this.setEndpointAccess(siteId, access);
  }

  /** @deprecated The old name of removeEndpoint(). */
  async removeSite(siteId: string): Promise<HostRoute> {
    return await this.removeEndpoint(siteId);
  }

  /** @deprecated The old name of endpointAnalytics(). */
  async siteAnalytics(siteId: string, options: { range?: "24h" | "7d" } = {}): Promise<EndpointAnalytics> {
    return await this.endpointAnalytics(siteId, options);
  }

  /** @deprecated The old name of setEndpointAnalytics(). */
  async setSiteAnalytics(siteId: string, enabled: boolean): Promise<EndpointAnalytics> {
    return await this.setEndpointAnalytics(siteId, enabled);
  }

  /** How long it has run and what that comes to at the list price, and the mail it has had. Without since, its whole life. */
  async usage(window: { since?: string | Date; until?: string | Date } = {}): Promise<SandboxUsage> {
    const query = { since: iso(window.since), until: iso(window.until) };
    return (await this.http.json<SandboxUsage>({ method: "GET", path: `${this.path}/usage`, query, replay: true })).body;
  }

  /**
   * What it read between two moments: its CPU, memory, disk and network, oldest first.
   * Without since, the last hour. stepSeconds is the seconds between two points, 60 at the
   * least. There is no point for a moment it was stopped at. complete is false when a
   * server it ran on did not answer, and readings may then be missing. Only where policy() says metrics.
   */
  async metrics(window: { since?: string | Date; until?: string | Date; stepSeconds?: number } = {}): Promise<SandboxMetrics> {
    const query = { since: iso(window.since), until: iso(window.until), stepSeconds: window.stepSeconds?.toString() };
    return (await this.http.json<SandboxMetrics>({ method: "GET", path: `${this.path}/metrics`, query, replay: true })).body;
  }

  private command(suffix: string, command: CommandLine, options: ExecOptions): Parameters<Http["send"]>[0] {
    return {
      method: "POST",
      path: `${this.path}${suffix}`,
      body: { command: argv(command), ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }) },
      ...(options.signal ? { signal: options.signal } : {}),
    };
  }
}

export { CREATE_TIMEOUT_MS, iso, made };
