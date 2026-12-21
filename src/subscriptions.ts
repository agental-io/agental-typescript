import { AgentalError } from "./errors.js";
import type { Http } from "./http.js";
import {
  isOrgKeyMode,
  resolveAuthoritativePointer,
  validateAuthoritativeDomain,
  verifyBoxAttestation,
  type BoxAttestation,
  type SealingKeysResponse,
  type SealingTrustOptions,
} from "./org-sealing.js";
import { ROOT_PUBLIC_KEYS } from "./sealed.js";
import { resolveCallerOrg, sealForAccount } from "./secrets.js";

/** The coding agents a subscription is linked for. */
export type SubscriptionAgent = "claude" | "codex" | "copilot" | "grok";

/** How a template or a sandbox reaches an agent's vendor: nothing, the account's subscription, or its API key. */
export type AgentUse = "off" | "subscription" | "api_key";

/** An agent's subscription, as the API answers it: never its token, which nobody at agental can read. */
export interface Subscription {
  agent: SubscriptionAgent;
  /** The account secret it is kept as, which templates and sandboxes use by name. */
  secret: string;
  state: "none" | "signing_in" | "signed_in" | "signed_out";
  /** A sign-in under way: the short code and where to enter it, or (Claude) the page to sign in on, which shows a code to paste back. */
  signIn: { id?: string; userCode: string | null; verificationUrl: string | null; authorizeUrl: string | null; expiresAt: string; attestation?: BoxAttestation } | null;
  expiresAt: string | null;
  renewAfter: string | null;
  account: { id: string | null; plan: string | null } | null;
  /** Why it is signed out, or why the last sign-in or renewal did not finish. */
  why: string | null;
  signedInAt: string | null;
  /**
   * Set while it is signed_in and its vendor keeps refusing its token in sandboxes (401): it was
   * ended on the vendor's side, and its person signs in again. Absent from an API before it said so.
   */
  stale?: { since: string; why: string } | null;
  /** Where to end it on the vendor's side. */
  revokeAt: string;
}

/** An agent's choice on a template or a sandbox. */
export interface AgentChoice {
  agent: SubscriptionAgent;
  use: AgentUse;
  /** The name its commands see it under, as a stand-in; null for off. */
  secret: string | null;
  /** For api_key: an account secret, or a variable of the template's or sandbox's own. */
  kept: "secret" | "variable" | null;
  /** For subscription: its sign-in is signed out until its person signs in again. */
  signedOut: boolean;
  /** On a sandbox: its template's choice, or one it set itself. */
  from: "template" | "sandbox";
}

/** The host Claude's pasted code goes to, which it is sealed for. */
const CLAUDE_TOKEN_HOST = "platform.claude.com";

/**
 * The account's AI subscriptions: a sign-in to Claude, ChatGPT (Codex), GitHub Copilot or Grok
 * Build, run on agental's servers and kept sealed, so that sandboxes use the person's own plan.
 * The person approves it on the vendor's own page; a template or a sandbox picks it with
 * setAgent(agent, "subscription").
 */
export class Subscriptions {
  constructor(
    private readonly http: Http,
    private readonly roots: readonly string[] = ROOT_PUBLIC_KEYS,
    private readonly trust?: SealingTrustOptions,
  ) {}

  async list(): Promise<Subscription[]> {
    return (await this.http.json<{ subscriptions: Subscription[] }>({ method: "GET", path: "/v1/subscriptions", replay: true })).body.subscriptions;
  }

  /** One agent's subscription; a sign-in under way is asked after first. */
  async get(agent: SubscriptionAgent): Promise<Subscription> {
    return (await this.http.json<Subscription>({ method: "GET", path: this.path(agent), replay: true })).body;
  }

  /** Begins a sign-in, in place of any under way: its signIn says where the person approves it. */
  async signIn(agent: SubscriptionAgent): Promise<Subscription> {
    const sub = (await this.http.json<Subscription>({ method: "POST", path: `${this.path(agent)}/sign-in` })).body;
    await verifySignInAttestation(this.http, this.roots, this.trust, sub.signIn, "sign-in", agent);
    return sub;
  }

  /**
   * Claude's sign-in: the code its page showed, sealed here for the account so that only the
   * server that began the sign-in can read it.
   */
  async pasteCode(agent: "claude", code: string): Promise<Subscription> {
    const trimmed = code.trim();
    if (!trimmed.includes("#")) {
      throw new AgentalError("Paste the whole code the page shows, with the part after its #.");
    }
    const { secret } = await this.get(agent);
    const [sealed] = await sealForAccount(this.http, this.roots, secret, trimmed, [CLAUDE_TOKEN_HOST], "sign-in-code", undefined, this.trust);
    return (await this.http.json<Subscription>({ method: "POST", path: `${this.path(agent)}/code`, body: { sealed } })).body;
  }

  /** Asks after a sign-in until it is no longer under way, or timeoutMs passes (15 minutes unless given). */
  async waitUntilSignedIn(agent: SubscriptionAgent, options: { intervalMs?: number; timeoutMs?: number } = {}): Promise<Subscription> {
    const until = Date.now() + (options.timeoutMs ?? 15 * 60_000);
    for (;;) {
      const now = await this.get(agent);
      if (now.state !== "signing_in" || Date.now() >= until) {
        return now;
      }
      // Each ask asks the sign-in's server: no faster than once a second.
      await new Promise((resolve) => setTimeout(resolve, Math.max(options.intervalMs ?? 5_000, 1_000)));
    }
  }

  /** Deletes the sign-in here, and takes it off every template and sandbox. End it on the vendor's side at revokeAt. */
  async delete(agent: SubscriptionAgent): Promise<Subscription> {
    return (await this.http.json<Subscription>({ method: "DELETE", path: this.path(agent) })).body;
  }

  private path(agent: SubscriptionAgent): string {
    return `/v1/subscriptions/${encodeURIComponent(agent)}`;
  }
}

/** A template's or a sandbox's agents, under its path. */
export async function agentsOf(http: Http, path: string): Promise<AgentChoice[]> {
  return (await http.json<{ agents: AgentChoice[] }>({ method: "GET", path: `${path}/agents`, replay: true })).body.agents;
}

export async function setAgentOf(http: Http, path: string, agent: SubscriptionAgent, use: AgentUse | "template"): Promise<AgentChoice[]> {
  return (await http.json<{ agents: AgentChoice[] }>({ method: "PUT", path: `${path}/agents/${encodeURIComponent(agent)}`, body: { use }, replay: true })).body.agents;
}

/**
 * Verifies a SignInStarted / ConnectStarted BoxAttestation when present or when org-key trust
 * mode requires one. Makes zero extra HTTP calls for hosted responses without an attestation.
 */
export async function verifySignInAttestation(
  http: Http,
  agentalRoots: readonly string[],
  trust: SealingTrustOptions | undefined,
  signIn: { id?: string; userCode?: string | null; verificationUrl?: string | null; authorizeUrl?: string | null; expiresAt: string; attestation?: BoxAttestation } | null,
  kind: "sign-in" | "connect",
  target: string,
): Promise<boolean> {
  if (!signIn) return false;
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const envRoot = proc?.env?.["AGENTAL_ORG_ROOT"]?.trim() || undefined;
  const envDomain = proc?.env?.["AGENTAL_AUTHORITATIVE_DOMAIN"]?.trim() || undefined;
  const merged: SealingTrustOptions = {
    ...(trust?.apiUrl === undefined && http.apiUrl ? { apiUrl: http.apiUrl } : {}),
    ...trust,
  };
  const hasExplicitOrgTrust = Boolean(
    merged.orgRoot || envRoot || merged.pointer || merged.authoritativeDomain || envDomain,
  );
  if (!signIn.attestation && !hasExplicitOrgTrust && !merged.tofu) {
    return false;
  }
  const org = await resolveCallerOrg(http);
  if (!org) {
    throw new AgentalError("The API did not say which organization this key acts in, so server attestation could not be verified.");
  }
  const tofuEntry = merged.tofu && merged.apiUrl ? merged.tofu.get(merged.apiUrl, org) : null;
  if (!signIn.attestation && !hasExplicitOrgTrust && !tofuEntry?.orgRoot) {
    return false;
  }
  const keyResp = (await http.json<SealingKeysResponse>({ method: "GET", path: "/v1/secrets/key", replay: true })).body;
  const rawDomain = merged.authoritativeDomain ?? envDomain ?? tofuEntry?.authoritativeDomain ?? keyResp.authoritativeDomain;
  const orgMode = Boolean(rawDomain) || isOrgKeyMode(keyResp, org, merged);
  if (!signIn.attestation) {
    if (orgMode) {
      throw new AgentalError(`Organization ${org} requires a signed box attestation for ${kind} responses, but none was returned.`);
    }
    return false;
  }
  if (!signIn.id) {
    throw new AgentalError(`Server returned a ${kind} attestation without a sign-in id.`);
  }
  let roots: readonly string[];
  let group: string;
  if (orgMode) {
    if (keyResp.policy === "hosted") {
      throw new AgentalError(`Organization ${org} is pinned to its own sealing root, refusing downgrade to hosted mode.`);
    }
    let pointer = merged.pointer ?? null;
    if (pointer === null && rawDomain) {
      const domain = validateAuthoritativeDomain(rawDomain);
      pointer = await (merged.resolvePointer ? merged.resolvePointer(domain) : resolveAuthoritativePointer(domain));
    }
    const rootSources = [
      merged.orgRoot ?? envRoot,
      pointer?.root,
      tofuEntry?.orgRoot,
      keyResp.orgRootPublicKey,
    ].filter((value): value is string => typeof value === "string" && value !== "");
    if (rootSources.length === 0) {
      throw new AgentalError(`Organization ${org} has no registered orgRootPublicKey to verify ${kind} attestation.`);
    }
    const pinned = rootSources[0]!;
    if (rootSources.some((src) => agentalRoots.includes(src) || ROOT_PUBLIC_KEYS.includes(src))) {
      throw new AgentalError(`Organization ${org} sealing root cannot be one of agental's built-in root keys.`);
    }
    const decodeKey = (raw: string): Uint8Array => {
      if (!/^[A-Za-z0-9_-]{43}$/.test(raw) || !"AEIMQUYcgkosw048".includes(raw[42]!)) {
        throw new AgentalError(`Organization ${org} has an invalid Ed25519 root key encoding.`);
      }
      const bin = atob(raw.replace(/-/g, "+").replace(/_/g, "/") + "=");
      return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    };
    const pinnedBytes = decodeKey(pinned);
    for (const src of rootSources) {
      const srcBytes = decodeKey(src);
      if (srcBytes.length !== pinnedBytes.length || srcBytes.some((b, i) => b !== pinnedBytes[i])) {
        throw new AgentalError(`Organization ${org} root key mismatch between pinned trust state, pointer, and API response.`);
      }
    }
    roots = [pinned];
    group = org;
  } else {
    roots = agentalRoots;
    group = "agental";
  }
  await verifyBoxAttestation(
    {
      id: signIn.id,
      userCode: signIn.userCode ?? null,
      verificationUrl: signIn.verificationUrl ?? null,
      authorizeUrl: signIn.authorizeUrl ?? null,
      expiresAt: signIn.expiresAt,
    },
    signIn.attestation,
    { kind, organization: org, group, target },
    { roots, ...(merged.now ? { now: merged.now } : {}) },
  );
  return true;
}
