import { AgentalError } from "./errors.js";
import type { Http } from "./http.js";
import { ROOT_PUBLIC_KEYS } from "./sealed.js";
import { sealForAccount } from "./secrets.js";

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
  signIn: { userCode: string | null; verificationUrl: string | null; authorizeUrl: string | null; expiresAt: string } | null;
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
    return (await this.http.json<Subscription>({ method: "POST", path: `${this.path(agent)}/sign-in` })).body;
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
    const [sealed] = await sealForAccount(this.http, this.roots, secret, trimmed, [CLAUDE_TOKEN_HOST], "sign-in-code");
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
