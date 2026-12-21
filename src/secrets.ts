import { AgentalError, ApiError } from "./errors.js";
import type { Http } from "./http.js";
import {
  resolveSealingTargets,
  type OrgSecretPolicy,
  type OrgSecretPolicyPatch,
  type ResolvedSealingTargets,
  type SealingKeysResponse,
  type SealingTrustOptions,
} from "./org-sealing.js";
import { ROOT_PUBLIC_KEYS, seal, type SealedEnvelope, type SealedPurpose } from "./sealed.js";

/** One of the account's secrets, as the API keeps it: never its value, which it cannot read. */
export interface AccountSecret {
  /** Its name: the variable the commands of a template or sandbox that uses it see. */
  name: string;
  /** The hosts its value goes to, over HTTPS. */
  hosts: string[];
  /** The ids of the keys it is sealed to. */
  sealedTo: string[];
  usedBy: { templates: string[]; sandboxes: string[] };
  /** Those of usedBy that use it under a variable of another name, and that variable. Absent from an API before it. */
  usedAs?: Array<{ kind: "template" | "sandbox"; id: string; variable: string }>;
  /** The running sandboxes whose server did not open it, and why: they send its stand-in as it is. */
  refused: Array<{ sandboxId: string; why: string }>;
  createdAt: string;
  updatedAt: string;
}

/** The least a value may hold: the API cannot check a sealed one, so it is checked here. */
const SHORTEST_VALUE = 8;

/**
 * The account's secrets (docs/sealed-secrets.md): values sealed here, before they are sent, to a
 * key only agental's servers hold, so that the API keeps them and can never read them back. A
 * template or a sandbox uses one with its secrets' use(): its commands see a stand-in, and the
 * proxy on its server puts the value in on HTTPS requests to the secret's hosts, and nowhere else.
 *
 * Before sealing, the key the API publishes is checked against agental's root key built into
 * this package: one it did not sign is refused, whatever the API says.
 */
export class AccountSecrets {
  constructor(
    private readonly http: Http,
    private readonly roots: readonly string[] = ROOT_PUBLIC_KEYS,
    private readonly allowTestKey?: boolean,
    private readonly trust?: SealingTrustOptions,
  ) {}

  /** Returns the organization's sealing-key policy, registered root key, Rekor v2 proof, and hardening flags. */
  async policy(): Promise<OrgSecretPolicy> {
    return (await this.http.json<OrgSecretPolicy>({ method: "GET", path: "/v1/secrets/policy", replay: true })).body;
  }

  /** Updates the organization's sealing-key policy (root key, v2 sealing key, Rekor proof, dual-seal opt-in, hardening flags). */
  async updatePolicy(patch: OrgSecretPolicyPatch): Promise<OrgSecretPolicy> {
    return (await this.http.json<OrgSecretPolicy>({ method: "PUT", path: "/v1/secrets/policy", body: patch })).body;
  }

  async list(): Promise<AccountSecret[]> {
    return (await this.http.json<{ secrets: AccountSecret[] }>({ method: "GET", path: "/v1/secrets", replay: true })).body.secrets;
  }

  async get(name: string): Promise<AccountSecret> {
    return (await this.http.json<AccountSecret>({ method: "GET", path: this.path(name), replay: true })).body;
  }

  /**
   * Seals value here and keeps it as the secret name, going to hosts: a new secret, or a new value
   * and hosts for one there is. Hosts are names such as api.github.com, or *.example.com, 1 to 10.
   * The value is at least 8 characters.
   */
  async set(name: string, value: string, options: { hosts: string[] }): Promise<AccountSecret> {
    if (value.length < SHORTEST_VALUE) {
      throw new AgentalError(`${name}'s value is ${value.length} characters: a secret is at least ${SHORTEST_VALUE}, and the API cannot check a sealed one.`);
    }
    // Sealed as the API keeps them: a host sealed as " API.github.com" would never match the table's.
    const hosts = [...new Set(options.hosts.map((host) => host.trim().toLowerCase()).filter((host) => host.length > 0))];
    const sealed = await this.sealFor(name, value, hosts);
    try {
      return (await this.http.json<AccountSecret>({ method: "POST", path: "/v1/secrets", body: { name, hosts, sealed } })).body;
    } catch (error) {
      if (!(error instanceof ApiError) || error.code !== "secret_exists") {
        throw error;
      }
      return (await this.http.json<AccountSecret>({ method: "PUT", path: this.path(name), body: { hosts, sealed }, replay: true })).body;
    }
  }

  /**
   * Narrows the hosts a secret goes to, without its value: each has to be one it goes to now, or
   * under one of its wildcards. A new one is refused with hosts_widened, and needs set().
   */
  async narrowHosts(name: string, hosts: string[]): Promise<AccountSecret> {
    return (await this.http.json<AccountSecret>({ method: "PUT", path: this.path(name), body: { hosts }, replay: true })).body;
  }

  /** Deletes a secret, and takes it off every template and sandbox that used it, which it says. */
  async delete(name: string): Promise<AccountSecret["usedBy"]> {
    return (await this.http.json<{ usedBy: AccountSecret["usedBy"] }>({ method: "DELETE", path: this.path(name) })).body.usedBy;
  }

  /** Seals the value to every key of agental's servers (or the org's own servers) the API publishes, each checked first. */
  private async sealFor(name: string, value: string, hosts: string[]): Promise<SealedEnvelope[]> {
    return await sealForAccount(this.http, this.roots, name, value, hosts, "variable", this.allowTestKey, this.trust);
  }

  private path(name: string): string {
    return `/v1/secrets/${encodeURIComponent(name)}`;
  }
}

/**
 * Resolves the caller's active organization id via GET /v1/me, falling back to GET /v1/auth/me
 * strictly when GET /v1/me returns 403 key_action_forbidden (narrow keys without account.read).
 */
export async function resolveCallerOrg(http: Http): Promise<string> {
  try {
    return String((await http.json<{ activeOrganizationId?: unknown }>({ method: "GET", path: "/v1/me", replay: true })).body.activeOrganizationId ?? "");
  } catch (error) {
    if (error instanceof ApiError && error.status === 403 && error.code === "key_action_forbidden") {
      const auth = (await http.json<{ organizationId?: unknown }>({ method: "GET", path: "/v1/auth/me", replay: true })).body;
      const org = String(auth.organizationId ?? "");
      if (org) return org;
    }
    throw error;
  }
}

/**
 * Seals value for the account, here, to the verified sealing keys for this organization:
 * - Hosted orgs: agental's servers (and test-group keys only when explicitly opted in via allowTestKey or AGENTAL_ALLOW_TEST_KEY=1).
 * - Own-key orgs: the organization's own root-signed v2 key (with TOFU, authoritative pointer, and Rekor v2 verification),
 *   plus agental's key only for variable/tailscale-oauth when a valid org-root-signed dualSealOptIn is present.
 */
export async function sealForAccount(
  http: Http,
  roots: readonly string[],
  name: string,
  value: string,
  hosts: string[],
  purpose: SealedPurpose,
  allowTestKey?: boolean,
  trust?: SealingTrustOptions,
): Promise<SealedEnvelope[]> {
  const response = (await http.json<SealingKeysResponse>({ method: "GET", path: "/v1/secrets/key", replay: true })).body;
  const mergedTrust: SealingTrustOptions = {
    ...(trust?.apiUrl === undefined && http.apiUrl ? { apiUrl: http.apiUrl } : {}),
    ...trust,
    ...(allowTestKey !== undefined ? { allowTestKey } : {}),
  };
  const envProc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const maybeOrgMode = Boolean(
    mergedTrust.orgRoot ||
      envProc?.env?.["AGENTAL_ORG_ROOT"]?.trim() ||
      mergedTrust.pointer ||
      mergedTrust.authoritativeDomain ||
      envProc?.env?.["AGENTAL_AUTHORITATIVE_DOMAIN"]?.trim() ||
      mergedTrust.tofu ||
      response.policy === "own_only" ||
      response.policy === "dual" ||
      response.orgRootPublicKey,
  );
  if (!maybeOrgMode && !(response.keys ?? []).some((key) => key.owner === "agental")) {
    throw new AgentalError("The API publishes no key of agental's servers yet, so nothing can be sealed.");
  }
  // The organization a value is sealed for is the API's word (docs/sealed-secrets.md, "Use without reading").
  const org = await resolveCallerOrg(http);
  if (!org) {
    throw new AgentalError("The API did not say which organization this key acts in, so nothing could be sealed for it.");
  }
  const resolved: ResolvedSealingTargets = await resolveSealingTargets(response, org, purpose, roots, mergedTrust);
  return await Promise.all(
    resolved.targets.map((key) => {
      const keyRoots = key.owner === "agental" || key.owner === "test" ? roots : [resolved.orgRoot!];
      return seal(key, { value, hosts, org, name, purpose }, keyRoots);
    }),
  );
}
