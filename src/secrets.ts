import { AgentalError, ApiError } from "./errors.js";
import type { Http } from "./http.js";
import { ROOT_PUBLIC_KEYS, seal, verifySealingKey, type SealedEnvelope, type SealedPurpose, type SealingKey } from "./sealed.js";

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
  ) {}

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

  /** Seals the value to every key of agental's servers the API publishes, each checked against the root key first. */
  private async sealFor(name: string, value: string, hosts: string[]): Promise<SealedEnvelope[]> {
    return await sealForAccount(this.http, this.roots, name, value, hosts, "variable");
  }

  private path(name: string): string {
    return `/v1/secrets/${encodeURIComponent(name)}`;
  }
}

/**
 * Seals value for the account, here, to every key of agental's servers the API publishes, each
 * checked against the root keys first: a variable, or the account's Tailscale OAuth client's
 * secret, which a server opens for minting a node's key alone.
 */
export async function sealForAccount(http: Http, roots: readonly string[], name: string, value: string, hosts: string[], purpose: SealedPurpose): Promise<SealedEnvelope[]> {
  const { keys } = (await http.json<{ keys: SealingKey[] }>({ method: "GET", path: "/v1/secrets/key", replay: true })).body;
  const mine = keys.filter((key) => key.owner === "agental");
  if (mine.length === 0) {
    throw new AgentalError("The API publishes no key of agental's servers yet, so nothing can be sealed.");
  }
  // The organization a value is sealed for is the API's word (docs/sealed-secrets.md, "Use without reading").
  const org = String((await http.json<{ activeOrganizationId?: unknown }>({ method: "GET", path: "/v1/me", replay: true })).body.activeOrganizationId ?? "");
  if (!org) {
    throw new AgentalError("The API did not say which organization this key acts in, so nothing could be sealed for it.");
  }
  for (const key of mine) {
    await verifySealingKey(key, roots);
  }
  return await Promise.all(mine.map((key) => seal(key, { value, hosts, org, name, purpose }, roots)));
}
