import type { Http } from "./http.js";
import type { components } from "./openapi.js";

/** One of the organization's SSH public keys: never more of it than its fingerprint, with the templates whose sandboxes it logs in to. */
export type OrgSshKey = components["schemas"]["OrgSshKey"];

/**
 * A key let in or changed, and the sandboxes the change could not reach now: running ones whose
 * machine could not be asked, and stopped ones whose kept SSH port could not be closed. A key let
 * in reaches a running one at its next start. A change or a removal is tried again until it is in,
 * and until then the key it took away may still log in there: stopping the sandbox is the sure way.
 */
export interface OrgSshKeyChange {
  key: OrgSshKey;
  notReached: string[];
}

/**
 * A key let in for the organization. `added` is false when the organization had it already: it is
 * answered as it is, its templates unchanged (and false on a repeat of an ask whose answer was lost).
 * `fromTemplates` are the templates that let the key in themselves and gave it up to this list,
 * which picks them on top of those asked for.
 */
export interface OrgSshKeyAdded extends OrgSshKeyChange {
  added: boolean;
  fromTemplates: string[];
}

/** Every template, new ones too: what a key given no templates logs in to. */
export const EVERY_TEMPLATE = "*";

/**
 * The organization's SSH public keys (#2484): each logs in as root to the sandboxes of every
 * template, or of the templates picked for it. A key let in reaches the sandboxes that run now at
 * once; a key removed is taken out of them at once, and out of stopped ones before they next run.
 * Neither turns SSH on: a template's or a sandbox's SSH does that.
 *
 * Only an API key that reaches the whole organization may use these.
 */
export class OrgSshKeys {
  constructor(private readonly http: Http) {}

  /** The keys, in the order they were added. */
  async list(): Promise<OrgSshKey[]> {
    return (await this.http.json<{ keys: OrgSshKey[] }>({ method: "GET", path: "/v1/ssh-keys", replay: true })).body.keys;
  }

  async get(keyId: string): Promise<OrgSshKey> {
    return (await this.http.json<OrgSshKey>({ method: "GET", path: this.path(keyId), replay: true })).body;
  }

  /**
   * Lets one OpenSSH public key line in, as "ssh-ed25519 AAAA... you@laptop", to the sandboxes of
   * the templates given by id, or of every template when none are. A key the organization has
   * already is answered as it is, its templates unchanged: setTemplates() changes them.
   */
  async add(publicKey: string, options: { templates?: string[] } = {}): Promise<OrgSshKeyAdded> {
    const body = { publicKey, ...(options.templates === undefined ? {} : { templates: options.templates }) };
    // Adding the same key twice answers the key as it is, so a lost answer is safely asked again.
    // The answer to a second ask says no sandbox was missed: the first ask's own notReached, lost with it, is not known.
    return (await this.http.json<OrgSshKeyAdded>({ method: "POST", path: "/v1/ssh-keys", body, replay: true })).body;
  }

  /** Changes the templates whose sandboxes a key logs in to: ids, or [EVERY_TEMPLATE]. */
  async setTemplates(keyId: string, templates: string[]): Promise<OrgSshKeyChange> {
    return (await this.http.json<OrgSshKeyChange>({ method: "PUT", path: this.path(keyId), body: { templates }, replay: true })).body;
  }

  /** Removes a key from the organization and every sandbox of it. Answers the sandboxes it could not reach now: it is tried again on each until it is out, and until then it may still log in there. */
  async remove(keyId: string): Promise<string[]> {
    return (await this.http.json<{ notReached: string[] }>({ method: "DELETE", path: this.path(keyId) })).body.notReached;
  }

  private path(keyId: string): string {
    return `/v1/ssh-keys/${encodeURIComponent(keyId)}`;
  }
}
