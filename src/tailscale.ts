import { AgentalError } from "./errors.js";
import type { Http } from "./http.js";
import type { SealingTrustOptions } from "./org-sealing.js";
import { ROOT_PUBLIC_KEYS } from "./sealed.js";
import { sealForAccount } from "./secrets.js";
import type { TailscaleIntegration } from "./types.js";

/** The secret's name and its one host, as agental's servers open it to mint a node's key. */
const SECRET_NAME = "TAILSCALE_OAUTH";
const SECRET_HOST = "api.tailscale.com";

/**
 * The account's Tailscale OAuth client (docs/tailscale.md): its sandboxes join the account's
 * tailnet as nodes of their own, each minted a single-use key with it by agental's servers. Its
 * secret is sealed here, before it is sent, with the purpose "tailscale-oauth": the API keeps it
 * and can never read it, and a server opens it to mint a key and for nothing else. The client
 * needs the scopes auth_keys and devices:core (so a node is deleted with its sandbox), and owns
 * the tags its nodes join with. Only an owner connects or disconnects it.
 */
export class Tailscale {
  constructor(
    private readonly http: Http,
    private readonly roots: readonly string[] = ROOT_PUBLIC_KEYS,
    private readonly trust?: SealingTrustOptions,
  ) {}

  /** Whether a client is connected, and which: never its secret. It takes a key with tailscale.read that reaches the whole account. */
  async get(): Promise<TailscaleIntegration> {
    return (await this.http.json<TailscaleIntegration>({ method: "GET", path: "/v1/integrations/tailscale", replay: true })).body;
  }

  /** Connects the OAuth client, or replaces the one connected: its id, and its secret (tskey-client-…), sealed here. */
  async connect(clientId: string, secret: string): Promise<TailscaleIntegration> {
    // A client's secret names its client: tskey-client-<id>-<secret>.
    if (!secret.startsWith(`tskey-client-${clientId}-`)) {
      throw new AgentalError(`That is not Tailscale OAuth client ${clientId}'s secret, which starts tskey-client-${clientId}-. Nothing was sent.`);
    }
    const clientSecret = await sealForAccount(this.http, this.roots, SECRET_NAME, secret, [SECRET_HOST], "tailscale-oauth", undefined, this.trust);
    return (await this.http.json<TailscaleIntegration>({ method: "PUT", path: "/v1/integrations/tailscale", body: { clientId, clientSecret }, replay: true })).body;
  }

  /**
   * Takes every sandbox off the tailnet, each node asked to be deleted from it, then forgets the
   * client. One that cannot be taken off now (starting, moving) refuses it with 409
   * tailnet_nodes_remain, the client kept; nothing connected is 404. An owner's key with
   * tailscale.write.
   */
  async disconnect(): Promise<void> {
    await this.http.send({ method: "DELETE", path: "/v1/integrations/tailscale" });
  }
}
