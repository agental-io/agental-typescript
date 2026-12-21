import { AgentalError } from "./errors.js";
import type { Http } from "./http.js";
import type { BoxAttestation, SealingTrustOptions } from "./org-sealing.js";
import { ROOT_PUBLIC_KEYS } from "./sealed.js";
import { sealForAccount } from "./secrets.js";
import { verifySignInAttestation } from "./subscriptions.js";
import type { Connection, ConnectionApp } from "./types.js";

/** Begins a connection's sign-in through agental's own app for a service, or through an app of yours. */
export type ConnectOptions = {
  /** The variable its sandboxes read the token from, as GITHUB_TOKEN; for the account's own, also the account secret it is kept as. */
  name: string;
  /** What to ask the service for, in its own words, as ["repo"]. */
  scopes?: string[];
  /** Your own id for one of your users: the connection is theirs, and only a sandbox made for them uses it. Send them the link yourself. */
  user?: string;
} & (
  | {
      /** A service agental's servers sign in to through agental's own app, so you register nothing: "github". */
      service: string;
      app?: never;
      returnUrl?: never;
    }
  | {
      /** The app of yours, kept with apps.put(), to sign in through. */
      app: string;
      /** The service agental's servers list that the app is for, as "github". Left out for an app put with a service's addresses. */
      service?: string;
      /** Where the browser goes once the service sent it back, with connection and connected added: one of the app's returnUrls. */
      returnUrl?: string;
    }
);

/** An OAuth app of yours, as apps.put() takes it. Its secret is sealed here and never sent in the clear. */
export interface ConnectionAppInput {
  clientId: string;
  /** Sealed here, on this computer, for agental's servers alone: the API keeps it and can never read it. */
  clientSecret: string;
  /**
   * The service the app signs in to. One agental's servers list, by its id, as "github": its addresses
   * are agental's own, and connect() names it beside app. Any other, by its addresses, sealed with the
   * secret, so nobody who cannot open the app can say where its tokens go.
   */
  service: string | {
    /** The service's authorization page, https. */
    authorizeUrl: string;
    /** Where a code is swapped for a token, https: the app's secret goes to this host alone. */
    tokenUrl: string;
    /** The hosts the token may be sent to from a sandbox, 1 to 16, as api.example.com. */
    hosts: string[];
    /** "basic" for a service that takes the app's id and secret as a Basic credential; "post" (the default) in the body. */
    clientAuth?: "basic" | "post";
    /** Extra parameters for the authorization page, at most 8, as { access_type: "offline" }. */
    authorizeParams?: Record<string, string>;
  };
  /** Where your users' browsers may be sent on to once the service sent them back: https, or http on localhost, at most 20. Left out, the ones it had are kept. */
  returnUrls?: string[];
  /** Organization root Ed25519 signature over ConnectionAppMessage, required on org-owned servers (#2761). */
  rootSignature?: string;
}

/** The account's OAuth apps, and the address to register each with at its service. */
export interface ConnectionApps {
  apps: ConnectionApp[];
  /** Register each app at its service with this as its redirect (callback) address. */
  returnUrl: string;
}

// As the box takes an app's value (deploy/box/hidden-proxy/connect.go serviceOf): checked here, since
// the API cannot open it, and an app the box refuses is only found out when a sign-in begins.
const CLIENT_ID = /^[\x21-\x7E]{1,256}$/;
const SHORTEST_SECRET = 8;
const LONGEST_SECRET = 4096;
const HOST = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4 = /^[0-9.]+$/;
const PATH = /^(\/[A-Za-z0-9._~-]+)*\/?$/;
const PARAM = /^[a-z][a-z0-9_]{0,31}$/;
const SCOPE = /^[\x21\x23-\x5B\x5D-\x7E]{1,256}$/;
/** The service page's parameters that are the box's to write. */
const OWN_PARAMS = new Set(["response_type", "client_id", "client_secret", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"]);

/**
 * The account's connections (docs/connections.md): accounts at other services, as GitHub, that its
 * sandboxes act in without ever holding the token. A person approves a sign-in on the service's own
 * page, through the one-time link connect() answers; the token is then kept sealed, renewed by
 * agental's servers, and put in by a sandbox's proxy only on requests to the service's hosts. A
 * sandbox uses one when its template or its create names it (sandboxes.create({ connections })),
 * and one of your users' only when it is made for that user ({ user, userConnections }).
 *
 * Nothing here ever reads a token. They take a key that reaches the whole account.
 */
export class Connections {
  /** The OAuth apps of yours that connections sign in through, each secret sealed here before it is sent. */
  readonly apps: ConnectionAppsApi;

  constructor(
    private readonly http: Http,
    roots: readonly string[] = ROOT_PUBLIC_KEYS,
    private readonly trust?: SealingTrustOptions,
  ) {
    this.apps = new ConnectionAppsApi(http, roots, trust);
  }

  /** The account's own connections, or with user, that user's alone. */
  async list(options: { user?: string } = {}): Promise<Connection[]> {
    return (await this.http.json<{ connections: Connection[] }>({ method: "GET", path: "/v1/connections", query: { user: options.user }, replay: true })).body.connections;
  }

  /**
   * Begins a connection's sign-in: a new connection, or one of the same name signed in again. Open
   * its signIn.url in the browser where the person approves it, within 30 minutes: the link works
   * once, and only that browser can finish it. Then waitUntilConnected(). It goes through
   * agental's app for service, or through an app of yours; with user, it is that user's.
   */
  async connect(options: ConnectOptions): Promise<Connection> {
    const { name, scopes, user } = options;
    const body = {
      name,
      ...(options.service !== undefined ? { service: options.service } : {}),
      ...(options.app !== undefined ? { app: options.app } : {}),
      ...(scopes !== undefined ? { scopes } : {}),
      ...(user !== undefined ? { user } : {}),
      ...("returnUrl" in options && options.returnUrl !== undefined ? { returnUrl: options.returnUrl } : {}),
    };
    // Not sent again by itself: a second POST begins another sign-in, and the first link stops working.
    const made = (await this.http.json<Connection>({ method: "POST", path: "/v1/connections", body })).body;
    const signIn = made.signIn as { id?: string; authorizeUrl?: string; expiresAt: string; attestation?: BoxAttestation } | null;
    await verifySignInAttestation(this.http, this.apps.roots, this.trust, signIn, "connect", options.service ?? "custom");
    return made;
  }

  /** One connection. A sign-in under way is asked after on its server first. Its signIn.url is null here: only connect() answers the link. */
  async get(id: string): Promise<Connection> {
    return (await this.http.json<Connection>({ method: "GET", path: this.path(id), replay: true })).body;
  }

  /**
   * Asks after a connection until its sign-in is no longer under way, or timeoutMs passes (30
   * minutes unless given, as long as a link works), and answers it as it is then: signed_in, or
   * why it is not.
   */
  async waitUntilConnected(id: string, options: { intervalMs?: number; timeoutMs?: number } = {}): Promise<Connection> {
    const until = Date.now() + (options.timeoutMs ?? 30 * 60_000);
    for (;;) {
      const now = await this.get(id);
      if (now.state !== "signing_in" || Date.now() >= until) {
        return now;
      }
      // Each ask asks the sign-in's server: no faster than once a second.
      const interval = Number.isFinite(options.intervalMs) ? Math.max(options.intervalMs as number, 1_000) : 3_000;
      await new Promise((resolve) => setTimeout(resolve, Math.min(interval, Math.max(until - Date.now(), 0))));
    }
  }

  /**
   * Deletes a connection here: its token and refresh token, and for the account's own, its secret,
   * taken off every template and sandbox that used it. It is not ended at the service: end it there too.
   */
  async remove(id: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: this.path(id) });
  }

  /** Deletes all of one of your users' connections, as remove() does each: for a user who leaves your product. Answers how many. */
  async removeUser(user: string): Promise<number> {
    return (await this.http.json<{ removed: number }>({ method: "DELETE", path: "/v1/connections", query: { user } })).body.removed;
  }

  private path(id: string): string {
    return `/v1/connections/${encodeURIComponent(id)}`;
  }
}

/** The OAuth apps of yours that connections sign in through. */
export class ConnectionAppsApi {
  constructor(
    private readonly http: Http,
    readonly roots: readonly string[],
    private readonly trust?: SealingTrustOptions,
  ) {}

  /** The apps, never what they hold, and the address to register each with at its service as its redirect (callback). */
  async list(): Promise<ConnectionApps> {
    return (await this.http.json<ConnectionApps>({ method: "GET", path: "/v1/connections/apps", replay: true })).body;
  }

  /**
   * Keeps an app, in place of one of the same name. Its id, secret and service are sealed here,
   * for agental's servers alone, as the app's name and for the purpose connection-app, to the
   * service's token host: a server opens it only to sign in or renew there. The plain secret is
   * never sent. Register the app at its service with list()'s returnUrl first.
   */
  async put(name: string, app: ConnectionAppInput): Promise<ConnectionApp> {
    const { value, tokenHost } = connectionAppValue(app);
    // One envelope, as the API keeps one: during a change of key, agental's servers seal the
    // apps sealed to the old key again to the new.
    const [sealed] = await sealForAccount(this.http, this.roots, name, value, [tokenHost], "connection-app", undefined, this.trust);
    const body = { sealed, ...(app.returnUrls !== undefined ? { returnUrls: app.returnUrls } : {}) };
    return (await this.http.json<ConnectionApp>({ method: "PUT", path: this.path(name), body, replay: true })).body;
  }

  /** Deletes an app no connection signs in through; one in use is refused with 409 app_in_use. */
  async remove(name: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: this.path(name) });
  }

  private path(name: string): string {
    return `/v1/connections/apps/${encodeURIComponent(name)}`;
  }
}

/**
 * The host an app's secret is sent to, for each service agental's servers list. Held here and not
 * asked of the API, whose answer would otherwise say where the secret may go. The repository's
 * test/connection-services.test.ts holds it to the servers' own list.
 */
export const LISTED_TOKEN_HOSTS: Readonly<Record<string, string>> = {
  github: "github.com",
  linear: "api.linear.app",
  gitlab: "gitlab.com",
  jira: "auth.atlassian.com",
  asana: "app.asana.com",
  hubspot: "api.hubapi.com",
  dropbox: "api.dropboxapi.com",
  airtable: "airtable.com",
  pagerduty: "identity.pagerduty.com",
};

/**
 * What an app's envelope holds, as the box reads it (deploy/box/hidden-proxy/connect.go connectApp),
 * and the token host it is sealed for: the only host the box sends the secret to. Throws, before
 * anything is sealed or sent, for what the box would refuse once a sign-in begins. A service given by
 * its id is one the boxes list: the app then holds no address, and LISTED_TOKEN_HOSTS says its token host.
 */
export function connectionAppValue(app: ConnectionAppInput): { value: string; tokenHost: string } {
  const { clientId, clientSecret, service } = app;
  if (!CLIENT_ID.test(clientId)) {
    refuse("A client id is one word of printable characters, at most 256");
  }
  // The box counts bytes.
  const secretBytes = new TextEncoder().encode(clientSecret).length;
  if (secretBytes < SHORTEST_SECRET || secretBytes > LONGEST_SECRET) {
    refuse(`A client secret is ${SHORTEST_SECRET} to ${LONGEST_SECRET} bytes`);
  }
  if (typeof service === "string") {
    const tokenHost = Object.hasOwn(LISTED_TOKEN_HOSTS, service) ? LISTED_TOKEN_HOSTS[service] : undefined;
    if (tokenHost === undefined) {
      return refuse(`This SDK knows no service ${service} that agental's servers list: it knows ${Object.keys(LISTED_TOKEN_HOSTS).join(", ")}. Give another service by its addresses`);
    }
    return { value: JSON.stringify({ clientId, clientSecret, ...checkedRootSignature(app.rootSignature) }), tokenHost };
  }
  const tokenUrl = serviceAddress(service.tokenUrl, "tokenUrl");
  const authorizeUrl = serviceAddress(service.authorizeUrl, "authorizeUrl");
  // As the box matches them: a host sealed as "API.example.com" would never match.
  // ASCII first: toLowerCase() folds some other letters into ASCII ones, as the Kelvin sign into k.
  const plainHosts = service.hosts.every((host) => typeof host === "string" && /^[\x00-\x7F]*$/.test(host));
  const hosts = plainHosts ? [...new Set(service.hosts.map((host) => host.trim().toLowerCase()))] : [];
  if (hosts.length === 0 || hosts.length > 16 || !hosts.every((host) => HOST.test(host))) {
    refuse("service.hosts names 1 to 16 hosts its token may be sent to, each a name as api.example.com or *.example.com");
  }
  if (service.clientAuth !== undefined && service.clientAuth !== "basic" && service.clientAuth !== "post") {
    refuse('service.clientAuth is "basic" or "post"');
  }
  const params = Object.entries(service.authorizeParams ?? {});
  if (params.length > 8 || !params.every(([name, value]) => PARAM.test(name) && !OWN_PARAMS.has(name) && typeof value === "string" && SCOPE.test(value))) {
    refuse(`service.authorizeParams holds at most 8, each named in lowercase letters, digits and _, none of ${[...OWN_PARAMS].join(", ")}, with a value of printable characters and no space, quote or backslash`);
  }
  const value = JSON.stringify({
    clientId,
    clientSecret,
    service: {
      authorizeUrl: authorizeUrl.href,
      tokenUrl: tokenUrl.href,
      hosts,
      ...(service.clientAuth !== undefined ? { clientAuth: service.clientAuth } : {}),
      ...(service.authorizeParams !== undefined ? { authorizeParams: service.authorizeParams } : {}),
    },
    ...checkedRootSignature(app.rootSignature),
  });
  return { value, tokenHost: tokenUrl.hostname };
}

/**
 * A service's address as the box takes one (connect.go publicHTTPS): https to a named host on the
 * usual port, with no user, query or fragment, and a path written plainly. Answered with its host in
 * lower case, as the box matches it, or refused naming the field.
 */
function serviceAddress(raw: string, field: string): URL {
  // ASCII with no space or control character: new URL() drops some of those and folds some other
  // letters into ASCII ones, so what was typed would not be what is sealed.
  if (typeof raw !== "string" || !/^[\x21-\x7E]+$/.test(raw)) {
    refuse(`service.${field} is https to a named host, on the usual port, with no user, query or fragment, and a plain path`);
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return refuse(`service.${field} is not an address`);
  }
  // new URL() resolves dot steps and drops an empty query or fragment, which the box refuses: read them in what was written.
  const written = raw.replace(/^[a-z]+:\/\/[^/?#]*/i, "");
  const plain =
    raw.length <= 512 &&
    url.protocol === "https:" &&
    url.username === "" &&
    url.password === "" &&
    !/[?#]/.test(raw) &&
    // An explicit :443 is the usual port, and new URL() leaves it out.
    url.port === "" &&
    !IPV4.test(url.hostname) &&
    !url.hostname.startsWith("[") &&
    HOST.test(url.hostname) &&
    !url.hostname.startsWith("*.") &&
    PATH.test(written) &&
    !/(^|\/)\.\.?(\/|$)/.test(written);
  if (!plain) {
    refuse(`service.${field} is https to a named host, on the usual port, with no user, query or fragment, and a plain path`);
  }
  return url;
}

function checkedRootSignature(sig: string | undefined): { rootSignature?: string } {
  if (sig === undefined) return {};
  if (typeof sig !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(sig) || !"AQgw".includes(sig[85]!)) {
    refuse("rootSignature must be a canonical 64-byte base64url Ed25519 signature");
  }
  return { rootSignature: sig };
}

function refuse(why: string): never {
  throw new AgentalError(`${why}. Nothing was sent.`);
}
