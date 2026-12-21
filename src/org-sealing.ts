// Organization-owned sealing keys, box attestation, org-root-signed OAuth apps, dual-seal
// opt-ins, authoritative pointer resolution, and TOFU rollback protection (#2761, #4104;
// SEC-SEAL-1, SEC-SEAL-3).
//
// Pure WebCrypto with zero external dependencies and no static Node imports so it runs in both
// Node 20+ and browsers. Every canonical signing message matches deploy/box/hidden-proxy/
// (org_auth.go, keyring.go, certificate.go, connect.go) byte-for-byte.
import {
  parseWellKnownKeyPointer,
  selectDnsKeyPointer,
  verifyRekorProof,
  verifySealingKeyWithPointer,
  type AuthoritativeKeyPointer,
  type RekorTransparencyProof,
  type RekorTrustedLog,
} from "./rekor.js";
import { ROOT_PUBLIC_KEYS, SealingError, verifySealingKey, type SealedPurpose, type SealingKey } from "./sealed.js";
import type { components } from "./openapi.js";

type Schemas = components["schemas"];

/** An organization's sealing and secret-entry policy (GET /v1/secrets/policy). */
export type OrgSecretPolicy = Schemas["OrgSecretPolicy"];

/** Patch accepted by PUT /v1/secrets/policy. */
export type OrgSecretPolicyPatch = Schemas["OrgSecretPolicyPatch"];

/** A sealing key published by GET /v1/secrets/key, optionally carrying a cached Rekor v2 proof. */
export type SealingKeyWithProof = SealingKey & { rekorProof?: RekorTransparencyProof };

/** Organization-root-signed opt-in allowing an org's own servers to dual-seal to agental's public key. */
export interface DualSealOptIn {
  organization: string;
  agentalKid: string;
  seq: number;
  notAfter: string;
  signature: string;
}

/** Response returned by GET /v1/secrets/key. */
export interface SealingKeysResponse {
  keys: SealingKeyWithProof[];
  policy?: "hosted" | "own_only" | "dual";
  orgRootPublicKey?: string;
  authoritativeDomain?: string;
  disallowConsolePlaintext?: boolean;
  dualSealOptIn?: DualSealOptIn;
}

/** A box identity's Ed25519 signing and X25519 sealing public keys, base64url. */
export interface BoxIdentityPublic {
  sign: string;
  seal: string;
}

/** Admission certificate signed by a group's admitting key (deploy/box/hidden-proxy/certificate.go). */
export interface BoxCertificate {
  box: string;
  identity: BoxIdentityPublic;
  fleet: string;
  admittedAt: string;
  issuedAt: string;
  notAfter: string;
  admittingKid: string;
  signature: string;
}

/** Admitting key signed by a group's root key (deploy/box/hidden-proxy/keyring.go). */
export interface AdmittingKey {
  kid: string;
  owner?: string;
  publicKey: string;
  signature: string;
}

/** Box attestation binding a SignInStarted / ConnectStarted response to an admitted box. */
export interface BoxAttestation {
  kind: "sign-in" | "connect";
  box: string;
  organization: string;
  target: string;
  signature: string;
  certificate: BoxCertificate;
  admittingKey: AdmittingKey;
}

/** Fields of a SignInStarted / ConnectStarted covered by BoxAttestationMessage. */
export interface AttestedSignIn {
  id: string;
  userCode?: string | null;
  verificationUrl?: string | null;
  authorizeUrl?: string | null;
  expiresAt: string;
}

/** Local TOFU state persisted per (apiUrl, orgId) to catch root swaps, downgrades, and seq rollbacks. */
export interface KeyTrustEntry {
  apiUrl: string;
  orgId: string;
  orgRoot: string;
  maxSeq: number;
  lastKid: string;
  rekorVerified: boolean;
  /** High-water mark for org-root-signed DualSealOptIn.seq to prevent replay of older unexpired opt-ins. */
  dualSealMaxSeq?: number;
  authoritativeDomain?: string;
  updatedAt: string;
}

/** Storage adapter for local TOFU pins (in-memory for SDK tests, 0600 JSON file for CLI). */
export interface KeyTrustStore {
  get(apiUrl: string, orgId: string): KeyTrustEntry | null;
  set(entry: KeyTrustEntry): void;
}

/** Options controlling org-root verification, Rekor v2 checks, authoritative pointers, and TOFU. */
export interface SealingTrustOptions {
  /** Base API URL used to scope TOFU entries. */
  apiUrl?: string;
  /** Pinned org Ed25519 root public key (defaults to AGENTAL_ORG_ROOT). */
  orgRoot?: string;
  /** Minimum acceptable v2 sealing key seq (defaults to AGENTAL_MIN_SEQ). */
  minSeq?: number;
  /** Enterprise domain for _agental-key.<domain> TXT / .well-known pointer (defaults to AGENTAL_AUTHORITATIVE_DOMAIN). */
  authoritativeDomain?: string;
  /** Pre-resolved authoritative pointer (skips network/DNS lookup). */
  pointer?: AuthoritativeKeyPointer;
  /** Fail closed if an org sealing key lacks a Rekor v2 proof (defaults to AGENTAL_REQUIRE_REKOR=1). */
  requireRekorProof?: boolean;
  /** Optional Rekor v2 trusted log override (for tests or self-hosted logs). */
  trustedLogs?: readonly RekorTrustedLog[];
  /** Custom authoritative pointer resolver (used in tests or alternate runtimes). */
  resolvePointer?: (domain: string) => Promise<AuthoritativeKeyPointer>;
  /** Optional TOFU pin store. */
  tofu?: KeyTrustStore;
  /** Optional clock override for deterministic tests. */
  now?: Date;
  /** Explicit opt-in to also seal variable/tailscale-oauth secrets to a root-signed test-group key. */
  allowTestKey?: boolean;
}

/** Result returned by resolveSealingTargets() after every required check passes. */
export interface ResolvedSealingTargets {
  mode: "hosted" | "own_only" | "dual";
  orgId: string;
  orgRoot: string | null;
  targets: SealingKeyWithProof[];
  firstPin: boolean;
  rekorVerified: boolean;
  rekorWarning: boolean;
  authoritativeDomain: string | null;
}

/** Canonical OAuth specification for a service listed in deploy/box/hidden-proxy/connect.go. */
export interface ListedServiceSpec {
  authorizeUrl: string;
  tokenUrl: string;
  hosts: readonly string[];
  clientAuth: "basic" | "post";
  authorizeParams: Readonly<Record<string, string>>;
}

/**
 * Exact OAuth specifications for services built into agental's boxes
 * (deploy/box/hidden-proxy/connect.go connectServices). Held client-side so signing an org's
 * OAuth app never trusts addresses returned by the API.
 */
export const LISTED_SERVICE_SPECS: Readonly<Record<string, ListedServiceSpec>> = Object.freeze({
  github: Object.freeze({
    authorizeUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    hosts: Object.freeze(["api.github.com", "github.com"]),
    clientAuth: "post",
    authorizeParams: Object.freeze({}),
  }),
  linear: Object.freeze({
    authorizeUrl: "https://linear.app/oauth/authorize",
    tokenUrl: "https://api.linear.app/oauth/token",
    hosts: Object.freeze(["api.linear.app"]),
    clientAuth: "post",
    authorizeParams: Object.freeze({}),
  }),
  gitlab: Object.freeze({
    authorizeUrl: "https://gitlab.com/oauth/authorize",
    tokenUrl: "https://gitlab.com/oauth/token",
    hosts: Object.freeze(["gitlab.com"]),
    clientAuth: "post",
    authorizeParams: Object.freeze({}),
  }),
  jira: Object.freeze({
    authorizeUrl: "https://auth.atlassian.com/authorize",
    tokenUrl: "https://auth.atlassian.com/oauth/token",
    hosts: Object.freeze(["api.atlassian.com"]),
    clientAuth: "post",
    authorizeParams: Object.freeze({ audience: "api.atlassian.com", prompt: "consent" }),
  }),
  asana: Object.freeze({
    authorizeUrl: "https://app.asana.com/-/oauth_authorize",
    tokenUrl: "https://app.asana.com/-/oauth_token",
    hosts: Object.freeze(["app.asana.com"]),
    clientAuth: "post",
    authorizeParams: Object.freeze({}),
  }),
  hubspot: Object.freeze({
    authorizeUrl: "https://app.hubspot.com/oauth/authorize",
    tokenUrl: "https://api.hubapi.com/oauth/v3/token",
    hosts: Object.freeze(["api.hubapi.com"]),
    clientAuth: "post",
    authorizeParams: Object.freeze({}),
  }),
  dropbox: Object.freeze({
    authorizeUrl: "https://www.dropbox.com/oauth2/authorize",
    tokenUrl: "https://api.dropboxapi.com/oauth2/token",
    hosts: Object.freeze(["api.dropboxapi.com", "content.dropboxapi.com", "notify.dropboxapi.com"]),
    clientAuth: "post",
    authorizeParams: Object.freeze({ token_access_type: "offline" }),
  }),
  airtable: Object.freeze({
    authorizeUrl: "https://airtable.com/oauth2/v1/authorize",
    tokenUrl: "https://airtable.com/oauth2/v1/token",
    hosts: Object.freeze(["api.airtable.com"]),
    clientAuth: "basic",
    authorizeParams: Object.freeze({}),
  }),
  pagerduty: Object.freeze({
    authorizeUrl: "https://identity.pagerduty.com/oauth/authorize",
    tokenUrl: "https://identity.pagerduty.com/oauth/token",
    hosts: Object.freeze(["api.pagerduty.com", "api.eu.pagerduty.com"]),
    clientAuth: "post",
    authorizeParams: Object.freeze({}),
  }),
});

type Bytes = Uint8Array<ArrayBuffer>;

const BOX_ATTESTATION_LABEL = "agental box attestation v1";
const ADMITTING_KEY_LABEL = "agental admitting key v1";
const ADMITTING_KEY_LABEL_V2 = "agental admitting key v2";
const CERTIFICATE_LABEL = "agental box certificate v1";
const CONNECTION_APP_LABEL = "agental connection app v1";
const DUAL_SEAL_OPT_IN_LABEL = "agental dual seal opt-in v1";
const CERTIFICATE_LIFE_MS = 30 * 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS = 60 * 1000;

const GROUP_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const BOX_ID_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const SEALING_KID_RE = /^sk_[0-9a-f]{24}$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RFC3339_UTC_SECONDS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const RFC3339_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const ED25519_PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

interface NodeProcess {
  env?: Record<string, string | undefined>;
  getBuiltinModule?: (name: string) => unknown;
}

const runtime = (): NodeProcess | undefined => (globalThis as { process?: NodeProcess }).process;

function env(name: string): string | undefined {
  const value = runtime()?.env?.[name];
  return value?.trim() || undefined;
}

function subtle(): SubtleCrypto {
  const wc = globalThis.crypto?.subtle;
  if (!wc) {
    throw new SealingError("this runtime has no WebCrypto, so it cannot verify organization sealing keys");
  }
  return wc;
}

function utf8(text: string): Bytes {
  return new Uint8Array(new TextEncoder().encode(text));
}

function toBase64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(text: string): Bytes {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new SealingError("not base64url");
  }
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4));
  const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  if (toBase64url(bytes) !== text) {
    throw new SealingError("not base64url");
  }
  return bytes;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

function isOrgGroup(group: string): boolean {
  return GROUP_NAME_RE.test(group) && group !== "agental" && group !== "test";
}

function rootsContainAgentalRoot(roots: readonly string[]): boolean {
  return roots.some((root) => {
    try {
      const bytes = fromBase64url(root);
      return bytes.length === 32 && ROOT_PUBLIC_KEYS.includes(toBase64url(bytes));
    } catch {
      return false;
    }
  });
}

function sameRoot(a: string, b: string): boolean {
  try {
    const ba = fromBase64url(a);
    const bb = fromBase64url(b);
    return ba.length === 32 && bb.length === 32 && equalBytes(ba, bb);
  } catch {
    return false;
  }
}

function parseStrictUtcSeconds(raw: string, label: string): number {
  if (typeof raw !== "string" || !RFC3339_UTC_SECONDS_RE.test(raw)) {
    throw new SealingError(`${label} ${String(raw)} is not RFC 3339 UTC to the second`);
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms) || new Date(ms).toISOString().replace(".000Z", "Z") !== raw) {
    throw new SealingError(`${label} ${raw} is not a valid calendar time`);
  }
  return ms;
}

function truncateExpiresToUtcSeconds(raw: string): string {
  if (typeof raw !== "string" || !RFC3339_TIMESTAMP_RE.test(raw)) {
    throw new SealingError(`attestation: expiresAt ${String(raw)} is not a valid RFC 3339 timestamp`);
  }
  const base = raw.slice(0, 19);
  const year = Number(base.slice(0, 4));
  const month = Number(base.slice(5, 7));
  const day = Number(base.slice(8, 10));
  const hour = Number(base.slice(11, 13));
  const min = Number(base.slice(14, 16));
  const sec = Number(base.slice(17, 19));
  const check = new Date(Date.UTC(year, month - 1, day, hour, min, sec));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() + 1 !== month ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== min ||
    check.getUTCSeconds() !== sec
  ) {
    throw new SealingError(`attestation: expiresAt ${raw} is not a valid calendar time`);
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    throw new SealingError(`attestation: expiresAt ${raw} is not a valid timestamp`);
  }
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(".000Z", "Z");
}

async function importEd25519Private(seedB64u: string): Promise<CryptoKey> {
  const seed = fromBase64url(seedB64u);
  if (seed.length !== 32) {
    throw new SealingError("organization root private key seed must be 32 raw bytes in base64url");
  }
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + 32);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length);
  return await subtle().importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
}

async function verifyEd25519Any(message: string, sigB64u: string, roots: readonly string[]): Promise<boolean> {
  let sig: Bytes;
  try {
    sig = fromBase64url(sigB64u);
  } catch {
    return false;
  }
  if (sig.length !== 64) return false;
  const msgBytes = utf8(message);
  for (const root of roots) {
    let pub: Bytes;
    try {
      pub = fromBase64url(root);
    } catch {
      continue;
    }
    if (pub.length !== 32) continue;
    try {
      const key = await subtle().importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
      if (await subtle().verify({ name: "Ed25519" }, key, sig, msgBytes)) return true;
    } catch {
      continue;
    }
  }
  return false;
}

/** Go-compatible RFC 3986 / net/url.Values.Encode() for canonical connection-app signing. */
function goQueryEncode(params: Readonly<Record<string, string>>): string {
  const keys = Object.keys(params).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const encodeComponent = (text: string): string => {
    const bytes = utf8(text);
    let out = "";
    for (const b of bytes) {
      if (
        (b >= 0x41 && b <= 0x5a) ||
        (b >= 0x61 && b <= 0x7a) ||
        (b >= 0x30 && b <= 0x39) ||
        b === 0x2d ||
        b === 0x5f ||
        b === 0x2e ||
        b === 0x7e
      ) {
        out += String.fromCharCode(b);
      } else if (b === 0x20) {
        out += "+";
      } else {
        out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
      }
    }
    return out;
  };
  return keys.map((key) => `${encodeComponent(key)}=${encodeComponent(params[key] ?? "")}`).join("&");
}

function hasBadField(fields: readonly string[]): boolean {
  return fields.some((field) => typeof field !== "string" || field === "" || /[\n\u0000]/.test(field));
}

/** Canonical text signed by a box's admitting key (deploy/box/hidden-proxy/keyring.go). */
export function admittingKeyMessage(key: Pick<AdmittingKey, "kid" | "owner" | "publicKey">): string {
  if (key.owner) {
    return [ADMITTING_KEY_LABEL_V2, key.kid, key.owner, key.publicKey].join("\n");
  }
  return [ADMITTING_KEY_LABEL, key.kid, key.publicKey].join("\n");
}

/** An admitting key's id: "ak_" + first 24 hex chars of SHA-256(publicKey). */
export async function admittingKeyId(publicKey: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await subtle().digest("SHA-256", new Uint8Array(publicKey)));
  return `ak_${hex(digest.subarray(0, 12))}`;
}

/** Canonical text signed by an admitting key for a box admission certificate. */
export function certificateMessage(cert: Omit<BoxCertificate, "signature">): string {
  return [
    CERTIFICATE_LABEL,
    cert.box,
    cert.identity.sign,
    cert.identity.seal,
    cert.fleet,
    cert.admittedAt,
    cert.issuedAt,
    cert.notAfter,
    cert.admittingKid,
  ].join("\n");
}

/** Canonical text signed by a box's identity Ed25519 key for SignInStarted / ConnectStarted. */
export function boxAttestationMessage(
  started: AttestedSignIn,
  kind: "sign-in" | "connect",
  box: string,
  org: string,
  target: string,
): string {
  return [
    BOX_ATTESTATION_LABEL,
    kind,
    box,
    org,
    target,
    started.id,
    started.userCode ?? "",
    started.verificationUrl ?? "",
    started.authorizeUrl ?? "",
    truncateExpiresToUtcSeconds(started.expiresAt),
  ].join("\n");
}

/** Verifies `roots -> admittingKey -> certificate` for a group and returns the certified peer Ed25519 signing key. */
export async function verifyBoxCertificateChain(
  cert: BoxCertificate,
  adm: AdmittingKey,
  expected: { box: string; group: string; signPub?: string },
  options: { roots: readonly string[]; lostMarks?: Readonly<Record<string, string>>; now?: Date },
): Promise<string> {
  if (!GROUP_NAME_RE.test(expected.group)) {
    throw new SealingError(`attestation: invalid group ${expected.group}`);
  }
  if (options.roots.length === 0) {
    throw new SealingError("attestation: no root keys configured");
  }
  if (isOrgGroup(expected.group) && rootsContainAgentalRoot(options.roots)) {
    throw new SealingError(`attestation: organization group ${expected.group} cannot trust agental's root key`);
  }
  if (!BOX_ID_RE.test(expected.box)) {
    throw new SealingError(`attestation: invalid box id ${expected.box}`);
  }
  if (!adm || hasBadField([adm.kid, adm.publicKey, adm.signature])) {
    throw new SealingError("attestation: admitting key has empty or invalid field");
  }
  const admOwner = adm.owner ?? "";
  if (admOwner === "") {
    if (expected.group !== "agental") {
      throw new SealingError(`attestation: admitting key ${adm.kid} for group ${expected.group} must bind its owner`);
    }
  } else if (admOwner !== expected.group || /[\n\u0000]/.test(admOwner)) {
    throw new SealingError(`attestation: admitting key ${adm.kid} is for group ${admOwner}, not ${expected.group}`);
  }
  const admPub = fromBase64url(adm.publicKey);
  if (admPub.length !== 32 || adm.kid !== (await admittingKeyId(admPub))) {
    throw new SealingError(`attestation: admitting key ${adm.kid} does not match its public key`);
  }
  if (!(await verifyEd25519Any(admittingKeyMessage(adm), adm.signature, options.roots))) {
    throw new SealingError(`attestation: admitting key ${adm.kid} is not signed by a trusted root key`);
  }
  if (!cert || !cert.identity || hasBadField([cert.box, cert.identity.sign, cert.identity.seal, cert.fleet, cert.admittingKid, cert.signature])) {
    throw new SealingError("attestation: certificate has empty or invalid field");
  }
  if (cert.box !== expected.box) {
    throw new SealingError("attestation: certificate box does not match expected box");
  }
  if (cert.fleet !== expected.group) {
    throw new SealingError(`attestation: certificate is for group ${cert.fleet}, not ${expected.group}`);
  }
  if (cert.admittingKid !== adm.kid) {
    throw new SealingError("attestation: certificate admittingKid does not match admittingKey");
  }
  const peerSignPub = fromBase64url(cert.identity.sign);
  const peerSealPub = fromBase64url(cert.identity.seal);
  if (peerSignPub.length !== 32 || peerSealPub.length !== 32) {
    throw new SealingError("attestation: certificate identity keys must be 32 bytes");
  }
  if (expected.signPub !== undefined && cert.identity.sign !== expected.signPub) {
    throw new SealingError("attestation: certificate identity signing key does not match TLS peer key");
  }
  const admittedMs = parseStrictUtcSeconds(cert.admittedAt, "certificate.admittedAt");
  const issuedMs = parseStrictUtcSeconds(cert.issuedAt, "certificate.issuedAt");
  const notAfterMs = parseStrictUtcSeconds(cert.notAfter, "certificate.notAfter");
  if (issuedMs < admittedMs) {
    throw new SealingError("attestation: certificate was issued before its box was admitted");
  }
  if (issuedMs >= notAfterMs || notAfterMs - issuedMs > CERTIFICATE_LIFE_MS) {
    throw new SealingError("attestation: certificate validity window exceeds 30 days");
  }
  if (!(await verifyEd25519Any(certificateMessage(cert), cert.signature, [adm.publicKey]))) {
    throw new SealingError("attestation: certificate signature did not verify under admittingKey");
  }
  const now = options.now ?? new Date();
  const nowMs = now.getTime();
  if (nowMs < issuedMs - CLOCK_SKEW_MS || nowMs >= notAfterMs) {
    throw new SealingError(`attestation: certificate is not valid at ${now.toISOString()}`);
  }
  const lostAt = options.lostMarks?.[cert.box];
  if (lostAt !== undefined) {
    const lostMs = parseStrictUtcSeconds(lostAt, "lostMark");
    if (admittedMs <= lostMs) {
      throw new SealingError(`attestation: box ${cert.box} was declared lost at ${lostAt}`);
    }
  }
  return cert.identity.sign;
}

/** Verifies a BoxAttestation chained strictly to `options.roots` (and rejects agental roots for org groups). */
export async function verifyBoxAttestation(
  started: AttestedSignIn,
  att: BoxAttestation,
  expected: { kind: "sign-in" | "connect"; organization: string; group?: string; target?: string },
  options: { roots: readonly string[]; lostMarks?: Readonly<Record<string, string>>; now?: Date },
): Promise<void> {
  if (!att || typeof att !== "object") {
    throw new SealingError("attestation: missing attestation");
  }
  if (att.kind !== "sign-in" && att.kind !== "connect") {
    throw new SealingError(`attestation: invalid kind ${String(att.kind)}`);
  }
  if (att.kind !== expected.kind) {
    throw new SealingError(`attestation: expected kind ${expected.kind}, got ${att.kind}`);
  }
  if (hasBadField([att.box, att.organization, att.target, att.signature, started.id])) {
    throw new SealingError("attestation: empty field or newline");
  }
  for (const opt of [started.userCode ?? "", started.verificationUrl ?? "", started.authorizeUrl ?? ""]) {
    if (typeof opt !== "string" || /[\n\u0000]/.test(opt)) {
      throw new SealingError("attestation: started field contains newline");
    }
  }
  if (att.organization !== expected.organization) {
    throw new SealingError(`attestation: organization ${att.organization} does not match expected ${expected.organization}`);
  }
  if (expected.target !== undefined && att.target !== expected.target) {
    throw new SealingError(`attestation: target ${att.target} does not match expected ${expected.target}`);
  }
  const group = expected.group ?? expected.organization;
  const signPub = await verifyBoxCertificateChain(att.certificate, att.admittingKey, { box: att.box, group }, options);
  const msg = boxAttestationMessage(started, att.kind, att.box, att.organization, att.target);
  if (!(await verifyEd25519Any(msg, att.signature, [signPub]))) {
    throw new SealingError("attestation: signature verification failed");
  }
}

/** Canonical text signed by an org's offline root key for dual-seal opt-in. */
export function dualSealOptInMessage(opt: Omit<DualSealOptIn, "signature">): string {
  return [
    DUAL_SEAL_OPT_IN_LABEL,
    opt.organization,
    opt.agentalKid,
    String(opt.seq),
    opt.notAfter,
  ].join("\n");
}

/** Signs a DualSealOptIn offline with an organization's 32-byte Ed25519 root seed (base64url). */
export async function signDualSealOptIn(
  rootSeedB64u: string,
  opt: Omit<DualSealOptIn, "signature">,
): Promise<DualSealOptIn> {
  if (!isOrgGroup(opt.organization)) {
    throw new SealingError(`dual-seal opt-in requires an organization id, got ${opt.organization}`);
  }
  if (!SEALING_KID_RE.test(opt.agentalKid)) {
    throw new SealingError(`dual-seal opt-in agentalKid ${opt.agentalKid} is invalid`);
  }
  if (!Number.isSafeInteger(opt.seq) || opt.seq < 1) {
    throw new SealingError("dual-seal opt-in seq must be an integer >= 1");
  }
  parseStrictUtcSeconds(opt.notAfter, "dualSealOptIn.notAfter");
  const key = await importEd25519Private(rootSeedB64u);
  const sig = new Uint8Array(await subtle().sign({ name: "Ed25519" }, key, utf8(dualSealOptInMessage(opt))));
  return { ...opt, signature: toBase64url(sig) };
}

/** Verifies both the org-root-signed DualSealOptIn and agental's root-signed public sealing key. */
export async function verifyDualSealOptIn(
  opt: DualSealOptIn,
  agentalKey: SealingKey,
  orgId: string,
  orgRoots: readonly string[],
  agentalRoots: readonly string[] = ROOT_PUBLIC_KEYS,
  now: Date = new Date(),
): Promise<void> {
  if (!isOrgGroup(orgId)) {
    throw new SealingError("dual-seal opt-in applies only to organization groups");
  }
  if (!opt || opt.organization !== orgId) {
    throw new SealingError(`dual-seal opt-in is for ${String(opt?.organization)}, not ${orgId}`);
  }
  if (orgRoots.length === 0 || rootsContainAgentalRoot(orgRoots)) {
    throw new SealingError("dual-seal opt-in requires a non-agental organization root key");
  }
  if (!Number.isSafeInteger(opt.seq) || opt.seq < 1) {
    throw new SealingError("dual-seal opt-in seq must be an integer >= 1");
  }
  if (!SEALING_KID_RE.test(opt.agentalKid)) {
    throw new SealingError("dual-seal opt-in agentalKid is invalid");
  }
  const expMs = parseStrictUtcSeconds(opt.notAfter, "dualSealOptIn.notAfter");
  if (expMs <= now.getTime()) {
    throw new SealingError(`dual-seal opt-in expired at ${opt.notAfter}`);
  }
  if (!(await verifyEd25519Any(dualSealOptInMessage(opt), opt.signature, orgRoots))) {
    throw new SealingError("dual-seal opt-in signature did not verify under organization root key");
  }
  if (agentalKey.owner !== "agental") {
    throw new SealingError(`dual-seal target key must belong to "agental", got "${agentalKey.owner}"`);
  }
  if (agentalKey.kid !== opt.agentalKid) {
    throw new SealingError(`dual-seal agentalKey.kid ${agentalKey.kid} does not match opt-in agentalKid ${opt.agentalKid}`);
  }
  await verifySealingKey(agentalKey, agentalRoots, now);
}

/** Input fields used to compute or verify ConnectionAppMessage. */
export interface ConnectionAppSigningService {
  authorizeUrl: string;
  tokenUrl: string;
  hosts: readonly string[];
  clientAuth?: "basic" | "post";
  authorizeParams?: Readonly<Record<string, string>>;
}

/** Canonical text signed by an org's offline root key inside PurposeConnectionApp (org_auth.go). */
export async function connectionAppMessage(
  org: string,
  appName: string,
  serviceLabel: string,
  app: { clientId: string; clientSecret: string },
  service: ConnectionAppSigningService,
): Promise<string> {
  const secretHash = hex(new Uint8Array(await subtle().digest("SHA-256", utf8(app.clientSecret))));
  const normalizedHosts = [...new Set(service.hosts.map((h) => h.trim().toLowerCase()))].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const normalizeUrl = (raw: string): string => {
    if (serviceLabel === "custom") {
      try {
        return new URL(raw).href;
      } catch {
        return raw;
      }
    }
    return raw;
  };
  const authMode = service.clientAuth === "basic" ? "basic" : "post";
  return [
    CONNECTION_APP_LABEL,
    org,
    appName,
    serviceLabel,
    app.clientId,
    secretHash,
    normalizeUrl(service.authorizeUrl),
    normalizeUrl(service.tokenUrl),
    normalizedHosts.join(","),
    authMode,
    goQueryEncode(service.authorizeParams ?? {}),
  ].join("\n");
}

function resolveSigningService(
  service: string | ConnectionAppSigningService,
): { serviceLabel: string; spec: ConnectionAppSigningService } {
  if (typeof service === "string") {
    const spec = Object.hasOwn(LISTED_SERVICE_SPECS, service) ? LISTED_SERVICE_SPECS[service] : undefined;
    if (!spec) {
      throw new SealingError(`unknown listed service ${service}; pass full service addresses instead`);
    }
    return { serviceLabel: service, spec };
  }
  return { serviceLabel: "custom", spec: service };
}

/** Signs an organization's OAuth connection app offline using its Ed25519 root seed (base64url). */
export async function signConnectionApp(
  rootSeedB64u: string,
  org: string,
  appName: string,
  input: { clientId: string; clientSecret: string; service: string | ConnectionAppSigningService },
): Promise<string> {
  if (!isOrgGroup(org)) {
    throw new SealingError(`connection app signing requires an organization id, got ${org}`);
  }
  const { serviceLabel, spec } = resolveSigningService(input.service);
  if (hasBadField([org, appName, serviceLabel, input.clientId, spec.authorizeUrl, spec.tokenUrl])) {
    throw new SealingError("connection app has an empty or invalid field");
  }
  if (!Array.isArray(spec.hosts) || spec.hosts.length === 0 || spec.hosts.some((h) => !h || /[\n\u0000,]/.test(h))) {
    throw new SealingError("connection app hosts contains an empty or invalid host");
  }
  const msg = await connectionAppMessage(org, appName, serviceLabel, input, spec);
  const key = await importEd25519Private(rootSeedB64u);
  const sig = new Uint8Array(await subtle().sign({ name: "Ed25519" }, key, utf8(msg)));
  return toBase64url(sig);
}

/** Verifies an organization-root signature for a connection app. */
export async function verifyConnectionAppSignature(
  org: string,
  appName: string,
  input: { clientId: string; clientSecret: string; service: string | ConnectionAppSigningService; rootSignature: string },
  orgRoots: readonly string[],
): Promise<void> {
  const { serviceLabel, spec } = resolveSigningService(input.service);
  if (hasBadField([org, appName, serviceLabel, input.clientId, spec.authorizeUrl, spec.tokenUrl, input.rootSignature])) {
    throw new SealingError("connection app has an empty or invalid field");
  }
  if (!Array.isArray(spec.hosts) || spec.hosts.length === 0 || spec.hosts.some((h) => !h || /[\n\u0000,]/.test(h))) {
    throw new SealingError("connection app hosts contains an empty or invalid host");
  }
  if (orgRoots.length === 0 || (isOrgGroup(org) && rootsContainAgentalRoot(orgRoots))) {
    throw new SealingError("connection app verification requires a non-agental organization root key");
  }
  const msg = await connectionAppMessage(org, appName, serviceLabel, input, spec);
  if (!(await verifyEd25519Any(msg, input.rootSignature, orgRoots))) {
    throw new SealingError("connection app root signature did not verify");
  }
}

/** Strictly validates a DNS hostname for Enterprise authoritative key pointers. */
export function validateAuthoritativeDomain(raw: string): string {
  const domain = raw.trim().toLowerCase();
  if (domain.length < 3 || domain.length > 253 || !domain.includes(".") || domain.endsWith(".")) {
    throw new SealingError("authoritativeDomain must be a DNS hostname (e.g. example.com) with no scheme, port, or path");
  }
  const labels = domain.split(".");
  if (labels.some((label) => !DNS_LABEL_RE.test(label))) {
    throw new SealingError("authoritativeDomain contains an invalid DNS label");
  }
  if (/^\d+$/.test(labels[labels.length - 1]!)) {
    throw new SealingError("authoritativeDomain must be a hostname, not an IP address");
  }
  return domain;
}

/**
 * Resolves an Enterprise organization's authoritative latest-key pointer:
 * 1) DNS TXT `_agental-key.<domain>` (in Node via dynamic `node:dns/promises`)
 * 2) HTTPS `https://<domain>/.well-known/agental-key.json` with `redirect: "error"`
 * Fails closed if neither returns a valid pointer.
 */
export async function resolveAuthoritativePointer(
  rawDomain: string,
  options: { fetch?: typeof fetch; resolveTxt?: (name: string) => Promise<string[][]> } = {},
): Promise<AuthoritativeKeyPointer> {
  const domain = validateAuthoritativeDomain(rawDomain);
  const dns = options.resolveTxt
    ? { resolveTxt: options.resolveTxt }
    : (runtime()?.getBuiltinModule?.("node:dns/promises") as
        | { resolveTxt(name: string): Promise<string[][]> }
        | undefined);
  if (dns) {
    try {
      const records = await dns.resolveTxt(`_agental-key.${domain}`);
      const joined = records.map((chunks) => chunks.join(""));
      const parsed = selectDnsKeyPointer(joined);
      if (parsed !== null) return parsed;
    } catch (error) {
      const code = (error as { code?: unknown })?.code;
      if (code !== "ENOTFOUND" && code !== "ENODATA" && code !== "NXDOMAIN") {
        throw new SealingError(`failed to resolve _agental-key.${domain}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
  }
  const fetchFn: typeof fetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  let res: Response;
  try {
    res = await fetchFn(`https://${domain}/.well-known/agental-key.json`, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "error",
    });
  } catch (error) {
    throw new SealingError(`failed to fetch authoritative key pointer from ${domain}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!res.ok) {
    throw new SealingError(`authoritative key pointer at https://${domain}/.well-known/agental-key.json returned HTTP ${res.status}`);
  }
  return parseWellKnownKeyPointer(await res.text());
}

/** Whether org-key trust mode is active from options, env, TOFU state, or API response. */
export function isOrgKeyMode(
  response: Pick<SealingKeysResponse, "policy" | "orgRootPublicKey" | "authoritativeDomain"> | null,
  orgId: string,
  options: SealingTrustOptions = {},
): boolean {
  const pinnedOrgRoot = options.orgRoot ?? env("AGENTAL_ORG_ROOT");
  const pinnedDomain = options.authoritativeDomain ?? env("AGENTAL_AUTHORITATIVE_DOMAIN");
  const tofuEntry = options.tofu && options.apiUrl ? options.tofu.get(options.apiUrl, orgId) : null;
  return Boolean(
    pinnedOrgRoot ||
      pinnedDomain ||
      options.pointer ||
      tofuEntry?.orgRoot ||
      tofuEntry?.authoritativeDomain ||
      response?.policy === "own_only" ||
      response?.policy === "dual" ||
      response?.orgRootPublicKey ||
      response?.authoritativeDomain,
  );
}

function parseMinSeq(options: SealingTrustOptions): number {
  if (options.minSeq !== undefined) {
    if (!Number.isSafeInteger(options.minSeq) || options.minSeq < 1) {
      throw new SealingError(`minSeq must be an integer >= 1, got ${String(options.minSeq)}`);
    }
    return options.minSeq;
  }
  const raw = env("AGENTAL_MIN_SEQ");
  if (raw === undefined) return 0;
  if (!/^[1-9][0-9]*$/.test(raw)) {
    throw new SealingError(`AGENTAL_MIN_SEQ must be an integer >= 1, got ${raw}`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed)) {
    throw new SealingError(`AGENTAL_MIN_SEQ exceeds safe integer range: ${raw}`);
  }
  return parsed;
}

/** Resolves effective pinned org root from options, env, TOFU, and optional authoritative pointer. */
export function effectiveOrgRoot(
  orgId: string,
  options: SealingTrustOptions = {},
): string | null {
  const pinnedOrgRoot = options.orgRoot ?? env("AGENTAL_ORG_ROOT");
  const tofuEntry = options.tofu && options.apiUrl ? options.tofu.get(options.apiUrl, orgId) : null;
  const candidate = pinnedOrgRoot ?? options.pointer?.root ?? tofuEntry?.orgRoot ?? null;
  if (candidate !== null && rootsContainAgentalRoot([candidate])) {
    throw new SealingError(`organization ${orgId} root key cannot be one of agental's built-in root keys`);
  }
  return candidate;
}

/** What to do when the root key trusted here is not the one the API names: only an owner's own change makes that right. */
const ROOT_CHANGED_HELP =
  "If an owner of the organization changed or removed its root key, clear what this computer trusts and try again: run agental secret trust reset, or use Reset browser key pin on the console's Secrets page, or correct AGENTAL_ORG_ROOT where it is set. If no owner did, stop and ask one.";

/**
 * Verifies the keys returned by GET /v1/secrets/key and selects the envelopes to seal to.
 * Enforces org-root pinning, TOFU rollback/downgrade protection, Enterprise authoritative
 * pointers, offline Rekor v2 proof verification, and signed DualSealOptIn checks.
 */
export async function resolveSealingTargets(
  response: SealingKeysResponse,
  orgId: string,
  purpose: SealedPurpose,
  agentalRoots: readonly string[] = ROOT_PUBLIC_KEYS,
  options: SealingTrustOptions = {},
): Promise<ResolvedSealingTargets> {
  const now = options.now ?? new Date();
  const keys = Array.isArray(response.keys) ? response.keys : [];
  const pinnedOrgRoot = options.orgRoot ?? env("AGENTAL_ORG_ROOT");
  const pinnedMinSeq = parseMinSeq(options);
  const pinnedDomain = options.authoritativeDomain ?? env("AGENTAL_AUTHORITATIVE_DOMAIN");
  const requireRekor = options.requireRekorProof ?? env("AGENTAL_REQUIRE_REKOR") === "1";
  const allowTest = options.allowTestKey ?? env("AGENTAL_ALLOW_TEST_KEY") === "1";
  const tofuEntry = options.tofu && options.apiUrl ? options.tofu.get(options.apiUrl, orgId) : null;

  const rawDomain = pinnedDomain ?? tofuEntry?.authoritativeDomain ?? response.authoritativeDomain;
  const authoritativeDomain = rawDomain ? validateAuthoritativeDomain(rawDomain) : null;
  let pointer = options.pointer ?? null;
  if (pointer === null && authoritativeDomain !== null) {
    pointer = await (options.resolvePointer ? options.resolvePointer(authoritativeDomain) : resolveAuthoritativePointer(authoritativeDomain));
  }

  const orgMode = Boolean(
    pinnedOrgRoot ||
      pointer ||
      tofuEntry?.orgRoot ||
      response.policy === "own_only" ||
      response.policy === "dual" ||
      response.orgRootPublicKey,
  );

  if (!orgMode) {
    const agentalKeys = keys.filter((key) => key.owner === "agental");
    if (agentalKeys.length === 0) {
      throw new SealingError("The API publishes no key of agental's servers yet, so nothing can be sealed.");
    }
    const testKeys =
      allowTest && (purpose === "variable" || purpose === "tailscale-oauth")
        ? keys.filter((key) => key.owner === "test")
        : [];
    const targets = [...agentalKeys, ...testKeys];
    let rekorVerified = false;
    for (const key of targets) {
      await verifySealingKey(key, agentalRoots, now);
      if (key.rekorProof !== undefined) {
        await verifyRekorProof(key, key.rekorProof, {
          roots: agentalRoots,
          ...(options.trustedLogs !== undefined ? { trustedLogs: options.trustedLogs } : {}),
          now,
        });
        rekorVerified = true;
      }
    }
    return {
      mode: "hosted",
      orgId,
      orgRoot: null,
      targets,
      firstPin: false,
      rekorVerified,
      rekorWarning: false,
      authoritativeDomain: null,
    };
  }

  // Org-Key Mode: refuse downgrade, root mismatch, agental roots, rollback, and missing/bad proofs.
  // After an owner removes the root key, the API names neither a policy nor a root, and lists agental's keys alone.
  const namesNoOrgRoot = response.policy === undefined && !response.orgRootPublicKey && !keys.some((key) => key.owner === orgId);
  if (response.policy === "hosted" || namesNoOrgRoot) {
    throw new SealingError(`organization ${orgId} is pinned to its own sealing root, refusing downgrade to hosted mode. ${ROOT_CHANGED_HELP}`);
  }
  const rootSources = [
    pinnedOrgRoot,
    pointer?.root,
    tofuEntry?.orgRoot,
    response.orgRootPublicKey,
  ].filter((value): value is string => typeof value === "string" && value !== "");
  if (rootSources.length === 0) {
    throw new SealingError(`organization ${orgId} has no registered orgRootPublicKey`);
  }
  const orgRoot = rootSources[0]!;
  if (rootsContainAgentalRoot(rootSources)) {
    throw new SealingError(`organization ${orgId} sealing root cannot be one of agental's built-in root keys`);
  }
  for (const source of rootSources) {
    if (!sameRoot(source, orgRoot)) {
      throw new SealingError(`organization ${orgId} root key mismatch between pinned trust state and API response. ${ROOT_CHANGED_HELP}`);
    }
  }

  const orgKeys = keys.filter((key) => key.owner === orgId);
  if (orgKeys.length !== 1) {
    throw new SealingError(
      orgKeys.length === 0
        ? `The API publishes no sealing key for organization ${orgId} yet, so nothing can be sealed.`
        : `The API published multiple active sealing keys for organization ${orgId}; refusing ambiguous selection.`,
    );
  }
  const orgKey = orgKeys[0]!;
  if (typeof orgKey.seq !== "number" || !Number.isSafeInteger(orgKey.seq) || orgKey.seq < 1 || !orgKey.notAfter) {
    throw new SealingError(`organization sealing key ${orgKey.kid} must be v2 with seq >= 1 and notAfter`);
  }
  await verifySealingKey(orgKey, [orgRoot], now);

  if (pointer !== null) {
    await verifySealingKeyWithPointer(orgKey, pointer, now);
  }
  const floorSeq = Math.max(pinnedMinSeq, pointer?.minSeq ?? 0, tofuEntry?.maxSeq ?? 0);
  if (orgKey.seq < floorSeq) {
    throw new SealingError(`sealing key ${orgKey.kid} seq ${orgKey.seq} is below required minimum seq ${floorSeq} (rollback refused)`);
  }

  let rekorVerified = false;
  let rekorWarning = false;
  if (orgKey.rekorProof !== undefined) {
    await verifyRekorProof(orgKey, orgKey.rekorProof, {
      roots: [orgRoot],
      ...(options.trustedLogs !== undefined ? { trustedLogs: options.trustedLogs } : {}),
      now,
    });
    rekorVerified = true;
  } else if (requireRekor || tofuEntry?.rekorVerified) {
    throw new SealingError(
      `organization sealing key ${orgKey.kid} is missing a Rekor v2 transparency proof (refused)`,
    );
  } else {
    rekorWarning = true;
  }

  let mode: "own_only" | "dual" = "own_only";
  let dualSealMaxSeq = tofuEntry?.dualSealMaxSeq;
  const targets: SealingKeyWithProof[] = [orgKey];
  // Sign-in codes and connection OAuth apps run strictly on the organization's own servers.
  const canDualSeal = purpose === "variable" || purpose === "tailscale-oauth";
  if (response.policy === "dual" && canDualSeal) {
    if (pointer?.policy === "own_only") {
      throw new SealingError(`authoritative pointer for ${orgId} mandates own_only; refusing dual-seal`);
    }
    if (!response.dualSealOptIn) {
      throw new SealingError(`organization ${orgId} claims dual mode without a signed dualSealOptIn`);
    }
    if (dualSealMaxSeq !== undefined && response.dualSealOptIn.seq < dualSealMaxSeq) {
      throw new SealingError(
        `dual-seal opt-in seq ${response.dualSealOptIn.seq} is below previously seen seq ${dualSealMaxSeq} (replay refused)`,
      );
    }
    const agentalKey = keys.find((key) => key.owner === "agental" && key.kid === response.dualSealOptIn?.agentalKid);
    if (!agentalKey) {
      throw new SealingError(`organization ${orgId} dual mode is missing agental sealing key ${response.dualSealOptIn.agentalKid}`);
    }
    await verifyDualSealOptIn(response.dualSealOptIn, agentalKey, orgId, [orgRoot], agentalRoots, now);
    dualSealMaxSeq = Math.max(response.dualSealOptIn.seq, dualSealMaxSeq ?? 0);
    targets.push(agentalKey);
    mode = "dual";
  }

  const firstPin = tofuEntry === null && options.tofu !== undefined && options.apiUrl !== undefined;
  if (options.tofu && options.apiUrl) {
    options.tofu.set({
      apiUrl: options.apiUrl,
      orgId,
      orgRoot,
      maxSeq: Math.max(orgKey.seq, tofuEntry?.maxSeq ?? 0),
      lastKid: orgKey.kid,
      rekorVerified: rekorVerified || Boolean(tofuEntry?.rekorVerified),
      ...(dualSealMaxSeq !== undefined ? { dualSealMaxSeq } : {}),
      ...(authoritativeDomain !== null ? { authoritativeDomain } : {}),
      updatedAt: now.toISOString(),
    });
  }

  return {
    mode,
    orgId,
    orgRoot,
    targets,
    firstPin,
    rekorVerified,
    rekorWarning,
    authoritativeDomain,
  };
}
