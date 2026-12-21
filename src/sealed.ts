// Sealed secrets: a value sealed, on the computer it was typed on, to agental's boxes' key, so that
// only a box can open it (SEC-SEAL-1, docs/sealed-secrets.md). Seal only: nothing here opens an
// envelope, and nothing here sends one.
//
// The suite is HPKE (RFC 9180) in base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
// AES-256-GCM, written on WebCrypto alone so that it runs the same in Node and in a browser with
// no dependency. The boxes' proxy opens envelopes (deploy/box/hidden-proxy/sealed.go); the shared test vectors
// (test/sealed-vectors.json, the same in Go and Python) hold the three to one another.
import { AgentalError } from "./errors.js";

/** The one suite envelopes are sealed with. */
export const SEALED_SUITE = "x25519-hkdf-sha256-aes256gcm";

/**
 * The public halves of the root key Ian keeps offline, base64url, as raw Ed25519 keys: made on
 * 2026-12-01, as deploy/box/hidden-proxy/root-key.pub has it. A sealing key is trusted only when
 * one of them signed it.
 */
export const ROOT_PUBLIC_KEYS: readonly string[] = ["jNdFf3FKdbFQ5J-1e_NE7ZzuaNPRdci-mzlGj384Rmw"];

/** A sealing key's public half as GET /v1/secrets/key publishes it. */
export interface SealingKey {
  /** "sk_" and the first 24 hex digits of the public key's SHA-256. */
  kid: string;
  suite: string;
  /** "agental" for agental's hosted boxes, "test" for region test servers, or the id of the organization whose own servers hold it. */
  owner: string;
  /** The raw X25519 public key, base64url. */
  publicKey: string;
  /** Monotonic sequence number (1, 2, ...) for v2 sealing keys; omitted or 0 for legacy v1 "agental" keys. */
  seq?: number;
  /** RFC 3339 UTC second expiry for v2 sealing keys. */
  notAfter?: string;
  /** The root key's Ed25519 signature over sealingKeyMessage(), base64url. */
  signature: string;
}

/** What is sealed: the value and what it may be used for, all of it inside the envelope. */
export interface SecretToSeal {
  value: string;
  /** The hosts the value may be sent to; a box puts it in on no other. */
  hosts: string[];
  /** The organization's id; a box uses the value only in that organization's sandboxes. */
  org: string;
  /** The secret's name; a box uses the value only under that name: for a variable, the variable its commands see. */
  name: string;
  /**
   * What the value is for, sealed with it: a box uses it for that alone. "variable", the default,
   * is a sandbox's variable put in on its hosts; "tailscale-oauth" an organization's Tailscale OAuth
   * client secret, which a box mints node keys with and never puts in a sandbox's request;
   * "connection-app" an OAuth app a box signs a connection in through, its client id and secret
   * as JSON, sealed for the service's token host (docs/connections.md).
   */
  purpose?: SealedPurpose;
  /** When it was sealed, ISO 8601. Default now. */
  sealedAt?: string;
}

/** The uses a value can be sealed for. */
export const SEALED_PURPOSES = ["variable", "tailscale-oauth", "sign-in-code", "connection-app"] as const;
export type SealedPurpose = (typeof SEALED_PURPOSES)[number];

/** A sealed value. Only `kid` and `suite` say anything in the clear. */
export interface SealedEnvelope {
  v: 1;
  kid: string;
  suite: string;
  /** The encapsulated key: the sender's one-time X25519 public key, base64url. */
  enc: string;
  /** The sealed secret and its tag, base64url. */
  ct: string;
}

// Bytes on an ArrayBuffer of their own, which WebCrypto takes.
type Bytes = Uint8Array<ArrayBuffer>;

const KEM_ID = 0x0020;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0002;
const INFO = "agental sealed secret v1";
const AAD_LABEL = "agental sealed secret aad v1";
const KEY_MESSAGE_LABEL = "agental sealing key v1";
const KEY_MESSAGE_LABEL_V2 = "agental sealing key v2";
const GROUP_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const RFC3339_UTC_SECONDS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** Thrown when a key or a secret cannot be sealed to; nothing was sealed. */
export class SealingError extends AgentalError {}

/**
 * Seals a secret to a sealing key, after checking that the root key signed that key and that the
 * key may hold this organization's secrets. Throws SealingError otherwise.
 */
export async function seal(key: SealingKey, secret: SecretToSeal, roots: readonly string[] = ROOT_PUBLIC_KEYS): Promise<SealedEnvelope> {
  await verifySealingKey(key, roots);
  const ephemeral = (await subtle().generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  return sealWith(key, secret, ephemeral);
}

/**
 * Seals with a given one-time key pair, for the shared test vectors alone: a one-time key used
 * twice gives away both values. Checks no signature; seal() does.
 */
export async function sealWithEphemeralForTests(key: SealingKey, secret: SecretToSeal, ephemeralPrivate: string, ephemeralPublic: string): Promise<SealedEnvelope> {
  const privateKey = await subtle().importKey(
    "jwk",
    { kty: "OKP", crv: "X25519", d: ephemeralPrivate, x: ephemeralPublic },
    { name: "X25519" },
    true,
    ["deriveBits"],
  );
  const publicKey = await subtle().importKey("raw", fromBase64url(ephemeralPublic), { name: "X25519" }, true, []);
  return sealWith(key, secret, { privateKey, publicKey });
}

/** Throws SealingError unless one of the root keys signed this sealing key, and its id, suite, owner, and (for v2) seq/notAfter fit it. */
export async function verifySealingKey(key: SealingKey, roots: readonly string[] = ROOT_PUBLIC_KEYS, now: Date = new Date()): Promise<void> {
  if (key.suite !== SEALED_SUITE) throw new SealingError(`sealing key ${key.kid} is for suite ${key.suite}, not ${SEALED_SUITE}`);
  // The signed text joins the fields with newlines, so none may hold one.
  if ([key.kid, key.owner, key.publicKey, key.signature].some((field) => !field || /[\n\u0000]/.test(field))) {
    throw new SealingError(`sealing key ${key.kid} has an empty field or one holding a newline`);
  }
  if (!GROUP_NAME.test(key.owner)) {
    throw new SealingError(`sealing key ${key.kid} has invalid owner ${key.owner}`);
  }
  if (key.seq !== undefined && key.seq !== null && (typeof key.seq !== "number" || !Number.isSafeInteger(key.seq) || key.seq < 0)) {
    throw new SealingError(`sealing key ${key.kid} must have an integer seq >= 1`);
  }
  if (key.notAfter !== undefined && key.notAfter !== null && typeof key.notAfter !== "string") {
    throw new SealingError(`sealing key ${key.kid} notAfter must be a string`);
  }
  const hasSeq = key.seq !== undefined && key.seq !== null && key.seq !== 0;
  const hasNotAfter = key.notAfter !== undefined && key.notAfter !== null && key.notAfter !== "";
  if (hasSeq !== hasNotAfter) {
    throw new SealingError(`sealing key ${key.kid} must include both seq and notAfter, or neither`);
  }
  if (!hasSeq && key.owner === "test") {
    throw new SealingError(`sealing key ${key.kid} for group test must include seq and notAfter`);
  }
  if (hasSeq) {
    if (typeof key.seq !== "number" || !Number.isSafeInteger(key.seq) || key.seq < 1) {
      throw new SealingError(`sealing key ${key.kid} must have an integer seq >= 1`);
    }
    if (typeof key.notAfter !== "string" || !RFC3339_UTC_SECONDS.test(key.notAfter)) {
      throw new SealingError(`sealing key ${key.kid} notAfter ${String(key.notAfter)} is not RFC 3339 UTC to the second`);
    }
    const expMs = Date.parse(key.notAfter);
    if (!Number.isFinite(expMs) || new Date(expMs).toISOString().replace(".000Z", "Z") !== key.notAfter) {
      throw new SealingError(`sealing key ${key.kid} notAfter ${key.notAfter} is not a valid calendar time`);
    }
    if (expMs <= now.getTime()) {
      throw new SealingError(`sealing key ${key.kid} has expired at ${key.notAfter}`);
    }
  }
  if (key.owner !== "agental" && key.owner !== "test") {
    const isAgentalRoot = roots.some((root) => {
      try {
        return ROOT_PUBLIC_KEYS.includes(toBase64url(fromBase64url(root)));
      } catch {
        return false;
      }
    });
    if (isAgentalRoot) {
      throw new SealingError(`organization sealing key ${key.kid} for ${key.owner} cannot be signed by agental's root key`);
    }
  }
  const publicKey = fromBase64url(key.publicKey);
  if (publicKey.length !== 32) throw new SealingError(`sealing key ${key.kid} is not a 32-byte X25519 key`);
  if (key.kid !== (await sealingKeyId(publicKey))) throw new SealingError(`sealing key ${key.kid} does not have the id its public key gives`);
  if (roots.length === 0) throw new SealingError("no root key is known yet, so no sealing key can be trusted");
  const message = utf8(sealingKeyMessage(key));
  const signature = fromBase64url(key.signature);
  for (const root of roots) {
    let rootKey: CryptoKey;
    try {
      rootKey = await subtle().importKey("raw", fromBase64url(root), { name: "Ed25519" }, false, ["verify"]);
    } catch {
      continue;
    }
    if (await subtle().verify({ name: "Ed25519" }, rootKey, signature, message)) return;
  }
  throw new SealingError(`sealing key ${key.kid} is not signed by agental's root key`);
}

/** The bytes the root key signs for a sealing key, as text. v2 keys bind monotonic seq and bounded notAfter. */
export function sealingKeyMessage(key: Pick<SealingKey, "kid" | "suite" | "owner" | "publicKey" | "seq" | "notAfter">): string {
  if ((typeof key.seq === "number" && key.seq > 0) || (typeof key.notAfter === "string" && key.notAfter !== "")) {
    return [KEY_MESSAGE_LABEL_V2, key.kid, key.suite, key.owner, key.publicKey, String(key.seq ?? 0), key.notAfter ?? ""].join("\n");
  }
  return [KEY_MESSAGE_LABEL, key.kid, key.suite, key.owner, key.publicKey].join("\n");
}

/** A sealing key's id: "sk_" and the first 24 hex digits of the SHA-256 of its raw public key. */
export async function sealingKeyId(publicKey: Bytes): Promise<string> {
  const digest = new Uint8Array(await subtle().digest("SHA-256", publicKey));
  return `sk_${[...digest.subarray(0, 12)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/**
 * The associated data an envelope is sealed with: the organization and the secret's name, so an
 * envelope moved to another organization or another name does not open.
 */
export function sealedAad(org: string, name: string): Bytes {
  return utf8(`${AAD_LABEL}\u0000${org}\u0000${name}`);
}

async function sealWith(key: SealingKey, secret: SecretToSeal, ephemeral: CryptoKeyPair): Promise<SealedEnvelope> {
  checkSecret(key, secret);
  const recipient = await subtle().importKey("raw", fromBase64url(key.publicKey), { name: "X25519" }, false, []);
  const dh = new Uint8Array(await subtle().deriveBits({ name: "X25519", public: recipient }, ephemeral.privateKey, 256));
  const enc = new Uint8Array(await subtle().exportKey("raw", ephemeral.publicKey));
  const sharedSecret = await kemSharedSecret(dh, enc, fromBase64url(key.publicKey));
  const { aeadKey, baseNonce } = await keySchedule(sharedSecret, utf8(INFO));
  const plaintext = utf8(
    JSON.stringify({
      value: secret.value,
      hosts: secret.hosts,
      org: secret.org,
      name: secret.name,
      purpose: secret.purpose ?? "variable",
      sealedAt: secret.sealedAt ?? new Date().toISOString(),
    }),
  );
  const aes = await subtle().importKey("raw", aeadKey, { name: "AES-GCM" }, false, ["encrypt"]);
  const ct = new Uint8Array(
    await subtle().encrypt({ name: "AES-GCM", iv: baseNonce, additionalData: sealedAad(secret.org, secret.name) }, aes, plaintext),
  );
  return { v: 1, kid: key.kid, suite: SEALED_SUITE, enc: toBase64url(enc), ct: toBase64url(ct) };
}

function checkSecret(key: SealingKey, secret: SecretToSeal): void {
  if (key.owner !== "agental" && key.owner !== "test" && key.owner !== secret.org) {
    throw new SealingError(`sealing key ${key.kid} holds ${key.owner}'s secrets, not ${secret.org}'s`);
  }
  const purpose = secret.purpose ?? "variable";
  if (key.owner === "test" && purpose !== "variable" && purpose !== "tailscale-oauth") {
    throw new SealingError(`sealing key ${key.kid} for group test holds only variable and tailscale-oauth secrets, not ${purpose}`);
  }
  if (!secret.org || !secret.name) throw new SealingError("a secret needs its organization and its name");
  if (secret.purpose !== undefined && !(SEALED_PURPOSES as readonly string[]).includes(secret.purpose)) {
    throw new SealingError(`a secret is sealed for one of ${SEALED_PURPOSES.join(", ")}, not ${String(secret.purpose)}`);
  }
  if (secret.org.includes("\u0000") || secret.name.includes("\u0000")) throw new SealingError("an organization or a name cannot hold a NUL");
  if (!Array.isArray(secret.hosts) || secret.hosts.length === 0) throw new SealingError("a secret needs at least one host it may be sent to");
  if (secret.hosts.some((host) => typeof host !== "string" || host === "")) throw new SealingError("a host cannot be empty");
  // A lone surrogate is written as \ud800 and read back on a box as U+FFFD: another value than
  // was typed.
  if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(secret.value)) {
    throw new SealingError("the value holds a broken character (a lone surrogate)");
  }
}

// RFC 9180 5.1 and 4.1: DHKEM(X25519, HKDF-SHA256) and the key schedule in base mode.

async function kemSharedSecret(dh: Bytes, enc: Bytes, recipientPublic: Bytes): Promise<Bytes> {
  const kemSuite = concat(utf8("KEM"), i2osp(KEM_ID, 2));
  const eaePrk = await labeledExtract(kemSuite, new Uint8Array(), "eae_prk", dh);
  return labeledExpand(kemSuite, eaePrk, "shared_secret", concat(enc, recipientPublic), 32);
}

async function keySchedule(sharedSecret: Bytes, info: Bytes): Promise<{ aeadKey: Bytes; baseNonce: Bytes }> {
  const suite = concat(utf8("HPKE"), i2osp(KEM_ID, 2), i2osp(KDF_ID, 2), i2osp(AEAD_ID, 2));
  const pskIdHash = await labeledExtract(suite, new Uint8Array(), "psk_id_hash", new Uint8Array());
  const infoHash = await labeledExtract(suite, new Uint8Array(), "info_hash", info);
  const context = concat(new Uint8Array([0x00]), pskIdHash, infoHash);
  const secret = await labeledExtract(suite, sharedSecret, "secret", new Uint8Array());
  return {
    aeadKey: await labeledExpand(suite, secret, "key", context, 32),
    baseNonce: await labeledExpand(suite, secret, "base_nonce", context, 12),
  };
}

function labeledExtract(suite: Bytes, salt: Bytes, label: string, ikm: Bytes): Promise<Bytes> {
  return hkdfExtract(salt, concat(utf8("HPKE-v1"), suite, utf8(label), ikm));
}

function labeledExpand(suite: Bytes, prk: Bytes, label: string, info: Bytes, length: number): Promise<Bytes> {
  return hkdfExpand(prk, concat(i2osp(length, 2), utf8("HPKE-v1"), suite, utf8(label), info), length);
}

// HKDF (RFC 5869) on HMAC-SHA256: WebCrypto's own HKDF runs extract and expand as one, and HPKE
// needs them apart.

async function hkdfExtract(salt: Bytes, ikm: Bytes): Promise<Bytes> {
  return hmac(salt.length > 0 ? salt : new Uint8Array(32), ikm);
}

async function hkdfExpand(prk: Bytes, info: Bytes, length: number): Promise<Bytes> {
  const out = new Uint8Array(length);
  let block = new Uint8Array();
  for (let counter = 1, filled = 0; filled < length; counter++) {
    block = await hmac(prk, concat(block, info, new Uint8Array([counter])));
    out.set(block.subarray(0, Math.min(block.length, length - filled)), filled);
    filled += block.length;
  }
  return out;
}

async function hmac(key: Bytes, data: Bytes): Promise<Bytes> {
  const hmacKey = await subtle().importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle().sign("HMAC", hmacKey, data));
}

function subtle(): SubtleCrypto {
  const webCrypto = globalThis.crypto?.subtle;
  if (!webCrypto) throw new SealingError("this runtime has no WebCrypto, so it cannot seal");
  return webCrypto;
}

function i2osp(value: number, length: number): Bytes {
  const out = new Uint8Array(length);
  for (let i = length - 1, v = value; i >= 0; i--, v >>>= 8) out[i] = v & 0xff;
  return out;
}

function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function utf8(text: string): Bytes {
  return new Uint8Array(new TextEncoder().encode(text));
}

function toBase64url(bytes: Bytes): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(text: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new SealingError("not base64url");
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4));
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (toBase64url(bytes) !== text) throw new SealingError("not base64url");
  return bytes;
}
