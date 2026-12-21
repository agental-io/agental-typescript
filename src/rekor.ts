// Offline Sigstore Rekor v2 (rekor-tiles) transparency verification, zero-PII record
// canonicalization, and Enterprise authoritative DNS TXT / .well-known pointer parsing (#4104).
// Uses WebCrypto alone (Node 20+ and browsers) with zero external dependencies and zero network calls.
import { ROOT_PUBLIC_KEYS, SEALED_SUITE, SealingError, verifySealingKey, type SealingKey } from "./sealed.js";

/** One trusted Sigstore Rekor v2 (C2SP signed-note) log instance. */
export interface RekorTrustedLog {
  origin: string;
  /** Raw 32-byte Ed25519 public key, canonical unpadded base64url. */
  publicKey: string;
  validFrom: string;
}

/** Embedded production Sigstore Rekor v2 trusted log roots. */
export const REKOR_TRUSTED_LOGS: readonly RekorTrustedLog[] = [
  {
    origin: "log2025-1.rekor.sigstore.dev",
    publicKey: "t8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244",
    validFrom: "2025-09-23T00:00:00Z",
  },
];

/** Policy stored in a zero-PII Rekor v2 key-transparency record. */
export type TransparencyPolicy = "own_only" | "dual" | "hosted";

/** Zero-PII record committed to Rekor v2 for a sealing key. */
export interface KeyTransparencyRecord {
  v: 1;
  /** Lowercase hex SHA-256 of sealingKey.owner. */
  ownerHash: string;
  /** Raw 32-byte Ed25519 root public key, canonical unpadded base64url. */
  rootPublicKey: string;
  policy: TransparencyPolicy;
  sealingKey: Required<Pick<SealingKey, "kid" | "suite" | "owner" | "publicKey" | "seq" | "notAfter" | "signature">>;
}

/** Signed checkpoint envelope from a Rekor v2 proof. */
export interface RekorCheckpoint {
  envelope: string;
}

/** Optional logId metadata carried in a Rekor v2 proof. */
export interface RekorLogId {
  /** Standard base64 32-byte C2SP log ID. */
  keyId: string;
}

/** RFC 6962 inclusion proof and signed checkpoint. */
export interface RekorInclusionProof {
  logIndex: number | string;
  treeSize: number | string;
  /** Standard base64 32-byte root hash. */
  rootHash: string;
  /** Standard base64 32-byte sibling hashes. */
  hashes: string[];
  checkpoint: RekorCheckpoint;
}

/** Cached Rekor v2 transparency proof served alongside a sealing key. */
export interface RekorTransparencyProof {
  logId?: RekorLogId;
  record: KeyTransparencyRecord;
  /** Standard base64 canonicalized hashedrekord body. */
  canonicalizedBody: string;
  inclusionProof: RekorInclusionProof;
}

/** One parsed C2SP signed-note signature line. */
export interface CheckpointSignature {
  name: string;
  keyHint: Uint8Array;
  signature: Uint8Array;
}

/** Parsed C2SP signed-note transparency log checkpoint. */
export interface ParsedCheckpoint {
  origin: string;
  treeSize: bigint;
  rootHash: Uint8Array<ArrayBuffer>;
  extensions: string[];
  signedBytes: Uint8Array<ArrayBuffer>;
  signatures: CheckpointSignature[];
}

/** Metadata returned when a Rekor v2 proof verifies offline. */
export interface VerifiedRekorProof {
  origin: string;
  logIndex: bigint;
  treeSize: bigint;
  rootHash: Uint8Array<ArrayBuffer>;
  record: KeyTransparencyRecord;
}

/** Options for offline Rekor v2 proof verification. */
export interface RekorVerifyOptions {
  roots?: readonly string[];
  trustedLogs?: readonly RekorTrustedLog[];
  /** Optional standard-base64 SPKI DER allowlist for Rekor leaf signers. */
  allowedLogSigners?: readonly string[];
  now?: Date;
}

/** Enterprise org authoritative latest-key pointer (DNS TXT or /.well-known/agental-key.json). */
export interface AuthoritativeKeyPointer {
  v: 1;
  /** Raw 32-byte Ed25519 org root public key, canonical unpadded base64url. */
  root: string;
  kid?: string;
  minSeq: number;
  policy?: "own_only" | "dual";
}

type Bytes = Uint8Array<ArrayBuffer>;

const REKOR_KEY_DETAILS_ED25519_PH = "PKIX_ED25519_PH";
const MAX_SAFE_INT = BigInt(Number.MAX_SAFE_INTEGER);
const ED25519_SPKI_PREFIX = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
const OWNER_RE = /^(agental|test|org_[A-Za-z0-9_-]{1,64})$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const KID_RE = /^sk_[0-9a-f]{24}$/;
const POS_INT_RE = /^[1-9][0-9]*$/;
const NON_NEG_INT_RE = /^(0|[1-9][0-9]*)$/;
const DNS_VER_RE = /^v[ \t]*=[ \t]*[0-9]/;
const RFC3339_UTC_SECONDS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

const RECORD_KEYS = new Set(["v", "ownerHash", "rootPublicKey", "policy", "sealingKey"]);
const SEALING_KEY_KEYS = new Set(["kid", "suite", "owner", "publicKey", "seq", "notAfter", "signature"]);
const POINTER_KEYS = new Set(["v", "root", "minSeq", "kid", "policy"]);

function subtle(): SubtleCrypto {
  const wc = globalThis.crypto?.subtle;
  if (!wc) throw new SealingError("this runtime has no WebCrypto, so it cannot verify Rekor proofs");
  return wc;
}

function utf8(text: string): Bytes {
  return new Uint8Array(new TextEncoder().encode(text));
}

function concat(...parts: Uint8Array[]): Bytes {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function toHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function toStdBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function decodeStrictStdBase64(text: string): Bytes {
  if (typeof text !== "string" || !text || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new SealingError("rekor: invalid standard base64");
  }
  let binary: string;
  try {
    binary = atob(text);
  } catch {
    throw new SealingError("rekor: invalid standard base64");
  }
  const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  if (toStdBase64(bytes) !== text) throw new SealingError("rekor: non-canonical standard base64");
  return bytes;
}

function toBase64Url(bytes: Uint8Array): string {
  return toStdBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeStrictBase64Url(text: string): Bytes {
  if (typeof text !== "string" || !text || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new SealingError("rekor: invalid base64url");
  }
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new SealingError("rekor: invalid base64url");
  }
  const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  if (toBase64Url(bytes) !== text) throw new SealingError("rekor: non-canonical base64url");
  return bytes;
}

function hasControlOrSpace(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return true;
  }
  return false;
}

function hasControlChar(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function isAgentalBuiltInRoot(rawPub: Uint8Array): boolean {
  const b64u = toBase64Url(rawPub);
  return ROOT_PUBLIC_KEYS.some((root) => {
    try {
      return constantTimeEqual(decodeStrictBase64Url(root), rawPub) || root === b64u;
    } catch {
      return false;
    }
  });
}

function checkValidNotAfter(notAfter: string): void {
  if (typeof notAfter !== "string" || !RFC3339_UTC_SECONDS.test(notAfter)) {
    throw new SealingError(`rekor: notAfter ${String(notAfter)} is not RFC 3339 UTC to the second`);
  }
  const expMs = Date.parse(notAfter);
  if (!Number.isFinite(expMs) || new Date(expMs).toISOString().replace(".000Z", "Z") !== notAfter) {
    throw new SealingError(`rekor: notAfter ${notAfter} is not a valid calendar time`);
  }
}

function parseNonNegBigInt(value: number | string, field: string): bigint {
  let digits: string;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new SealingError(`rekor: ${field} must be a non-negative safe integer`);
    }
    digits = String(value);
  } else if (typeof value === "string") {
    if (!NON_NEG_INT_RE.test(value)) {
      throw new SealingError(`rekor: ${field} must be a canonical non-negative integer string`);
    }
    digits = value;
  } else {
    throw new SealingError(`rekor: ${field} must be an integer or decimal string`);
  }
  const n = BigInt(digits);
  if (n < 0n || n > MAX_SAFE_INT) {
    throw new SealingError(`rekor: ${field} is out of safe range`);
  }
  return n;
}

async function sha256(data: Bytes): Promise<Bytes> {
  return new Uint8Array(await subtle().digest("SHA-256", data));
}

async function sha512(data: Bytes): Promise<Bytes> {
  return new Uint8Array(await subtle().digest("SHA-512", data));
}

/** Computes the 32-byte C2SP Ed25519 log ID: SHA-256(origin || 0x0A || 0x01 || rawPub32). */
export async function rekorLogId(origin: string, rawPub: Uint8Array): Promise<Bytes> {
  if (!origin || hasControlOrSpace(origin)) throw new SealingError("rekor: invalid log origin");
  if (rawPub.length !== 32) throw new SealingError("rekor: log public key must be 32 bytes");
  return sha256(concat(utf8(origin), new Uint8Array([0x0a, 0x01]), rawPub));
}

/** Returns the 44-byte ASN.1 DER SubjectPublicKeyInfo for a 32-byte Ed25519 public key. */
export function ed25519Spki(rawPub: Uint8Array): Bytes {
  if (rawPub.length !== 32) throw new SealingError("rekor: Ed25519 public key must be 32 bytes");
  return concat(ED25519_SPKI_PREFIX, rawPub);
}

/** Parses JSON and rejects duplicate keys anywhere in the object tree. */
function parseStrictJsonObject(raw: string): Record<string, unknown> {
  let pos = 0;
  const skipWs = () => {
    while (pos < raw.length && (raw[pos] === " " || raw[pos] === "\t" || raw[pos] === "\n" || raw[pos] === "\r")) pos++;
  };
  const readString = (): string => {
    const start = pos;
    if (raw[pos] !== '"') throw new SealingError("rekor: expected JSON string");
    pos++;
    while (pos < raw.length) {
      const ch = raw[pos]!;
      if (ch === "\\") {
        pos += 2;
        continue;
      }
      if (ch === '"') {
        pos++;
        return JSON.parse(raw.slice(start, pos)) as string;
      }
      pos++;
    }
    throw new SealingError("rekor: unterminated JSON string");
  };
  const scanValue = (): void => {
    skipWs();
    const ch = raw[pos];
    if (ch === "{") {
      scanObject();
      return;
    }
    if (ch === "[") {
      pos++;
      skipWs();
      if (raw[pos] === "]") {
        pos++;
        return;
      }
      for (;;) {
        scanValue();
        skipWs();
        if (raw[pos] === ",") {
          pos++;
          continue;
        }
        if (raw[pos] === "]") {
          pos++;
          return;
        }
        throw new SealingError("rekor: malformed JSON array");
      }
    }
    if (ch === '"') {
      readString();
      return;
    }
    while (pos < raw.length && !",}] \t\n\r".includes(raw[pos]!)) pos++;
  };
  const scanObject = (): void => {
    if (raw[pos] !== "{") throw new SealingError("rekor: expected JSON object");
    pos++;
    skipWs();
    if (raw[pos] === "}") {
      pos++;
      return;
    }
    const seen = new Set<string>();
    for (;;) {
      skipWs();
      const key = readString();
      if (seen.has(key)) throw new SealingError(`rekor: duplicate JSON key "${key}"`);
      seen.add(key);
      skipWs();
      if (raw[pos] !== ":") throw new SealingError("rekor: expected colon in JSON object");
      pos++;
      scanValue();
      skipWs();
      if (raw[pos] === ",") {
        pos++;
        continue;
      }
      if (raw[pos] === "}") {
        pos++;
        return;
      }
      throw new SealingError("rekor: malformed JSON object");
    }
  };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SealingError("rekor: invalid JSON");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new SealingError("rekor: expected JSON object");
  }
  skipWs();
  scanObject();
  skipWs();
  if (pos !== raw.length) throw new SealingError("rekor: unexpected trailing JSON content");
  return parsed as Record<string, unknown>;
}

function decodeUtf8Strict(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new SealingError("rekor: invalid UTF-8");
  }
}

function assertExactKeys(obj: Record<string, unknown>, allowed: Set<string>, label: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) throw new SealingError(`rekor: disallowed field "${key}" in ${label}`);
  }
  for (const key of allowed) {
    if (!Object.hasOwn(obj, key)) throw new SealingError(`rekor: missing field "${key}" in ${label}`);
  }
}

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new SealingError(`rekor: ${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

/** Validates a zero-PII KeyTransparencyRecord structurally. */
export async function validateTransparencyRecord(record: KeyTransparencyRecord): Promise<void> {
  const rec = asPlainObject(record, "record");
  assertExactKeys(rec, RECORD_KEYS, "transparency record");
  if (rec["v"] !== 1) throw new SealingError(`rekor: unsupported record version ${String(rec["v"])}`);
  const sk = asPlainObject(rec["sealingKey"], "record.sealingKey");
  assertExactKeys(sk, SEALING_KEY_KEYS, "transparency record sealingKey");

  const owner = sk["owner"];
  if (typeof owner !== "string" || !OWNER_RE.test(owner)) {
    throw new SealingError(`rekor: record owner ${String(owner)} is not an opaque group id`);
  }
  const ownerHash = rec["ownerHash"];
  const wantHash = toHex(await sha256(utf8(owner)));
  if (typeof ownerHash !== "string" || !HEX64_RE.test(ownerHash) || !constantTimeEqual(utf8(ownerHash), utf8(wantHash))) {
    throw new SealingError("rekor: ownerHash does not match SHA-256(owner)");
  }
  const policy = rec["policy"];
  if (owner === "agental" || owner === "test") {
    if (policy !== "hosted") throw new SealingError(`rekor: group ${owner} must use policy "hosted", got ${String(policy)}`);
  } else if (policy !== "own_only" && policy !== "dual") {
    throw new SealingError(`rekor: organization group must use policy "own_only" or "dual", got ${String(policy)}`);
  }
  const rootPublicKey = rec["rootPublicKey"];
  if (typeof rootPublicKey !== "string") throw new SealingError("rekor: rootPublicKey must be a string");
  const rootBytes = decodeStrictBase64Url(rootPublicKey);
  if (rootBytes.length !== 32) throw new SealingError("rekor: rootPublicKey must be a 32-byte Ed25519 key");
  if (owner.startsWith("org_") && isAgentalBuiltInRoot(rootBytes)) {
    throw new SealingError("rekor: organization record cannot use agental's built-in root key");
  }
  const kid = sk["kid"];
  if (typeof kid !== "string" || !KID_RE.test(kid)) throw new SealingError(`rekor: invalid sealing key id ${String(kid)}`);
  if (sk["suite"] !== SEALED_SUITE) throw new SealingError(`rekor: unsupported sealing key suite ${String(sk["suite"])}`);
  const pubKeyStr = sk["publicKey"];
  if (typeof pubKeyStr !== "string") throw new SealingError("rekor: sealingKey.publicKey must be a string");
  const pubBytes = decodeStrictBase64Url(pubKeyStr);
  if (pubBytes.length !== 32) throw new SealingError("rekor: sealingKey.publicKey must be a 32-byte X25519 key");
  const derivedKid = `sk_${toHex((await sha256(pubBytes)).subarray(0, 12))}`;
  if (kid !== derivedKid) throw new SealingError("rekor: sealingKey.kid does not match publicKey");
  const seq = sk["seq"];
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 1) {
    throw new SealingError(`rekor: sealingKey.seq must be an integer >= 1, got ${String(seq)}`);
  }
  checkValidNotAfter(sk["notAfter"] as string);
  const sigStr = sk["signature"];
  if (typeof sigStr !== "string") throw new SealingError("rekor: sealingKey.signature must be a string");
  const sigBytes = decodeStrictBase64Url(sigStr);
  if (sigBytes.length !== 64) throw new SealingError("rekor: sealingKey.signature must be a 64-byte Ed25519 signature");
}

/** Validates record and returns its canonical compact ASCII JSON bytes matching Go and Python. */
export async function canonicalTransparencyRecord(record: KeyTransparencyRecord): Promise<Bytes> {
  await validateTransparencyRecord(record);
  const canonical = {
    v: 1,
    ownerHash: record.ownerHash,
    rootPublicKey: record.rootPublicKey,
    policy: record.policy,
    sealingKey: {
      kid: record.sealingKey.kid,
      suite: record.sealingKey.suite,
      owner: record.sealingKey.owner,
      publicKey: record.sealingKey.publicKey,
      seq: record.sealingKey.seq,
      notAfter: record.sealingKey.notAfter,
      signature: record.sealingKey.signature,
    },
  };
  return utf8(JSON.stringify(canonical));
}

/** Parses a C2SP signed-note transparency log checkpoint strictly. */
export function parseCheckpoint(envelope: string): ParsedCheckpoint {
  if (typeof envelope !== "string" || !envelope || envelope.includes("\r") || envelope.includes("\u0000") || !envelope.endsWith("\n")) {
    throw new SealingError("rekor: malformed checkpoint envelope");
  }
  const sep = envelope.indexOf("\n\n");
  if (sep < 0) throw new SealingError("rekor: checkpoint missing blank separator line");
  const bodyWithoutNL = envelope.slice(0, sep);
  const signedBytes = utf8(`${bodyWithoutNL}\n`);
  const sigBlock = envelope.slice(sep + 2);
  if (!sigBlock) throw new SealingError("rekor: checkpoint has no signatures");
  const bodyLines = bodyWithoutNL.split("\n");
  if (bodyLines.length < 3) throw new SealingError("rekor: checkpoint body must have at least 3 lines");
  const origin = bodyLines[0]!;
  if (!origin || hasControlOrSpace(origin)) throw new SealingError("rekor: invalid checkpoint origin");
  const treeSizeStr = bodyLines[1]!;
  if (!POS_INT_RE.test(treeSizeStr)) throw new SealingError("rekor: invalid checkpoint tree size");
  const treeSize = BigInt(treeSizeStr);
  if (treeSize < 1n || treeSize > MAX_SAFE_INT) throw new SealingError("rekor: checkpoint tree size out of range");
  const rootHash = decodeStrictStdBase64(bodyLines[2]!);
  if (rootHash.length !== 32) throw new SealingError("rekor: checkpoint root hash must be 32-byte standard base64");
  const extensions = bodyLines.slice(3);
  for (const ext of extensions) {
    if (!ext || hasControlChar(ext)) throw new SealingError("rekor: invalid checkpoint extension line");
  }
  const sigPrefix = "\u2014 ";
  const rawSigLines = sigBlock.slice(0, -1).split("\n");
  if (rawSigLines.length === 0) throw new SealingError("rekor: checkpoint has no signature lines");
  const signatures: CheckpointSignature[] = rawSigLines.map((line) => {
    if (!line.startsWith(sigPrefix)) throw new SealingError("rekor: checkpoint signature line missing em-dash prefix");
    const rest = line.slice(sigPrefix.length);
    const sp = rest.indexOf(" ");
    if (sp <= 0 || rest.indexOf(" ", sp + 1) >= 0) throw new SealingError("rekor: malformed checkpoint signature line");
    const name = rest.slice(0, sp);
    if (hasControlOrSpace(name)) throw new SealingError("rekor: invalid checkpoint signature key name");
    const rawSig = decodeStrictStdBase64(rest.slice(sp + 1));
    if (rawSig.length < 5) throw new SealingError("rekor: invalid checkpoint signature bytes");
    return {
      name,
      keyHint: rawSig.subarray(0, 4),
      signature: rawSig.subarray(4),
    };
  });
  return { origin, treeSize, rootHash, extensions, signedBytes, signatures };
}

/** Parses and verifies a checkpoint against trustedLogs, returning the parsed checkpoint and matched logId. */
export async function verifyCheckpoint(
  envelope: string,
  trustedLogs: readonly RekorTrustedLog[] = REKOR_TRUSTED_LOGS,
): Promise<{ checkpoint: ParsedCheckpoint; logId: Bytes }> {
  const checkpoint = parseCheckpoint(envelope);
  if (trustedLogs.length === 0) throw new SealingError("rekor: no trusted logs configured");
  for (const tl of trustedLogs) {
    if (tl.origin !== checkpoint.origin) continue;
    let pubBytes: Bytes;
    try {
      pubBytes = decodeStrictBase64Url(tl.publicKey);
    } catch {
      continue;
    }
    if (pubBytes.length !== 32) continue;
    const logId = await rekorLogId(tl.origin, pubBytes);
    const hint = logId.subarray(0, 4);
    for (const sig of checkpoint.signatures) {
      if (sig.name !== tl.origin) continue;
      if (!constantTimeEqual(sig.keyHint, hint)) continue;
      if (sig.signature.length !== 64) continue;
      const key = await subtle().importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
      if (await subtle().verify({ name: "Ed25519" }, key, sig.signature as Bytes, checkpoint.signedBytes)) {
        return { checkpoint, logId };
      }
    }
  }
  throw new SealingError(`rekor: checkpoint from "${checkpoint.origin}" has no valid trusted log signature`);
}

function bitLength(n: bigint): number {
  return n === 0n ? 0 : n.toString(2).length;
}

function popcount(n: bigint): number {
  let count = 0;
  let v = n;
  while (v > 0n) {
    v &= v - 1n;
    count++;
  }
  return count;
}

async function rfc6962LeafHash(data: Bytes): Promise<Bytes> {
  return sha256(concat(new Uint8Array([0x00]), data));
}

async function rfc6962NodeHash(left: Bytes, right: Bytes): Promise<Bytes> {
  return sha256(concat(new Uint8Array([0x01]), left, right));
}

/** Verifies an RFC 6962 SHA-256 Merkle inclusion proof using BigInt arithmetic. */
export async function verifyInclusionProof(
  leafHash: Bytes,
  logIndex: number | string | bigint,
  treeSize: number | string | bigint,
  expectedRoot: Uint8Array,
  hashes: readonly string[],
): Promise<void> {
  const idx = typeof logIndex === "bigint" ? logIndex : parseNonNegBigInt(logIndex, "logIndex");
  const size = typeof treeSize === "bigint" ? treeSize : parseNonNegBigInt(treeSize, "treeSize");
  if (size < 1n || size > MAX_SAFE_INT) throw new SealingError(`rekor: invalid tree size ${size}`);
  if (idx < 0n || idx >= size) throw new SealingError(`rekor: logIndex ${idx} out of range for treeSize ${size}`);
  if (expectedRoot.length !== 32) throw new SealingError("rekor: expected root hash must be 32 bytes");
  if (leafHash.length !== 32) throw new SealingError("rekor: leaf hash must be 32 bytes");
  const inner = bitLength(idx ^ (size - 1n));
  const border = popcount(idx >> BigInt(inner));
  if (hashes.length !== inner + border) {
    throw new SealingError(`rekor: inclusion proof has ${hashes.length} hashes, want ${inner + border}`);
  }
  const decoded: Bytes[] = hashes.map((h) => {
    const bytes = decodeStrictStdBase64(h);
    if (bytes.length !== 32) throw new SealingError("rekor: inclusion hash must be 32-byte standard base64");
    return bytes;
  });
  let h = leafHash;
  for (let i = 0; i < inner; i++) {
    if (((idx >> BigInt(i)) & 1n) === 0n) {
      h = await rfc6962NodeHash(h, decoded[i]!);
    } else {
      h = await rfc6962NodeHash(decoded[i]!, h);
    }
  }
  for (let i = inner; i < inner + border; i++) {
    h = await rfc6962NodeHash(decoded[i]!, h);
  }
  if (!constantTimeEqual(h, expectedRoot)) {
    throw new SealingError("rekor: inclusion proof root hash mismatch");
  }
}

async function verifyHashedRekordBody(
  bodyBytes: Bytes,
  recordBytes: Bytes,
  recordRootBytes: Bytes,
  allowedLogSigners?: readonly string[],
): Promise<void> {
  const obj = parseStrictJsonObject(decodeUtf8Strict(bodyBytes));
  if (obj["apiVersion"] !== "0.0.2") throw new SealingError('rekor: canonicalizedBody apiVersion must be "0.0.2"');
  if (obj["kind"] !== "hashedrekord") throw new SealingError('rekor: canonicalizedBody kind must be "hashedrekord"');
  const spec = asPlainObject(obj["spec"], "spec");
  const hr = asPlainObject(spec["hashedRekordV002"], "spec.hashedRekordV002");
  const data = asPlainObject(hr["data"], "data");
  const algo = data["algorithm"];
  const digestB64 = data["digest"];
  if (typeof digestB64 !== "string") throw new SealingError("rekor: data.digest must be a string");
  const digest = decodeStrictStdBase64(digestB64);
  let wantDigest: Bytes;
  if (algo === "SHA2_512") {
    wantDigest = await sha512(recordBytes);
  } else if (algo === "SHA2_256") {
    wantDigest = await sha256(recordBytes);
  } else {
    throw new SealingError(`rekor: unsupported hashedRekordV002 digest algorithm ${String(algo)}`);
  }
  if (!constantTimeEqual(digest, wantDigest)) {
    throw new SealingError("rekor: hashedRekordV002 digest does not match transparency record");
  }
  const sigObj = asPlainObject(hr["signature"], "signature");
  const sigContentB64 = sigObj["content"];
  if (typeof sigContentB64 !== "string") throw new SealingError("rekor: signature.content must be a string");
  const sigContent = decodeStrictStdBase64(sigContentB64);
  if (sigContent.length === 0) throw new SealingError("rekor: signature.content must be non-empty");
  // Note: Rekor v2 verifies signature.content on admission; offline clients verify inclusion + checkpoint + signer key.
  const verifier = asPlainObject(sigObj["verifier"], "signature.verifier");
  const keyDetails = verifier["keyDetails"];
  if (typeof keyDetails !== "string") throw new SealingError("rekor: verifier.keyDetails must be a string");
  const pubObj = asPlainObject(verifier["publicKey"], "signature.verifier.publicKey");
  const rawBytesB64 = pubObj["rawBytes"];
  if (typeof rawBytesB64 !== "string") throw new SealingError("rekor: verifier.publicKey.rawBytes must be a string");
  const rawBytes = decodeStrictStdBase64(rawBytesB64);
  if (rawBytes.length === 0) throw new SealingError("rekor: verifier.publicKey.rawBytes must be non-empty");

  if (!allowedLogSigners || allowedLogSigners.length === 0) {
    if (keyDetails !== REKOR_KEY_DETAILS_ED25519_PH || algo !== "SHA2_512") {
      throw new SealingError("rekor: default log signer requires PKIX_ED25519_PH and SHA2_512");
    }
    const wantSpki = ed25519Spki(recordRootBytes);
    if (!constantTimeEqual(rawBytes, wantSpki)) {
      throw new SealingError("rekor: verifier public key does not match record rootPublicKey");
    }
    return;
  }
  for (const entry of allowedLogSigners) {
    const allowed = decodeStrictStdBase64(entry);
    if (allowed.length === 0) throw new SealingError("rekor: invalid allowedLogSigners entry");
    if (constantTimeEqual(allowed, rawBytes)) return;
  }
  throw new SealingError("rekor: verifier public key is not in allowedLogSigners");
}

/** Verifies a cached Rekor v2 transparency proof offline against key. */
export async function verifyRekorProof(
  key: SealingKey,
  proof: RekorTransparencyProof,
  options: RekorVerifyOptions = {},
): Promise<VerifiedRekorProof> {
  const roots = options.roots ?? ROOT_PUBLIC_KEYS;
  const trustedLogs = options.trustedLogs ?? REKOR_TRUSTED_LOGS;
  const now = options.now ?? new Date();
  if (roots.length === 0) throw new SealingError("rekor: no root keys provided");
  if (typeof key.seq !== "number" || !Number.isSafeInteger(key.seq) || key.seq < 1 || !key.notAfter) {
    throw new SealingError("rekor: transparency verification requires a v2 sealing key with seq and notAfter");
  }
  await verifySealingKey(key, roots, now);
  const recordBytes = await canonicalTransparencyRecord(proof.record);
  const rsk = proof.record.sealingKey;
  if (
    rsk.kid !== key.kid ||
    rsk.suite !== key.suite ||
    rsk.owner !== key.owner ||
    rsk.publicKey !== key.publicKey ||
    rsk.seq !== key.seq ||
    rsk.notAfter !== key.notAfter ||
    rsk.signature !== key.signature
  ) {
    throw new SealingError("rekor: proof record sealingKey does not match key");
  }
  const recordRootBytes = decodeStrictBase64Url(proof.record.rootPublicKey);
  const rootAllowed = roots.some((root) => {
    try {
      return constantTimeEqual(decodeStrictBase64Url(root), recordRootBytes);
    } catch {
      return false;
    }
  });
  if (!rootAllowed) throw new SealingError("rekor: record rootPublicKey is not in trusted roots");
  await verifySealingKey(key, [proof.record.rootPublicKey], now);

  const bodyBytes = decodeStrictStdBase64(proof.canonicalizedBody);
  await verifyHashedRekordBody(bodyBytes, recordBytes, recordRootBytes, options.allowedLogSigners);

  const ip = asPlainObject(proof.inclusionProof, "inclusionProof");
  const cpObj = asPlainObject(ip["checkpoint"], "inclusionProof.checkpoint");
  const { checkpoint, logId } = await verifyCheckpoint(cpObj["envelope"] as string, trustedLogs);
  if (proof.logId?.keyId) {
    const gotLogId = decodeStrictStdBase64(proof.logId.keyId);
    if (!constantTimeEqual(gotLogId, logId)) {
      throw new SealingError("rekor: proof logId does not match trusted checkpoint log");
    }
  }
  const treeSize = parseNonNegBigInt(ip["treeSize"] as number | string, "treeSize");
  const logIndex = parseNonNegBigInt(ip["logIndex"] as number | string, "logIndex");
  if (treeSize !== checkpoint.treeSize) {
    throw new SealingError("rekor: inclusion proof treeSize does not match checkpoint");
  }
  const rootHash = decodeStrictStdBase64(ip["rootHash"] as string);
  if (!constantTimeEqual(rootHash, checkpoint.rootHash)) {
    throw new SealingError("rekor: inclusion proof rootHash does not match checkpoint");
  }
  const hashes = ip["hashes"];
  if (!Array.isArray(hashes) || !hashes.every((h) => typeof h === "string")) {
    throw new SealingError("rekor: inclusionProof.hashes must be a string array");
  }
  const leaf = await rfc6962LeafHash(bodyBytes);
  await verifyInclusionProof(leaf, logIndex, checkpoint.treeSize, checkpoint.rootHash, hashes);
  return {
    origin: checkpoint.origin,
    logIndex,
    treeSize: checkpoint.treeSize,
    rootHash: checkpoint.rootHash,
    record: proof.record,
  };
}

function validatePointer(p: AuthoritativeKeyPointer): void {
  if (p.v !== 1) throw new SealingError(`rekor: unsupported pointer version ${String(p.v)}`);
  const rootBytes = decodeStrictBase64Url(p.root);
  if (rootBytes.length !== 32) throw new SealingError("rekor: pointer root must be a 32-byte Ed25519 key");
  if (isAgentalBuiltInRoot(rootBytes)) {
    throw new SealingError("rekor: authoritative org pointer cannot use agental's built-in root key");
  }
  if (typeof p.minSeq !== "number" || !Number.isSafeInteger(p.minSeq) || p.minSeq < 1) {
    throw new SealingError(`rekor: pointer minSeq must be an integer >= 1, got ${String(p.minSeq)}`);
  }
  if (p.kid !== undefined && !KID_RE.test(p.kid)) {
    throw new SealingError(`rekor: invalid pointer kid ${String(p.kid)}`);
  }
  if (p.policy !== undefined && p.policy !== "own_only" && p.policy !== "dual") {
    throw new SealingError(`rekor: invalid pointer policy ${String(p.policy)}`);
  }
}

/** Parses an Enterprise _agental-key.<domain> DNS TXT record strictly. */
export function parseDnsKeyPointer(txt: string): AuthoritativeKeyPointer {
  if (typeof txt !== "string" || hasControlChar(txt)) {
    throw new SealingError("rekor: DNS pointer contains control character");
  }
  let trimmed = txt.replace(/^[ \t]+|[ \t]+$/g, "");
  if (trimmed.endsWith(";")) trimmed = trimmed.slice(0, -1);
  if (!trimmed) throw new SealingError("rekor: empty DNS pointer");
  const seen = new Set<string>();
  let root: string | undefined;
  let minSeq: number | undefined;
  let kid: string | undefined;
  let policy: "own_only" | "dual" | undefined;
  let hasV = false;
  for (const rawSeg of trimmed.split(";")) {
    const seg = rawSeg.replace(/^[ \t]+|[ \t]+$/g, "");
    if (!seg) throw new SealingError("rekor: empty segment in DNS pointer");
    const eq = seg.indexOf("=");
    if (eq <= 0) throw new SealingError(`rekor: malformed DNS pointer segment "${seg}"`);
    const k = seg.slice(0, eq).replace(/^[ \t]+|[ \t]+$/g, "");
    const val = seg.slice(eq + 1).replace(/^[ \t]+|[ \t]+$/g, "");
    if (!k || !val || val.includes(" ") || val.includes("\t")) {
      throw new SealingError(`rekor: invalid value for DNS pointer key "${k}"`);
    }
    if (seen.has(k)) throw new SealingError(`rekor: duplicate DNS pointer key "${k}"`);
    seen.add(k);
    switch (k) {
      case "v":
        if (val !== "1") throw new SealingError(`rekor: unsupported DNS pointer version "${val}"`);
        hasV = true;
        break;
      case "root":
        root = val;
        break;
      case "kid":
        kid = val;
        break;
      case "min_seq": {
        if (!POS_INT_RE.test(val)) throw new SealingError(`rekor: invalid DNS pointer min_seq "${val}"`);
        const n = BigInt(val);
        if (n < 1n || n > MAX_SAFE_INT) throw new SealingError(`rekor: DNS pointer min_seq "${val}" out of range`);
        minSeq = Number(n);
        break;
      }
      case "policy":
        policy = val as "own_only" | "dual";
        break;
      default:
        throw new SealingError(`rekor: unknown DNS pointer key "${k}"`);
    }
  }
  if (!hasV || root === undefined || minSeq === undefined) {
    throw new SealingError("rekor: DNS pointer requires v=1, root, and min_seq");
  }
  const pointer: AuthoritativeKeyPointer = { v: 1, root, minSeq };
  if (kid !== undefined) pointer.kid = kid;
  if (policy !== undefined) pointer.policy = policy;
  validatePointer(pointer);
  return pointer;
}

/** Selects the single versioned key pointer TXT record (^v=[0-9]), failing closed on conflicts. */
export function selectDnsKeyPointer(txtRecords: readonly string[]): AuthoritativeKeyPointer | null {
  const matched = txtRecords.filter((rec) => typeof rec === "string" && DNS_VER_RE.test(rec.replace(/^[ \t]+|[ \t]+$/g, "")));
  if (matched.length === 0) return null;
  if (matched.length > 1) throw new SealingError(`rekor: conflicting key pointer TXT records (${matched.length} found)`);
  return parseDnsKeyPointer(matched[0]!);
}

/** Parses an Enterprise /.well-known/agental-key.json payload strictly. */
export function parseWellKnownKeyPointer(raw: string | Uint8Array | Record<string, unknown>): AuthoritativeKeyPointer {
  let obj: Record<string, unknown>;
  if (typeof raw === "string") {
    obj = parseStrictJsonObject(raw);
  } else if (raw instanceof Uint8Array) {
    obj = parseStrictJsonObject(decodeUtf8Strict(raw));
  } else {
    obj = asPlainObject(raw, "well-known pointer");
  }
  for (const key of Object.keys(obj)) {
    if (!POINTER_KEYS.has(key)) throw new SealingError(`rekor: unknown well-known pointer field "${key}"`);
  }
  if (obj["v"] !== 1) throw new SealingError(`rekor: well-known pointer v must be 1, got ${String(obj["v"])}`);
  if (typeof obj["root"] !== "string") throw new SealingError("rekor: well-known pointer root must be a string");
  const minSeq = obj["minSeq"];
  if (typeof minSeq !== "number" || !Number.isSafeInteger(minSeq) || minSeq < 1) {
    throw new SealingError(`rekor: well-known pointer minSeq must be an integer >= 1, got ${String(minSeq)}`);
  }
  const pointer: AuthoritativeKeyPointer = { v: 1, root: obj["root"], minSeq };
  if (Object.hasOwn(obj, "kid")) {
    if (typeof obj["kid"] !== "string") throw new SealingError("rekor: well-known pointer kid must be a string");
    pointer.kid = obj["kid"];
  }
  if (Object.hasOwn(obj, "policy")) {
    if (typeof obj["policy"] !== "string") throw new SealingError("rekor: well-known pointer policy must be a string");
    pointer.policy = obj["policy"] as "own_only" | "dual";
  }
  validatePointer(pointer);
  return pointer;
}

/** Verifies key against an Enterprise org's authoritative latest-key pointer. */
export async function verifySealingKeyWithPointer(
  key: SealingKey,
  pointer: AuthoritativeKeyPointer,
  now: Date = new Date(),
): Promise<void> {
  validatePointer(pointer);
  if (key.owner === "agental" || key.owner === "test") {
    throw new SealingError(`rekor: authoritative org pointer refuses "${key.owner}" key (downgrade blocked)`);
  }
  if (!key.owner.startsWith("org_") || !OWNER_RE.test(key.owner)) {
    throw new SealingError(`rekor: authoritative org pointer requires an org_* owner, got "${key.owner}"`);
  }
  if (typeof key.seq !== "number" || !Number.isSafeInteger(key.seq) || key.seq < 1 || !key.notAfter) {
    throw new SealingError("rekor: authoritative org pointer requires a v2 key with seq and notAfter");
  }
  await verifySealingKey(key, [pointer.root], now);
  if (key.seq < pointer.minSeq) {
    throw new SealingError(`rekor: key seq ${key.seq} is below authoritative minSeq ${pointer.minSeq}`);
  }
  if (pointer.kid !== undefined && key.kid !== pointer.kid) {
    throw new SealingError(`rekor: key kid "${key.kid}" does not match authoritative kid "${pointer.kid}"`);
  }
}
