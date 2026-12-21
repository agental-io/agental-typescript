import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  REKOR_TRUSTED_LOGS,
  ed25519Spki,
  parseDnsKeyPointer,
  parseWellKnownKeyPointer,
  rekorLogId,
  selectDnsKeyPointer,
  verifyInclusionProof,
  verifyRekorProof,
  verifySealingKeyWithPointer,
  type AuthoritativeKeyPointer,
  type RekorTransparencyProof,
  type RekorTrustedLog,
} from "../src/rekor.js";
import { SealingError, type SealingKey } from "../src/sealed.js";

const vectors = JSON.parse(readFileSync(new URL("./sealed-vectors.json", import.meta.url), "utf8")) as {
  root: { publicKey: string };
  v2Now: string;
  v2Keys: Record<string, SealingKey>;
  rekor: {
    productionLogCheck: { origin: string; publicKey: string; expectedLogIdBase64: string };
    testLog: RekorTrustedLog;
    validProofs: { name: string; key: SealingKey; proof: RekorTransparencyProof; allowedLogSigners?: string[] }[];
    refusedProofs: { why: string; key: SealingKey; proof: RekorTransparencyProof }[];
  };
  pointers: {
    validDns: { name: string; txt: string; expected: AuthoritativeKeyPointer }[];
    refusedDns: { why: string; txt: string }[];
    validWellKnown: { name: string; json: Record<string, unknown>; expected: AuthoritativeKeyPointer }[];
    refusedWellKnown: { why: string; json: Record<string, unknown> }[];
  };
};

const now = new Date(vectors.v2Now);
const roots = [vectors.root.publicKey];

test("embedded Rekor v2 production log ID and Ed25519 SPKI match trusted_root.json", async () => {
  const prod = REKOR_TRUSTED_LOGS[0]!;
  assert.equal(prod.origin, vectors.rekor.productionLogCheck.origin);
  assert.equal(prod.publicKey, vectors.rekor.productionLogCheck.publicKey);
  const rawPub = new Uint8Array(Buffer.from(prod.publicKey, "base64url"));
  const logId = await rekorLogId(prod.origin, rawPub);
  assert.equal(Buffer.from(logId).toString("base64"), vectors.rekor.productionLogCheck.expectedLogIdBase64);
  const spki = ed25519Spki(rawPub);
  assert.equal(spki.length, 44);
  assert.equal(Buffer.from(spki).toString("base64"), "MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244=");
});

test("shared Rekor v2 proof vectors verify and tampered/PII proofs fail closed", async () => {
  for (const c of vectors.rekor.validProofs) {
    const got = await verifyRekorProof(c.key, c.proof, {
      roots,
      trustedLogs: [vectors.rekor.testLog],
      ...(c.allowedLogSigners ? { allowedLogSigners: c.allowedLogSigners } : {}),
      now,
    });
    assert.equal(got.origin, vectors.rekor.testLog.origin, c.name);
    assert.equal(got.logIndex, BigInt(c.proof.inclusionProof.logIndex), c.name);
    assert.equal(got.treeSize, BigInt(c.proof.inclusionProof.treeSize), c.name);
  }
  for (const c of vectors.rekor.refusedProofs) {
    await assert.rejects(
      verifyRekorProof(c.key, c.proof, { roots, trustedLogs: [vectors.rekor.testLog], now }),
      SealingError,
      c.why,
    );
  }
});

test("RFC 6962 inclusion proof handles BigInt indices > 2^32 safely", async () => {
  // Single leaf at huge tree size edge: construct a 2-leaf subtree check + reject index >= 2^40.
  const leaf = new Uint8Array(createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), Buffer.from("leaf")])).digest());
  const sib = new Uint8Array(32).fill(0x5a);
  const expected = new Uint8Array(createHash("sha256").update(Buffer.concat([Buffer.from([0x01]), leaf, sib])).digest());
  await verifyInclusionProof(leaf, 0, "2", expected, [Buffer.from(sib).toString("base64")]);
  await assert.rejects(
    verifyInclusionProof(leaf, "1099511627776", "1099511627776", expected, []),
    /out of range/,
  );
  // Real > 2^32 index verification (last leaf of tree size 2^33 + 1):
  // inner = bitLen(2^33 ^ 2^33) = 0, border = popcount(2^33) = 1.
  const bigSize = (1n << 33n) + 1n;
  const bigIdx = 1n << 33n;
  const root = new Uint8Array(createHash("sha256").update(Buffer.concat([Buffer.from([0x01]), sib, leaf])).digest());
  await verifyInclusionProof(leaf, bigIdx.toString(), bigSize.toString(), root, [Buffer.from(sib).toString("base64")]);
});

test("authoritative DNS TXT and well-known pointers enforce rollback, kid pinning, and block downgrade", async () => {
  for (const c of vectors.pointers.validDns) {
    assert.deepEqual(parseDnsKeyPointer(c.txt), c.expected, c.name);
  }
  for (const c of vectors.pointers.refusedDns) {
    assert.throws(() => parseDnsKeyPointer(c.txt), SealingError, c.why);
  }
  for (const c of vectors.pointers.validWellKnown) {
    assert.deepEqual(parseWellKnownKeyPointer(c.json), c.expected, c.name);
    assert.deepEqual(parseWellKnownKeyPointer(JSON.stringify(c.json)), c.expected, `${c.name} string`);
  }
  for (const c of vectors.pointers.refusedWellKnown) {
    assert.throws(() => parseWellKnownKeyPointer(c.json), SealingError, c.why);
  }

  // Duplicate JSON key and trailing content rejected.
  assert.throws(() => parseWellKnownKeyPointer(`{"v":1,"v":1,"root":"${vectors.root.publicKey}","minSeq":1}`), /duplicate JSON key/);
  assert.throws(() => parseWellKnownKeyPointer(`{"v":1,"root":"${vectors.root.publicKey}","minSeq":1}{}`), /invalid JSON|trailing JSON/);

  // selectDnsKeyPointer ignores unrelated records and fails closed on conflicts or v=2.
  assert.equal(selectDnsKeyPointer(["v=spf1 -all", "google-site-verification=abc"]), null);
  assert.deepEqual(selectDnsKeyPointer(["spf1 include:example.com", vectors.pointers.validDns[0]!.txt]), vectors.pointers.validDns[0]!.expected);
  assert.throws(() => selectDnsKeyPointer([vectors.pointers.validDns[0]!.txt, vectors.pointers.validDns[1]!.txt]), /conflicting/);
  assert.throws(() => selectDnsKeyPointer([`v=2; root=${vectors.root.publicKey}; min_seq=1`]), /unsupported DNS pointer version/);

  // verifySealingKeyWithPointer checks rollback, kid, expiry, and blocks agental/test downgrade.
  const orgKey = vectors.v2Keys["org"]!;
  const fullPtr = vectors.pointers.validDns[0]!.expected;
  await verifySealingKeyWithPointer(orgKey, fullPtr, now);
  await assert.rejects(verifySealingKeyWithPointer(orgKey, { v: 1, root: vectors.root.publicKey, minSeq: orgKey.seq! + 1 }, now), /below authoritative minSeq/);
  await assert.rejects(verifySealingKeyWithPointer(orgKey, { v: 1, root: vectors.root.publicKey, minSeq: 1, kid: vectors.v2Keys["agental"]!.kid! }, now), /does not match authoritative kid/);
  await assert.rejects(verifySealingKeyWithPointer(vectors.v2Keys["agental"]!, { v: 1, root: vectors.root.publicKey, minSeq: 1 }, now), /downgrade blocked/);
  await assert.rejects(verifySealingKeyWithPointer(vectors.v2Keys["test"]!, { v: 1, root: vectors.root.publicKey, minSeq: 1 }, now), /downgrade blocked/);
  await assert.rejects(verifySealingKeyWithPointer(orgKey, fullPtr, new Date(orgKey.notAfter!)), /expired/);
  // Whitespace around '=' in DNS version prefix conflicts instead of being ignored.
  assert.throws(() => selectDnsKeyPointer([vectors.pointers.validDns[0]!.txt, `v = 1; root=${vectors.root.publicKey}; min_seq=1`]), /conflicting/);
  // Invalid UTF-8 throws SealingError (not TypeError).
  assert.throws(() => parseWellKnownKeyPointer(new Uint8Array([0xff, 0xfe])), SealingError);
  // Bare "org_" rejected.
  await assert.rejects(verifySealingKeyWithPointer({ ...orgKey, owner: "org_" }, { v: 1, root: vectors.root.publicKey, minSeq: 1 }, now), /org_\* owner/);
  // Wrong leafHash length rejected.
  await assert.rejects(verifyInclusionProof(new Uint8Array(16), 0, 1, new Uint8Array(32), []), /leaf hash must be 32 bytes/);
});
