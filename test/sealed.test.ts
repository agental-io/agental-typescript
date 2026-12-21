import assert from "node:assert/strict";
import { createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import { SEALED_SUITE, SealingError, seal, sealedAad, sealingKeyMessage, sealWithEphemeralForTests, verifySealingKey, type SealedEnvelope, type SealingKey, type SecretToSeal } from "../src/sealed.js";

// The same file as deploy/box/hidden-proxy/testdata/sealed-vectors.json, which the boxes' Go opens.
const vectors = JSON.parse(readFileSync(new URL("./sealed-vectors.json", import.meta.url), "utf8")) as {
  root: { seed: string; publicKey: string };
  keys: Record<string, SealingKey>;
  refusedKeys: { why: string; key: SealingKey }[];
  v2Now: string;
  v2Keys: Record<string, SealingKey>;
  refusedV2Keys: { why: string; key: SealingKey }[];
  sealed: { secret: SecretToSeal; sealingKey: string; ephemeral: { privateKey: string; publicKey: string }; envelope: SealedEnvelope }[];
};
const roots = [vectors.root.publicKey];
const key = vectors.keys.key!;
const secret = vectors.sealed[0]!.secret;

test("sealing with the vectors' one-time keys gives the vectors' envelopes byte for byte", async () => {
  for (const c of vectors.sealed) {
    const envelope = await sealWithEphemeralForTests(vectors.keys[c.sealingKey]!, c.secret, c.ephemeral.privateKey, c.ephemeral.publicKey);
    assert.deepEqual(envelope, c.envelope);
  }
});

test("a sealing key is trusted only when the root key signed it as it is", async () => {
  for (const k of Object.values(vectors.keys)) await verifySealingKey(k, roots);
  for (const c of vectors.refusedKeys) await assert.rejects(verifySealingKey(c.key, roots), SealingError, c.why);
});

test("with no root key given, nothing can be sealed", async () => {
  await assert.rejects(seal(key, secret, []), /no root key/);
});

test("seal checks the key, then gives a fresh envelope each time with only its key and suite in the clear", async () => {
  const one = await seal(key, secret, roots);
  const two = await seal(key, secret, roots);
  assert.equal(one.kid, key.kid);
  assert.equal(one.suite, SEALED_SUITE);
  assert.notEqual(one.enc, two.enc);
  assert.ok(!JSON.stringify(one).includes(secret.value));
  await assert.rejects(seal(vectors.refusedKeys[0]!.key, secret, roots), /not signed/);
});

test("an organization's own key seals only that organization's secrets", async () => {
  const orgKey = vectors.keys.orgKey!;
  await seal(orgKey, { ...secret, org: orgKey.owner }, roots);
  await assert.rejects(seal(orgKey, { ...secret, org: "org_somebodyelse" }, roots), /holds org_0123456789abcdef's secrets/);
});

test("a secret needs a host, an organization and a name without NUL", async () => {
  await assert.rejects(seal(key, { ...secret, hosts: [] }, roots), /at least one host/);
  await assert.rejects(seal(key, { ...secret, name: "" }, roots), /organization and its name/);
  await assert.rejects(seal(key, { ...secret, name: "A\u0000B" }, roots), /NUL/);
});

test("the root key signs the key's id, suite, owner and public half", () => {
  const message = sealingKeyMessage(key);
  const root = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(vectors.root.seed, "base64url")]), format: "der", type: "pkcs8" });
  assert.equal(sign(null, Buffer.from(message), root).toString("base64url"), key.signature);
  assert.equal(message, `agental sealing key v1\n${key.kid}\n${key.suite}\n${key.owner}\n${key.publicKey}`);
  assert.equal(new TextDecoder().decode(sealedAad("org_1", "TOKEN")), "agental sealed secret aad v1\u0000org_1\u0000TOKEN");
});

test("a value with a broken character, an empty host or a key that is not base64url is refused, not sealed", async () => {
  await assert.rejects(seal(key, { ...secret, value: "abc\uD800def" }, roots), /lone surrogate/);
  await assert.rejects(seal(key, { ...secret, hosts: ["api.github.com", ""] }, roots), /host cannot be empty/);
  await assert.rejects(seal({ ...key, publicKey: "A" }, secret, roots), SealingError);
  await assert.rejects(seal({ ...key, publicKey: `${key.publicKey}+` }, secret, roots), SealingError);
  // A root that is not a key is passed over, not thrown on.
  await seal(key, secret, ["not-a-key", ...roots]);
});

test("a value is sealed as a variable unless told otherwise, and never for an unknown purpose", async () => {
  const c = vectors.sealed[0]!;
  assert.equal(c.secret.purpose, "variable");
  const { purpose: _named, ...unnamed } = c.secret;
  void _named;
  assert.deepEqual(await sealWithEphemeralForTests(vectors.keys[c.sealingKey]!, unnamed, c.ephemeral.privateKey, c.ephemeral.publicKey), c.envelope);
  await assert.rejects(
    sealWithEphemeralForTests(vectors.keys[c.sealingKey]!, { ...c.secret, purpose: "shell" as never }, c.ephemeral.privateKey, c.ephemeral.publicKey),
    SealingError,
  );
});

test("an OAuth app is sealed for connection-app, and a purpose the boxes do not know is refused", async () => {
  const app = await seal(key, { ...secret, purpose: "connection-app" }, roots);
  assert.equal(app.kid, key.kid);
  await assert.rejects(seal(key, { ...secret, purpose: "connection" as never }, roots), /sealed for one of/);
});

test("v2 sealing keys bind seq and notAfter, enforce expiry, require v2 for test, and block agental root on org groups", async () => {
  const root = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(vectors.root.seed, "base64url")]), format: "der", type: "pkcs8" });
  const signKey = (k: Omit<SealingKey, "signature">): SealingKey => ({
    ...k,
    signature: sign(null, Buffer.from(sealingKeyMessage(k)), root).toString("base64url"),
  });
  const future = "2027-12-19T00:00:00Z";
  const now = new Date("2026-12-19T00:00:00Z");

  // v2 test key verifies when unexpired and seals for any organization.
  const testKey = signKey({ kid: key.kid, suite: SEALED_SUITE, owner: "test", publicKey: key.publicKey, seq: 1, notAfter: future });
  assert.equal(
    sealingKeyMessage(testKey),
    `agental sealing key v2\n${testKey.kid}\n${testKey.suite}\ntest\n${testKey.publicKey}\n1\n${future}`,
  );
  await verifySealingKey(testKey, roots, now);
  const env = await seal(testKey, { ...secret, org: "org_test_acct" }, roots);
  assert.equal(env.kid, testKey.kid);

  // Expired v2 key is refused.
  const expired = signKey({ kid: key.kid, suite: SEALED_SUITE, owner: "test", publicKey: key.publicKey, seq: 1, notAfter: "2026-12-18T00:00:00Z" });
  await assert.rejects(verifySealingKey(expired, roots, now), /expired/);

  // v1 test key is refused.
  const v1Test = signKey({ kid: key.kid, suite: SEALED_SUITE, owner: "test", publicKey: key.publicKey });
  await assert.rejects(verifySealingKey(v1Test, roots, now), /must include seq and notAfter/);

  // Null / mixed / fractional seq or bad notAfter are refused.
  await assert.rejects(verifySealingKey({ ...testKey, seq: null as never }, roots, now), /must include both seq and notAfter/);
  await assert.rejects(verifySealingKey({ ...testKey, notAfter: null as never }, roots, now), /must include both seq and notAfter/);
  await assert.rejects(verifySealingKey({ ...testKey, seq: 1.5 }, roots, now), /integer seq >= 1/);
  await assert.rejects(verifySealingKey({ ...testKey, notAfter: "2027-02-30T00:00:00Z" }, roots, now), /valid calendar time/);
  await assert.rejects(verifySealingKey({ ...key, seq: 1 }, roots, now), /both seq and notAfter/);

  // Organization keys may never be verified against agental's built-in root key (SEC-SEAL-3),
  // even via a non-canonical base64url encoding of the same 32-byte key.
  await assert.rejects(verifySealingKey({ ...vectors.keys.orgKey! }), /cannot be signed by agental's root key/);
  const nonCanonicalRoot = "jNdFf3FKdbFQ5J-1e_NE7ZzuaNPRdci-mzlGj384Rmx";
  await assert.rejects(verifySealingKey({ ...vectors.keys.orgKey! }, [nonCanonicalRoot]), /not base64url|not signed/);
  await assert.rejects(verifySealingKey(key, [nonCanonicalRoot]), /not signed/);

  // Null seq/notAfter on a legacy v1 agental key matches Go and Python (v1 message).
  assert.equal(sealingKeyMessage({ ...key, seq: null as never, notAfter: null as never }), sealingKeyMessage(key));
  await verifySealingKey({ ...key, seq: null as never, notAfter: null as never }, roots, now);

  // Low-level seal() rejects test keys for connection-app and sign-in-code.
  await assert.rejects(seal(testKey, { ...secret, purpose: "connection-app" }, roots), /holds only variable and tailscale-oauth/);
  await assert.rejects(seal(testKey, { ...secret, purpose: "sign-in-code" }, roots), /holds only variable and tailscale-oauth/);
});

test("shared v2 sealing key vectors verify and refused v2 keys fail closed", async () => {
  const now = new Date(vectors.v2Now);
  for (const [name, k] of Object.entries(vectors.v2Keys)) {
    await verifySealingKey(k, roots, now);
    assert.ok(k.seq && k.notAfter, name);
  }
  for (const c of vectors.refusedV2Keys) {
    await assert.rejects(verifySealingKey(c.key, roots, now), SealingError, c.why);
  }
});
