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
