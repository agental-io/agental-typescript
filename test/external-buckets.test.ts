import assert from "node:assert/strict";
import test from "node:test";
import { inspect } from "node:util";

import { Agental } from "../src/index.js";

const api = "https://api.test";
const expiresAt = "2026-12-17T17:00:00Z";

function scripted(...responses: Response[]) {
  const sent: { url: string; init: RequestInit }[] = [];
  const client = new Agental({
    apiKey: "ag_manager.api-secret", baseUrl: api, maxRetries: 0,
    fetch: async (url, init) => {
      sent.push({ url: String(url), init: init ?? {} });
      const response = responses.shift();
      assert.ok(response, "unexpected request");
      return response;
    },
  });
  return {
    client, sent,
    complete() { assert.equal(responses.length, 0); },
  };
}

test("external bucket keys support selected or all buckets, rotation and revocation without logging the secret", async () => {
  const key = { id: "bkid", accessKeyId: "access-original", name: "export", access: "read", bucketIds: ["bkt_1"], createdAt: expiresAt, rotatedAt: null };
  const script = scripted(
    Response.json({ ...key, secretAccessKey: "creation-secret" }, { status: 201 }),
    Response.json({ ...key, id: "all-key", bucketIds: null, secretAccessKey: "all-secret" }, { status: 201 }),
    Response.json({ keys: [key] }),
    Response.json({ ...key, accessKeyId: "access-rotated", rotatedAt: expiresAt, secretAccessKey: "rotation-secret" }),
    new Response(null, { status: 204 }),
  );
  const { buckets } = script.client;
  const created = await buckets.createKey({ name: "export", access: "read", bucketIds: ["bkt_1"] });
  assert.equal(created.secretAccessKey, "creation-secret");
  assert.doesNotMatch(JSON.stringify(created), /creation-secret/);
  assert.doesNotMatch(inspect(created, { showHidden: true }), /creation-secret/);
  assert.doesNotMatch(inspect(created, { showHidden: true, getters: true }), /creation-secret/);
  const all = await buckets.createKey({ name: "all", access: "write", bucketIds: null });
  assert.equal(all.key.bucketIds, null);
  assert.deepEqual(await buckets.listKeys(), [key]);
  const rotated = await buckets.rotateKey(created.key.id);
  assert.equal(rotated.key.accessKeyId, "access-rotated");
  assert.equal(rotated.secretAccessKey, "rotation-secret");
  await buckets.revokeKey(created.key.id);
  assert.deepEqual(script.sent.map(({ url, init }) => [url, init.method]), [
    [`${api}/v1/bucket-keys`, "POST"], [`${api}/v1/bucket-keys`, "POST"], [`${api}/v1/bucket-keys`, "GET"],
    [`${api}/v1/bucket-keys/bkid/rotate`, "POST"], [`${api}/v1/bucket-keys/bkid`, "DELETE"],
  ]);
  assert.deepEqual(JSON.parse(String(script.sent[0]?.init.body)), { name: "export", access: "read", bucketIds: ["bkt_1"] });
  assert.deepEqual(JSON.parse(String(script.sent[1]?.init.body)), { name: "all", access: "write", bucketIds: null });
  script.complete();
});
