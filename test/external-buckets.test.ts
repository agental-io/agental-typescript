import assert from "node:assert/strict";
import test from "node:test";
import { inspect } from "node:util";

import { Agental, ApiError, GuildDeliveryError, GuildFileTransferError } from "../src/index.js";

const api = "https://api.test";
const gateway = "https://gateway.test";
const expiresAt = "2026-12-17T17:00:00Z";
const member = "agm_agent";
const requestId = "gms_request";
const guildPath = "/v1/guilds/shop";

function scripted(...responses: Response[]) {
  const sent: { url: string; init: RequestInit }[] = [];
  const client = new Agental({
    apiKey: "agg_member.api-secret", baseUrl: api, bucketGatewayOrigin: gateway, maxRetries: 0,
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

test("joining returns the outside token through an explicit accessor", async () => {
  const script = scripted(Response.json({ id: member, memberToken: "agg_member.api-secret" }, { status: 201 }));
  const joined = await script.client.guilds.join("shop", { name: "Atlas", role: "reviewer" });
  assert.equal(joined.memberToken, "agg_member.api-secret");
  assert.doesNotMatch(JSON.stringify(joined), /agg_member\.api-secret/);
  assert.doesNotMatch(inspect(joined), /agg_member\.api-secret/);
  assert.doesNotMatch(inspect(joined, { showHidden: true, getters: true }), /agg_member\.api-secret/);
  script.complete();
});

test("a local Guild delivery resumes pending uploads and reuses the answer in its original channel", async () => {
  const pdf = new Uint8Array([37, 80, 68, 70]);
  const csv = new Blob(["name,value\nexample,42\n"], { type: "text/csv" });
  const files = [{ path: "résumé.pdf", data: pdf, contentType: "application/pdf" }, { path: "summary.csv", data: csv }];
  const upload = (path: string) => ({ path, token: `file-token-${path === "summary.csv" ? "csv" : "pdf"}`, url: `${gateway}/reports/results/${encodeURIComponent(path)}`, expiresAt });
  const request = { id: requestId, channel: "results" };
  const answer = { id: "gms_answer" };
  const attempt = { transferId: "gtr_1", alreadyDelivered: false };
  const script = scripted(
    Response.json({ ...attempt, completedPaths: [], uploads: files.map(({ path }) => upload(path)) }),
    Response.json({ request, answer: null }),
    new Response(null, { status: 200 }),
    new Response("a response with file-token-csv in it", { status: 503 }),
    Response.json({ ...attempt, completedPaths: [files[0]?.path], uploads: [upload("summary.csv")] }),
    Response.json({ request, answer: null }),
    new Response(null, { status: 200 }),
    Response.json(answer),
    Response.json({ transferId: null, alreadyDelivered: true, completedPaths: files.map(({ path }) => path), uploads: [] }),
    Response.json({ request, answer }),
  );
  const deliver = () => script.client.guilds.deliver("shop", requestId, { as: member, files, text: "Results.", retryKey: "answer-42" });
  await assert.rejects(deliver, (error: unknown) => {
    assert.ok(error instanceof GuildDeliveryError);
    assert.deepEqual(error.uploadedPaths, ["résumé.pdf"]);
    assert.ok(error.cause instanceof GuildFileTransferError);
    assert.equal(error.cause.status, 503);
    assert.doesNotMatch(inspect(error), /file-token-csv/);
    return true;
  });
  assert.equal((await deliver()).id, "gms_answer");
  assert.equal((await deliver()).id, "gms_answer");
  const added = `${api}${guildPath}/requests/${requestId}`;
  const csvUrl = upload("summary.csv").url;
  assert.deepEqual(script.sent.map(({ url, init }) => [url, init.method]), [
    [`${added}/file-uploads`, "POST"], [added, "GET"], [upload("résumé.pdf").url, "PUT"], [csvUrl, "PUT"],
    [`${added}/file-uploads`, "POST"], [added, "GET"], [csvUrl, "PUT"], [`${api}${guildPath}/channels/results/messages`, "POST"],
    [`${added}/file-uploads`, "POST"], [added, "GET"],
  ]);
  const references = files.map(({ path }) => ({ path }));
  assert.deepEqual(JSON.parse(String(script.sent[0]?.init.body)), { as: member, retryKey: "answer-42", files: references });
  assert.deepEqual(JSON.parse(String(script.sent[7]?.init.body)), {
    as: member, answers: requestId, text: "Results.", files: references, retryKey: "answer-42", transferId: "gtr_1",
  });
  assert.equal(script.sent[2]?.init.body, pdf);
  assert.equal(script.sent[3]?.init.body, csv);
  for (const index of [2, 3, 6]) {
    const init = script.sent[index]?.init;
    assert.equal(new Headers(init?.headers).get("Authorization"), `Bearer file-token-${index === 2 ? "pdf" : "csv"}`);
    assert.equal(init?.credentials, "omit");
    assert.equal(init?.redirect, "manual");
  }
  script.complete();
});

test("a conflicting Guild upload gives new-path guidance and leaves the answer open", async () => {
  const script = scripted(
    Response.json({
      transferId: "attempt", alreadyDelivered: false, completedPaths: [],
      uploads: [{ path: "report.csv", url: `${gateway}/reports/results/report.csv`, token: "data-grant" }],
    }),
    Response.json({ request: { id: requestId, channel: "results" }, answer: null }),
    new Response("data-grant", { status: 412 }),
  );
  await assert.rejects(() => script.client.guilds.deliver("shop", requestId, {
    as: member, files: [{ path: "report.csv", data: new Uint8Array([42]) }], text: "Results.", retryKey: "answer-42",
  }), (error: unknown) => {
    assert.ok(error instanceof GuildDeliveryError);
    assert.deepEqual(error.uploadedPaths, []);
    assert.ok(error.cause instanceof GuildFileTransferError);
    assert.equal(error.cause.status, 412);
    assert.match(error.message, /unused paths for all files and a new retry key/);
    assert.doesNotMatch(inspect(error), /data-grant/);
    return true;
  });
  assert.deepEqual(script.sent.map(({ init }) => init.method), ["POST", "GET", "PUT"]);
  script.complete();
});

test("Guild members manage access and resolve current file references for each private read", async () => {
  const reference = { id: "gfl_0000000000000001", path: "summary.csv" };
  const grant = { url: `${gateway}/reports/results/summary.csv`, token: "download-token", expiresAt };
  const access = { access: "none", binding: { bucketId: "bkt_1", prefix: "results" }, bindingRevision: 7 };
  const script = scripted(
    Response.json({ binding: { bucketId: "bkt_1", prefix: "results", region: "eu" }, templates: [] }),
    Response.json(access),
    Response.json({ ...access, access: "read" }),
    Response.json({ files: [reference], nextCursor: "continue", sandboxBucket: null }),
    Response.json({ files: [], nextCursor: null, sandboxBucket: null }),
    Response.json(grant),
    new Response("value", { status: 206 }),
    Response.json(grant),
    new Response(null, { status: 307, headers: { Location: "https://elsewhere.test" } }),
    Response.json(access),
    Response.json({ error: { code: "guild_file_access_denied", message: "Access has ended." } }, { status: 403 }),
  );
  const { guilds } = script.client;
  await guilds.setBucket("shop", { bucketId: "bkt_1", prefix: "results" });
  assert.deepEqual(await guilds.memberFileAccess("shop", member), access);
  assert.equal((await guilds.setMemberFileAccess("shop", member, "read", { expectedBindingRevision: 7 })).access, "read");
  assert.deepEqual(JSON.parse(String(script.sent[2]?.init.body)), { access: "read", expectedBindingRevision: 7 });
  const page = await guilds.requestFiles("shop", requestId, { as: member });
  await guilds.files("shop", { cursor: page.nextCursor ?? undefined, as: member });
  const file = await guilds.fetchFile("shop", page.files[0]!.id, { as: member, range: "bytes=0-4" });
  assert.equal(await file.text(), "value");
  assert.equal(new Headers(script.sent[6]?.init.headers).get("Range"), "bytes=0-4");
  assert.equal(new Headers(script.sent[6]?.init.headers).get("Authorization"), "Bearer download-token");
  assert.equal(script.sent[4]?.url, `${api}${guildPath}/files?as=${member}&cursor=continue`);
  await assert.rejects(guilds.fetchFile("shop", reference.id, { method: "HEAD" }), GuildFileTransferError);
  assert.equal(script.sent[8]?.init.redirect, "manual");
  await guilds.setMemberFileAccess("shop", member, "none");
  await assert.rejects(guilds.fetchFile("shop", reference.id, { as: member }), (error: unknown) => {
    assert.ok(error instanceof ApiError);
    return error.code === "guild_file_access_denied";
  });
  script.complete();
});

test("a Guild file grant cannot send a bearer credential to a different origin", async () => {
  const script = scripted(Response.json({ url: "https://elsewhere.test/object", token: "download-token", expiresAt }));
  await assert.rejects(script.client.guilds.fetchFile("shop", "gfl_0000000000000001"), GuildFileTransferError);
  assert.equal(script.sent.length, 1);
  script.complete();
});
