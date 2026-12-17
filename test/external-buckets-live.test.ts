import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import test from "node:test";

import { Agental, ApiError } from "../src/index.js";

const config = {
  apiUrl: process.env.AGENTAL_E2E_API_URL,
  gateway: process.env.AGENTAL_E2E_BUCKET_GATEWAY,
  apiKey: process.env.AGENTAL_E2E_MANAGER_KEY,
  bucketId: process.env.AGENTAL_E2E_BUCKET_ID,
  python: process.env.AGENTAL_E2E_PYTHON,
};

const pythonReader = `
import base64
import json
import sys
from agental import Agental

inputs = json.load(sys.stdin)
with Agental(inputs["token"], base_url=inputs["apiUrl"], bucket_gateway_origin=inputs["gateway"],
             max_retries=0) as client:
    page = client.guilds.request_files(inputs["guild"], inputs["request"], limit=1)
    remaining = set(inputs["files"])
    for _ in range(len(remaining)):
        if len(page.files) != 1:
            raise RuntimeError("Unexpected Guild file page size")
        file = page.files[0]
        if file.path not in remaining or client.guilds.fetch_file(inputs["guild"], file.id) != base64.b64decode(inputs["files"][file.path]):
            raise RuntimeError("Guild file did not match its fixture")
        remaining.remove(file.path)
        if page.next_cursor is None:
            break
        page = client.guilds.request_files(inputs["guild"], inputs["request"], limit=1, cursor=page.next_cursor)
    if remaining:
        raise RuntimeError("Expected Guild files are missing")
`;

test("staging local Guild delivery from TypeScript to Python and revocation", {
  skip: Object.values(config).some((value) => !value) ? "requires a disposable staging organization and bucket" : false,
}, async () => {
  const { apiUrl, gateway, apiKey, bucketId, python } = config;
  assert.ok(apiUrl && gateway && apiKey && bucketId && python);
  const name = `sdk-e2e-${randomUUID()}`;
  const manager = new Agental({ apiKey, baseUrl: apiUrl, bucketGatewayOrigin: gateway, maxRetries: 0 });
  await manager.guilds.create({ name, roles: [{ name: "writer" }, { name: "reader" }] });
  try {
    await manager.guilds.setBucket(name, { bucketId, prefix: name });
    const writer = await manager.guilds.join(name, { name: "Writer", role: "writer" });
    const reader = await manager.guilds.join(name, { name: "Reader", role: "reader" });
    assert.ok(writer.memberToken && reader.memberToken);
    await manager.guilds.setMemberFileAccess(name, writer.id, "write");
    await manager.guilds.setMemberFileAccess(name, reader.id, "read");
    const author = new Agental({ apiKey: reader.memberToken, baseUrl: apiUrl, bucketGatewayOrigin: gateway });
    const agent = new Agental({ apiKey: writer.memberToken, baseUrl: apiUrl, bucketGatewayOrigin: gateway });
    const request = await author.guilds.post(name, { as: reader.id, text: "Send test results.", request: true, to: [writer.id] });
    const delivery = {
      as: writer.id, retryKey: "test-results", text: "Results.",
      files: [
        { path: "résumé.pdf", contentType: "application/pdf", data: Buffer.from("%PDF-1.4\n%%EOF\n") },
        { path: "samples.csv", contentType: "text/csv", data: Buffer.from("name,value\nexample,42\n") },
      ],
    };
    const answer = await agent.guilds.deliver(name, request.id, delivery);
    assert.equal((await agent.guilds.deliver(name, request.id, delivery)).id, answer.id);
    const run = spawnSync(python, ["-c", pythonReader], {
      input: JSON.stringify({
        apiUrl, gateway, guild: name, token: reader.memberToken, request: request.id,
        files: Object.fromEntries(delivery.files.map((file) => [file.path, file.data.toString("base64")])),
      }),
      env: { ...process.env, AGENTAL_E2E_MANAGER_KEY: undefined },
      encoding: "utf8", timeout: 60_000,
    });
    assert.ifError(run.error);
    assert.equal(run.status, 0, "Python SDK could not read the TypeScript delivery");
    const page = await author.guilds.requestFiles(name, request.id);
    assert.equal(page.files.length, delivery.files.length);
    await manager.guilds.setMemberFileAccess(name, reader.id, "none");
    await assert.rejects(author.guilds.fetchFile(name, page.files[0]!.id), (error: unknown) => {
      assert.ok(error instanceof ApiError);
      return error.code === "guild_file_access_denied";
    });
  } finally {
    await manager.guilds.delete(name);
  }
});
