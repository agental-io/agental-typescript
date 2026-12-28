import assert from "node:assert/strict";
import { createHmac, createPrivateKey, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { inspect } from "node:util";

import {
  AccountSecrets,
  Agental,
  SandboxSelf,
  AgentalError,
  AgentSilentError,
  ApiError,
  ConnectionError,
  ProxyError,
  verifyWebhook,
  type ApiKey,
  type ApiKeyUsage,
  type Billing,
  type LimitsNow,
  type BurstQuote,
  type EgressAccount,
  type EmailMessageSummary,
  type HiddenVariable,
  type ImageSecurity,
  type SoftwareUpdates,
  type Job,
  type JobRun,
  type MetricsAtMoment,
  type MetricsReading,
  type RunningOverTime,
  type SandboxAutoStop,
  type SandboxInfo,
  type SandboxMetrics,
  type SandboxNetworkDetail,
  type Server,
  type SnapshotKept,
  type DataRetention,
  type Telemetry,
  type TelemetryTest,
  type Webhook,
  Tailscale,
  Subscriptions,
  Template,
  Connections,
  type Connection,
} from "../src/index.js";
import { connectionAppValue } from "../src/connections.js";
import { VERSION } from "../src/version.js";

interface Sent {
  method: string;
  path: string;
  headers: Headers;
  body: unknown;
}

function sandbox(changes: Partial<SandboxInfo> = {}): SandboxInfo {
  return {
    id: "sbx_0123456789abcdef",
    name: "agent-1",
    region: "main",
    size: "small",
    pendingSize: null,
    status: "running",
    hostId: null,
    activity: null,
    egressAddress: null,
    server: null,
    image: null,
    vmIsolation: true,
    resources: { vcpu: 1, memoryMb: 2048, diskGb: 10 },
    error: null,
    bucketsUnwritten: null,
    waiting: null,
    createdAt: "2026-10-13T00:00:00.000Z",
    updatedAt: "2026-10-13T00:00:00.000Z",
    stoppedAt: null,
    ttlSeconds: null,
    onTimeout: "delete",
    spot: null,
    autoStopAt: null,
    subdomain: null,
    shared: false,
    templateId: "tpl_0000000000000001",
    organizationId: "org_local",
    createdBy: null,
    archived: false,
    archivedAt: null,
    migratedAt: null,
    memoryKept: false,
    memoryLost: null,
    lost: null,
    network: { outbound: "open", allow: [] },
    tags: [],
    metadata: {},
    ownTags: [],
    ownMetadata: {},
    ...changes,
  };
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function refusal(status: number, code: string): Response {
  return json(status, { error: { code, message: `${code} it is` } });
}

/** A client whose requests are answered in turn by what is given, and are kept to be looked at. */
function scripted(...answers: Array<Response | Error>): { agental: Agental; sent: Sent[] } {
  const sent: Sent[] = [];
  const agental = new Agental({
    apiKey: "key_test",
    baseUrl: "https://api.test/",
    retryDelayMs: 0,
    pollIntervalMs: 0,
    fetch: async (input, init) => {
      const url = new URL(String(input));
      sent.push({
        method: init?.method ?? "GET",
        path: `${url.pathname}${url.search}`,
        headers: new Headers(init?.headers),
        body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
      });
      const answer = answers.shift();
      if (!answer) {
        throw new Error(`nothing was scripted for request ${sent.length}`);
      }
      if (answer instanceof Error) {
        throw answer;
      }
      return answer;
    },
  });
  return { agental, sent };
}

test("software updates read the policy and the active version of one sandbox without starting it", async () => {
  const policy: SoftwareUpdates = {
    enabled: true, canManage: false, current: null, target: "base-2026.12.22", status: "current",
    policy: { mode: "scheduled", window: { day: "monday", hour: 3, hours: 2, timeZone: "Europe/Sofia" } },
    pending: null, reason: null, scheduledAt: null, retiredAt: null, changes: [], fixed: null, canRestart: false, canQueue: false,
  };
  const paused: SoftwareUpdates = {
    ...policy, current: "base-2026.12.19", status: "paused", pending: "base-2026.12.22",
    changes: [{ package: "demo", from: "1.0", to: "1.1" }], fixed: 1,
  };
  const { agental, sent } = scripted(json(200, policy), json(200, sandbox()), json(200, paused));
  assert.deepEqual(await agental.images.updates(), policy);
  assert.deepEqual(await (await agental.sandboxes.get("lab")).softwareUpdates(), paused);
  assert.deepEqual(sent.map((one) => `${one.method} ${one.path}`), [
    "GET /v1/software-updates", "GET /v1/sandboxes/lab", "GET /v1/sandboxes/sbx_0123456789abcdef/software-updates",
  ]);
});

test("software updates are off when the server omits the policy field", async () => {
  const { agental } = scripted(json(200, {}), json(200, { softwareUpdates: true }));
  assert.equal((await agental.policy()).softwareUpdates, false);
  assert.equal((await agental.policy()).softwareUpdates, true);
});

test("image security distinguishes the default image from the one a sandbox uses", async () => {
  const current: ImageSecurity = {
    enabled: true, canManage: false, image: "base-2026.12.20", currentImage: "base-2026.12.20", status: "unavailable", report: null,
    policy: { mode: "review", blockAt: "critical", reviewedImage: "base-2026.12.19" }, blockedReason: "scan_required",
  };
  const older: ImageSecurity = {
    ...current, image: "base-2026.12.19", status: "stale",
    report: {
      schemaVersion: 1, image: "base-2026.12.19", softwareSha256: "1".repeat(64), manifestSha256: "2".repeat(64), sbomSha256: "3".repeat(64),
      scannedAt: "2026-12-19T13:00:00Z", dbUpdatedAt: "2026-12-19T12:00:00Z", packages: 12,
      findings: [{ id: "GHSA-test", package: "demo", version: "1.0", fixedIn: "1.1", severity: "high" }],
    },
  };
  const { agental, sent } = scripted(json(200, current), json(200, sandbox()), json(200, older));
  assert.deepEqual(await agental.images.security(), current);
  assert.deepEqual(await (await agental.sandboxes.get("lab")).imageSecurity(), older);
  assert.deepEqual(sent.map((one) => `${one.method} ${one.path}`), [
    "GET /v1/image-security", "GET /v1/sandboxes/lab", "GET /v1/sandboxes/sbx_0123456789abcdef/image-security",
  ]);
});

test("image security is off for servers that predate the policy field", async () => {
  const { agental } = scripted(json(200, {}), json(200, { imageSecurity: true }));
  assert.equal((await agental.policy()).imageSecurity, false);
  assert.equal((await agental.policy()).imageSecurity, true);
});

test("a sandbox and a template are taken by their name as by their id, and the API reads either (#3076, #3111)", async () => {
  const { agental, sent } = scripted(json(200, sandbox({ name: "v1" })), json(200, template({ name: "rl-image" })), json(201, sandbox()));
  const found = await agental.sandboxes.get("v1");
  // What it does next goes to its id, as the API answered it.
  assert.equal(found.id, "sbx_0123456789abcdef");
  assert.equal((await agental.templates.get("rl-image")).name, "rl-image");
  await agental.sandboxes.create({ template: "rl-image" });
  assert.deepEqual(sent.map((one) => `${one.method} ${one.path}`), ["GET /v1/sandboxes/v1", "GET /v1/templates/rl-image", "POST /v1/sandboxes"]);
  assert.equal((sent[2]?.body as { templateId?: string }).templateId, "rl-image");
});

test("a create sends a key and a name of its own, and the key of whoever calls it", async () => {
  const { agental, sent } = scripted(json(201, sandbox()), json(201, sandbox()));
  const made = await agental.sandboxes.create({ size: "medium" });
  assert.equal(made.id, "sbx_0123456789abcdef");
  assert.equal(made.status, "running");
  assert.equal(sent[0]?.method, "POST");
  assert.equal(sent[0]?.path, "/v1/sandboxes");
  assert.equal(sent[0]?.headers.get("authorization"), "Bearer key_test");
  assert.match(sent[0]?.headers.get("idempotency-key") ?? "", /^sdk-[0-9a-f]{12}$/);
  const body = sent[0]?.body as { name: string; size: string };
  assert.match(body.name, /^sbx-[0-9a-f]{12}$/);
  assert.equal(body.size, "medium");

  await agental.sandboxes.create({ name: "mine", idempotencyKey: "task-0001" });
  assert.equal(sent[1]?.headers.get("idempotency-key"), "task-0001");
  assert.deepEqual(sent[1]?.body, { name: "mine" });
});

test("every request says which SDK sent it, at the version package.json has", async () => {
  const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
  assert.equal(VERSION, version);
  const { agental, sent } = scripted(json(200, { sandboxes: [] }), json(201, sandbox()));
  await agental.sandboxes.list();
  await agental.sandboxes.create({ size: "small" });
  assert.deepEqual(
    sent.map((request) => request.headers.get("user-agent")),
    [`agental-typescript/${version}`, `agental-typescript/${version}`],
  );
});

test("in a browser no User-Agent is set: the browser sends its own", async () => {
  const global = globalThis as { window?: unknown };
  global.window = {};
  try {
    const { agental, sent } = scripted(json(200, { sandboxes: [] }));
    await agental.sandboxes.list();
    assert.equal(sent[0]?.headers.get("user-agent"), null);
  } finally {
    delete global.window;
  }
});

/** What a sandbox on an allowlist template that lets out to 203.0.113.7 is held to, with these addresses of its own. */
function detail(own: string[]): SandboxNetworkDetail {
  return {
    outbound: "allowlist",
    allow: ["203.0.113.7", ...own],
    template: { templateId: "tpl_0000000000000002", name: "coding-agent", outbound: "allowlist", allow: ["203.0.113.7"] },
    own: { allow: own },
  };
}

test("a sandbox is made with addresses of its own, and what it may reach is read and its own addresses replaced by calls of their own", async () => {
  const { agental, sent } = scripted(
    json(201, sandbox({ templateId: "tpl_0000000000000002", network: { outbound: "allowlist", allow: ["203.0.113.7", "192.0.2.99"] } })),
    json(200, detail(["192.0.2.99"])),
    refusal(409, "sandbox_moving"),
    json(200, detail(["198.51.100.0/24"])),
    json(200, detail([])),
    refusal(400, "rule_on_template"),
    refusal(501, "network_policy_unavailable"),
  );
  // Only its own addresses are sent with a create: the rule is its template's.
  const made = await agental.sandboxes.create({ name: "held", template: "tpl_0000000000000002", network: { allow: ["192.0.2.99"] } });
  assert.deepEqual(sent[0]?.body, { name: "held", templateId: "tpl_0000000000000002", network: { allow: ["192.0.2.99"] } });
  assert.deepEqual(made.info.network, { outbound: "allowlist", allow: ["203.0.113.7", "192.0.2.99"] });

  // What it is held to, and what that comes from.
  assert.deepEqual(await made.network(), detail(["192.0.2.99"]));
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["GET", "/v1/sandboxes/sbx_0123456789abcdef/network", undefined]);

  // Its own addresses are sent, in place of the ones it had. A sandbox that is being moved to another server cannot be
  // told them, and they are sent again once it has been: sending them twice does what sending them once does.
  assert.deepEqual((await made.setNetwork({ allow: ["198.51.100.0/24"] })).own, { allow: ["198.51.100.0/24"] });
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["PUT", "/v1/sandboxes/sbx_0123456789abcdef/network", { allow: ["198.51.100.0/24"] }]);
  assert.deepEqual([sent[3]?.method, sent[3]?.body], ["PUT", { allow: ["198.51.100.0/24"] }]);
  // What the sandbox says of itself follows, without another read: the rule it is held to, not what it comes from.
  assert.deepEqual(made.info.network, { outbound: "allowlist", allow: ["203.0.113.7", "198.51.100.0/24"] });

  // An empty list takes them all away, and the template's rule is left.
  assert.deepEqual((await made.setNetwork({ allow: [] })).allow, ["203.0.113.7"]);
  assert.deepEqual(sent[4]?.body, { allow: [] });

  // A rule sent for a sandbox, by code that does not have the types, is refused by the API with where rules are set now.
  await assert.rejects(made.setNetwork({ outbound: "blocked", allow: [] } as { allow: string[] }), (error: unknown) => error instanceof ApiError && error.status === 400 && error.code === "rule_on_template");
  assert.deepEqual(sent[5]?.body, { outbound: "blocked", allow: [] });
  // Where sandboxes are not held to rules the API says so, and what the sandbox says is left as it was.
  await assert.rejects(made.setNetwork({ allow: ["192.0.2.99"] }), (error: unknown) => error instanceof ApiError && error.status === 501 && error.code === "network_policy_unavailable");
  assert.deepEqual(made.info.network, { outbound: "allowlist", allow: ["203.0.113.7"] });
  assert.equal(sent.length, 7);
});

test("a create that is accepted, cut by a proxy or uncertain is sent again with the same key until the sandbox runs", async () => {
  const { agental, sent } = scripted(
    json(202, { sandbox: sandbox({ status: "creating" }), operation: {} }),
    new Response("<html>gateway timeout</html>", { status: 504 }),
    new TypeError("fetch failed"),
    refusal(503, "uncertain_operation"),
    json(200, sandbox()),
  );
  const made = await agental.sandboxes.create({ name: "agent-1" });
  assert.equal(made.status, "running");
  assert.equal(sent.length, 5);
  assert.equal(new Set(sent.map((request) => request.headers.get("idempotency-key"))).size, 1);
  assert.equal(new Set(sent.map((request) => JSON.stringify(request.body))).size, 1);
});

test("a create waiting for room is sent again with the same key until it runs; waitForRoom false is sent as asked", async () => {
  const waiting = { region: "eu", askedAt: "2026-12-13T12:00:00.000Z", until: "2026-12-13T12:02:30.000Z" };
  const { agental, sent } = scripted(
    json(202, { sandbox: sandbox({ status: "creating" }), operation: {}, waiting }),
    json(202, { sandbox: sandbox({ status: "creating" }), operation: {}, waiting }),
    json(201, sandbox()),
  );
  const made = await agental.sandboxes.create({ name: "agent-1", region: "eu" });
  assert.equal(made.status, "running");
  assert.equal(sent.length, 3);
  assert.equal(new Set(sent.map((request) => request.headers.get("idempotency-key"))).size, 1);
  assert.equal((sent[0]?.body as Record<string, unknown>)["waitForRoom"], undefined);

  const refused = scripted(refusal(409, "capacity_exceeded"));
  await assert.rejects(refused.agental.sandboxes.create({ name: "agent-2", waitForRoom: false }), (error: unknown) => error instanceof ApiError && error.code === "capacity_exceeded");
  assert.equal((refused.sent[0]?.body as Record<string, unknown>)["waitForRoom"], false);
  assert.equal(refused.sent.length, 1);
});

test("a create that fails for good is thrown with the API's code, and is not sent again", async () => {
  const { agental, sent } = scripted(refusal(409, "name_taken"));
  await assert.rejects(agental.sandboxes.create({ name: "agent-1" }), (error: unknown) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.status, 409);
    assert.equal(error.code, "name_taken");
    assert.equal(error.message, "name_taken it is");
    return true;
  });
  assert.equal(sent.length, 1);
});

test("a command is a list as given, or a line of shell, and is never sent twice", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, { exitCode: 0, stdout: "a\n", stderr: "", truncated: false }),
    json(200, { exitCode: 3, stdout: "", stderr: "no\n", truncated: false }),
    refusal(503, "sandbox_moved"),
    new Response("bad gateway", { status: 502 }),
    new TypeError("fetch failed"),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal((await box.exec(["echo", "a b"])).stdout, "a\n");
  assert.deepEqual(sent[1]?.body, { command: ["echo", "a b"] });
  // One that fails is an answer, not an error.
  assert.equal((await box.exec("cd app && npm test", { timeoutMs: 5000 })).exitCode, 3);
  assert.deepEqual(sent[2]?.body, { command: ["sh", "-c", "cd app && npm test"], timeoutMs: 5000 });

  await assert.rejects(box.exec("make"), (error: unknown) => error instanceof ApiError && error.code === "sandbox_moved");
  await assert.rejects(box.exec("make"), (error: unknown) => error instanceof ProxyError && error.status === 502);
  await assert.rejects(box.exec("make"), ConnectionError);
  assert.equal(sent.length, 6);
});

test("a stop sends no body, and keepMemory, pause()'s earlier spelling, is refused before anything is sent", async () => {
  const { agental, sent } = scripted(json(200, sandbox()), json(200, sandbox({ status: "stopped", memoryKept: false })));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  await box.stop();
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/sandboxes/sbx_0123456789abcdef/stop", undefined]);
  assert.equal(box.info.memoryKept, false);
  await assert.rejects(box.stop({ keepMemory: true } as never), /pause\(\) keeps the sandbox's memory/);
  assert.equal(sent.length, 2, "a plain stop would have lost the memory the caller meant to keep");
});

test("a start sends no body, and withoutMemory when it is asked for, and the sandbox says its memory was let go", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox({ status: "stopped", memoryKept: true })),
    json(200, sandbox({ memoryKept: false, memoryLost: "Its memory was let go when it was started without it." })),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  await box.start({ withoutMemory: true });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/sandboxes/sbx_0123456789abcdef/start", { withoutMemory: true }]);
  assert.match(String(box.info.memoryLost), /let go/);
});

test("a resize sends the size, and restart only when it is asked for, and the sandbox says the size that waits", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, sandbox({ pendingSize: "medium" })),
    json(200, sandbox({ size: "medium" })),
    refusal(409, "size_smaller"),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal(box.pendingSize, null);
  await box.resize("medium");
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/sandboxes/sbx_0123456789abcdef/resize", { size: "medium" }]);
  assert.deepEqual([box.size, box.pendingSize], ["small", "medium"]);
  await box.resize("medium", { restart: true });
  assert.deepEqual(sent[2]?.body, { size: "medium", restart: true });
  assert.deepEqual([box.size, box.pendingSize], ["medium", null]);
  await assert.rejects(box.resize("tiny"), (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "size_smaller");
  assert.equal(box.size, "medium");
});

test("a resize that restarts is sent once, with its burst cap, and throws when the sandbox is not running again", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox()),
    refusal(500, "host_error"),
    json(200, sandbox({ size: "medium" }), { "agental-burst-fee": "1200" }),
    json(200, sandbox({ size: "large", status: "stopped", error: "the box had no room" })),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  await assert.rejects(box.resize("medium", { restart: true }), (error: unknown) => error instanceof ApiError && error.code === "host_error");
  assert.equal(sent.length, 2);
  await box.resize("medium", { restart: true, maxBurstFeeMicros: 5000 });
  assert.equal(sent[2]?.headers.get("agental-max-burst-fee"), "5000");
  assert.deepEqual([box.size, box.burstFeeMicros], ["medium", 1200]);
  await assert.rejects(box.resize("large", { restart: true }), (error: unknown) => error instanceof AgentalError && /is stopped, not running again\. the box had no room/.test(error.message));
  assert.equal(box.status, "stopped");
});

test("a stop answered 202, sent while a pause still writes the memory, reads the sandbox until it has stopped", async () => {
  const op = { id: "op_1", type: "stop", status: "pending", sandboxId: "sbx_0123456789abcdef", error: null, createdAt: "2026-10-13T00:00:00.000Z", updatedAt: "2026-10-13T00:00:00.000Z" };
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(202, sandbox(), { "operation-id": "op_1" }),
    json(200, { operation: op, sandbox: sandbox() }),
    json(200, sandbox({ status: "stopped", memoryKept: true })),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  await box.stop();
  assert.equal(box.info.status, "stopped");
  assert.equal(box.info.memoryKept, true);
  assert.deepEqual(sent.map((one) => [one.method, one.path]), [
    ["GET", "/v1/sandboxes/sbx_0123456789abcdef"],
    ["POST", "/v1/sandboxes/sbx_0123456789abcdef/stop"],
    ["GET", "/v1/operations/op_1"],
    ["GET", "/v1/sandboxes/sbx_0123456789abcdef"],
  ]);
});

test("pause and resume call their own routes, and a pause answered 202 reads the sandbox until it is paused", async () => {
  const op = { id: "op_2", type: "stop", status: "pending", sandboxId: "sbx_0123456789abcdef", error: null, createdAt: "2026-12-03T00:00:00.000Z", updatedAt: "2026-12-03T00:00:00.000Z" };
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(202, sandbox(), { "operation-id": "op_2" }),
    json(200, { operation: op, sandbox: sandbox() }),
    json(200, sandbox({ status: "paused", memoryKept: true })),
    json(200, sandbox({ memoryKept: false, memoryLost: null }), { "agental-burst-fee": "0" }),
    refusal(409, "not_paused"),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  await box.pause();
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/sandboxes/sbx_0123456789abcdef/pause", undefined]);
  assert.deepEqual([box.info.status, box.info.memoryKept], ["paused", true]);

  await box.resume({ maxBurstFeeMicros: 5000 });
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["POST", "/v1/sandboxes/sbx_0123456789abcdef/resume", undefined]);
  assert.equal(sent[4]?.headers.get("agental-max-burst-fee"), "5000");
  assert.equal(box.status, "running");

  await assert.rejects(box.resume(), (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "not_paused");
});

test("a pause refused as of a disk-only sandbox, whose memory could not be kept, answers the sandbox and why", async () => {
  const { agental } = scripted(
    json(200, sandbox()),
    refusal(409, "invalid_state"),
    json(200, sandbox({ status: "stopped", memoryKept: false, memoryLost: "Its memory could not be kept." })),
    refusal(409, "invalid_state"),
    json(200, sandbox({ status: "stopped", memoryKept: false, memoryLost: null })),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  await box.pause();
  assert.match(String(box.info.memoryLost), /could not be kept/);
  // One that was stopped with its disk only all along, by someone else, is the refusal it was.
  await assert.rejects(box.pause(), (error: unknown) => error instanceof ApiError && error.code === "invalid_state");
});

test("a request the API turned away as it restarted is sent again, a command too, as nothing was done with it", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox()),
    refusal(503, "restarting"),
    json(200, { exitCode: 0, stdout: "built\n", stderr: "", truncated: false }),
    refusal(503, "restarting"),
    refusal(503, "restarting"),
    refusal(503, "restarting"),
    refusal(503, "restarting"),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal((await box.exec("make")).stdout, "built\n");
  assert.equal(sent.length, 3);
  assert.deepEqual(sent[2]?.body, sent[1]?.body);
  // It is sent again as often as any other, and no more.
  await assert.rejects(box.exec("make"), (error: unknown) => error instanceof ApiError && error.code === "restarting");
  assert.equal(sent.length, 7);
});

test("a large body the API had no place for is sent again, a conditional write too, as none of it was read", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox()),
    refusal(429, "too_many_uploads"),
    refusal(503, "uploads_busy"),
    json(200, { path: "a.txt", bytes: 2 }),
    refusal(429, "too_many_uploads"),
    refusal(429, "too_many_uploads"),
    refusal(429, "too_many_uploads"),
    refusal(429, "too_many_uploads"),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.deepEqual(await box.files.write("a.txt", "hi", { ifModifiedAt: "2026-11-30T00:00:00Z" }), { path: "a.txt", bytes: 2 });
  assert.equal(sent.length, 4);
  assert.deepEqual(sent[3]?.body, sent[1]?.body);
  // It is sent again as often as any other, and no more.
  await assert.rejects(box.files.write("a.txt", "hi"), (error: unknown) => error instanceof ApiError && error.code === "too_many_uploads");
  assert.equal(sent.length, 8);
});

test("a large body the API had no place for waits the seconds it asks for", async () => {
  const waits: number[] = [];
  const realSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = ((handler: () => void, ms?: number) => {
    waits.push(ms ?? 0);
    return realSetTimeout(handler, 0);
  }) as typeof setTimeout;
  try {
    const { agental } = scripted(json(200, sandbox()), json(429, { error: { code: "too_many_uploads", message: "wait", retryAfterSeconds: 5 } }), json(200, { path: "a.txt", bytes: 2 }));
    const box = await agental.sandboxes.get("sbx_0123456789abcdef");
    await box.files.write("a.txt", "hi");
  } finally {
    globalThis.setTimeout = realSetTimeout;
  }
  assert.ok(waits.includes(5000), `the write should wait 5000 ms before it is sent again, not ${waits.join(", ")}`);
});

test("a read is sent again after a move, a proxy or a lost connection, and a file write waits a move out", async () => {
  const { agental, sent } = scripted(
    refusal(503, "sandbox_moved"),
    new Response("bad gateway", { status: 502 }),
    new TypeError("fetch failed"),
    json(200, sandbox()),
    refusal(409, "sandbox_moving"),
    refusal(409, "sandbox_moving"),
    json(200, { path: "a.txt", bytes: 2 }),
    json(200, { path: "a.txt", encoding: "text", text: "hi" }),
    json(200, { path: "a.bin", bytes: 3 }),
    json(200, { path: "a.bin", encoding: "base64", base64: "AP8Q" }),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal(sent.length, 4);

  assert.deepEqual(await box.files.write("a.txt", "hi"), { path: "a.txt", bytes: 2 });
  assert.equal(sent.length, 7);
  assert.deepEqual(sent[6]?.body, { path: "a.txt", text: "hi" });
  assert.equal(await box.files.read("a.txt"), "hi");
  assert.equal(sent[7]?.path, "/v1/sandboxes/sbx_0123456789abcdef/files?path=a.txt");

  await box.files.write("a.bin", Uint8Array.of(0, 255, 16));
  assert.deepEqual(sent[8]?.body, { path: "a.bin", base64: "AP8Q" });
  assert.deepEqual([...(await box.files.readBytes("a.bin"))], [0, 255, 16]);
  assert.equal(sent[9]?.path, "/v1/sandboxes/sbx_0123456789abcdef/files?path=a.bin&encoding=base64");
});

test("what is not the API's error is not retried when it is the caller's doing", async () => {
  const { agental, sent } = scripted(new Response("<html>not found</html>", { status: 404 }), refusal(404, "not_found"), refusal(500, "host_error"), refusal(500, "host_error"));
  await assert.rejects(agental.sandboxes.list(), (error: unknown) => error instanceof ProxyError && /baseUrl/.test(error.message));
  await assert.rejects(agental.sandboxes.get("sbx_gone"), (error: unknown) => error instanceof ApiError && error.code === "not_found");
  assert.equal(sent.length, 2);
  // A failing host is tried once more, and no more than that.
  await assert.rejects(agental.sizes(), (error: unknown) => error instanceof ApiError && error.code === "host_error");
  assert.equal(sent.length, 4);
});

test("a delete says which sandbox it means", async () => {
  const { agental, sent } = scripted(json(200, sandbox()), new Response(null, { status: 204 }));
  await (await agental.sandboxes.get("sbx_0123456789abcdef")).delete();
  assert.equal(sent[1]?.method, "DELETE");
  assert.equal(sent[1]?.headers.get("x-agental-confirm-delete"), "sbx_0123456789abcdef");
  assert.equal(sent[1]?.path, "/v1/sandboxes/sbx_0123456789abcdef");
});

test("a delete of a sandbox that jobs run in pauses them only when asked", async () => {
  const { agental, sent } = scripted(json(200, sandbox()), refusal(409, "in_use_by_jobs"), new Response(null, { status: 204 }));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  await assert.rejects(box.delete(), (error: unknown) => error instanceof ApiError && error.code === "in_use_by_jobs");
  await box.delete({ pauseJobs: true });
  assert.equal(sent[2]?.method, "DELETE");
  assert.equal(sent[2]?.path, "/v1/sandboxes/sbx_0123456789abcdef?pauseJobs=true");
  assert.equal(sent[2]?.headers.get("x-agental-confirm-delete"), "sbx_0123456789abcdef");
});

test("a start waits for a sandbox that is brought back, and says why one was not", async () => {
  const stopped = sandbox({ status: "stopped", archived: true });
  const { agental, sent } = scripted(
    json(200, stopped),
    json(202, sandbox({ status: "restoring", archived: true })),
    json(200, sandbox({ status: "restoring", archived: true })),
    json(200, sandbox()),
    json(202, sandbox({ status: "restoring" })),
    json(200, sandbox({ status: "stopped", error: "the disk could not be read back" })),
    json(202, sandbox({ status: "restoring" })),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal((await box.start()).status, "running");
  assert.equal(sent.length, 4);
  await assert.rejects(box.start(), (error: unknown) => error instanceof AgentalError && /stopped, not running: the disk could not be read back/.test(error.message));
  assert.equal((await box.start({ wait: false })).status, "restoring");
});

test("an archive is waited for, and one that fails says what its operation says", async () => {
  const { agental } = scripted(
    json(200, sandbox({ status: "stopped" })),
    json(202, sandbox({ status: "stopped" }), { "operation-id": "op_1" }),
    json(200, { operation: { status: "pending", error: null }, sandbox: null }),
    json(200, sandbox({ status: "stopped", archived: true })),
    json(202, sandbox({ status: "stopped" }), { "operation-id": "op_2" }),
    json(200, { operation: { status: "failed", error: "the bucket did not answer" }, sandbox: null }),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal((await box.archive()).info.archived, true);
  box.info = sandbox({ status: "stopped" });
  await assert.rejects(box.archive(), /was not archived: the bucket did not answer/);
});

function stream(...chunks: string[]): Response {
  const encoder = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
  return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
}

test("a streamed command gives its output as it arrives, however the events are cut", async () => {
  const { agental } = scripted(
    json(200, sandbox()),
    stream('event: stdout\ndata: {"data":"one\\n"}\n\nevent: std', 'err\r\ndata: {"data":"two"}\r\n\r\nevent: exit\ndata: {"exitCode":7}\n\n'),
    stream('event: stdout\ndata: {"data":"one"}\n\nevent: error\ndata: the sandbox was moved\n\n'),
    stream('event: stdout\ndata: {"data":"one"}\n\n'),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const seen = [];
  for await (const event of box.execStream(["sh", "-c", "echo one; echo two >&2; exit 7"])) {
    seen.push(event);
  }
  assert.deepEqual(seen, [
    { type: "stdout", data: "one\n" },
    { type: "stderr", data: "two" },
    { type: "exit", exitCode: 7 },
  ]);
  const drain = async (): Promise<void> => {
    for await (const event of box.execStream("make")) {
      void event;
    }
  };
  await assert.rejects(drain(), /cut off: the sandbox was moved/);
  await assert.rejects(drain(), ConnectionError);
});

test("a fork, a snapshot and a port ask for what the API needs of them", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(201, sandbox({ id: "sbx_fork000000000000", name: "second-try" })),
    json(201, { id: "snap_1", sandboxId: "sbx_0123456789abcdef", name: "before", createdAt: "", browsable: false, size: "small", sandboxDeleted: false }),
    json(200, { sandbox: sandbox({ updatedAt: "later" }), snapshot: { id: "snap_1" }, discarded: ["snap_2"] }),
    json(201, { id: "rt_1", port: 8080, url: "https://abc.agental.site" }),
    json(201, sandbox({ id: "sbx_fromsnap00000000" })),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const fork = await box.fork({ name: "second-try" });
  assert.equal(fork.id, "sbx_fork000000000000");
  assert.equal(sent[1]?.path, "/v1/sandboxes/sbx_0123456789abcdef/fork");
  assert.ok(sent[1]?.headers.get("idempotency-key"));
  assert.deepEqual(sent[1]?.body, { name: "second-try" });

  // memory is sent only when asked for.
  const { agental: withMemory, sent: sentMemory } = scripted(json(200, sandbox()), json(201, sandbox({ id: "sbx_fork000000000001", name: "going-on" })));
  const running = await withMemory.sandboxes.get("sbx_0123456789abcdef");
  assert.equal((await running.fork({ name: "going-on", memory: true })).id, "sbx_fork000000000001");
  assert.deepEqual(sentMemory[1]?.body, { name: "going-on", memory: true });

  assert.equal((await box.snapshot("before")).id, "snap_1");
  assert.deepEqual(sent[2]?.body, { name: "before" });
  assert.deepEqual((await box.restore("snap_1")).discarded, ["snap_2"]);
  assert.equal(box.info.updatedAt, "later");

  assert.equal((await box.expose(8080)).url, "https://abc.agental.site");
  assert.deepEqual(sent[4]?.body, { port: 8080, title: "port-8080", public: true });

  await agental.sandboxes.create({ snapshotId: "snap_1" });
  assert.equal((sent[5]?.body as { snapshotId: string }).snapshotId, "snap_1");
});

test("a snapshot says its state: ready, deleting, or held by a roll-back", async () => {
  const snapshot = (id: string, state: string) => ({ id, sandboxId: "sbx_0123456789abcdef", name: id, createdAt: "", browsable: false, state, size: "small", sandboxDeleted: false, sandboxName: "box", sandboxStatus: "running" });
  const { agental, sent } = scripted(
    json(200, { snapshots: [snapshot("snap_1", "ready"), snapshot("snap_2", "deleting"), snapshot("snap_3", "rolling_back")] }),
    json(200, snapshot("snap_3", "rolling_back")),
  );
  const listed = await agental.snapshots.list();
  assert.deepEqual(listed.map((each) => each.state), ["ready", "deleting", "rolling_back"]);
  // What a caller does with it: only a ready one is offered to start from or roll back to.
  assert.deepEqual(listed.filter((each) => each.state === "ready").map((each) => each.id), ["snap_1"]);
  assert.equal((await agental.snapshots.get("snap_3")).state, "rolling_back");
  assert.equal(sent[1]?.path, "/v1/snapshots/snap_3");
});

test("a snapshot says where it is kept, and since when its copy is whole", async () => {
  const snapshot = (id: string, kept: SnapshotKept, copiedAt: string | null) => ({ id, sandboxId: "sbx_0123456789abcdef", name: id, createdAt: "", browsable: false, state: "ready", kept, copiedAt, size: "small", sandboxDeleted: false, sandboxName: "box", sandboxStatus: "running" });
  const { agental } = scripted(
    json(200, { snapshots: [snapshot("snap_1", "server_and_storage", "2026-11-27T10:15:00.000Z"), snapshot("snap_2", "server", null), snapshot("snap_3", "storage", "2026-11-26T09:00:00.000Z"), snapshot("snap_4", "server", null), snapshot("snap_5", "your_server", null)] }),
  );
  const listed = await agental.snapshots.list();
  assert.deepEqual(listed.map((each) => [each.kept, each.copiedAt]), [["server_and_storage", "2026-11-27T10:15:00.000Z"], ["server", null], ["storage", "2026-11-26T09:00:00.000Z"], ["server", null], ["your_server", null]]);
  // What a caller does with it: a snapshot in storage only takes minutes to start from, so that is said before it is used.
  assert.deepEqual(listed.filter((each) => each.kept === "storage").map((each) => each.id), ["snap_3"]);
});

test("the site methods still work, each as the endpoint method it was renamed to", async () => {
  const endpoint = { id: "rte_1", port: 3000, public: true, hidden: false };
  const listed = { routes: [endpoint] };
  const setting = { enabled: true, noticeRequired: false, keptDays: 7 };
  const { agental, sent } = scripted(...[sandbox(), listed, endpoint, listed, endpoint, listed, endpoint, listed, endpoint, listed, endpoint, setting, setting].map((body) => json(200, body)));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.deepEqual((await box.sites()).map((each) => each.id), ["rte_1"]);
  await box.addSite(3000);
  await box.setSiteAccess("rte_1", "organization");
  await box.siteAnalytics("rte_1", { range: "24h" });
  await box.setSiteAnalytics("rte_1", false);
  await box.removeSite("rte_1");
  assert.equal((await agental.organizationSiteAnalytics()).keptDays, 7);
  await agental.setOrganizationSiteAnalytics(true, { informed: true });
  assert.deepEqual(
    sent.slice(2).map((each) => `${each.method} ${each.path.split("?")[0]}`).filter((each) => !each.startsWith("GET /v1/sandboxes/")),
    [
      "POST /v1/sandboxes/sbx_0123456789abcdef/host",
      "PUT /v1/endpoints/rte_1/access",
      "GET /v1/endpoints/rte_1/analytics",
      "PUT /v1/endpoints/rte_1/analytics",
      "POST /v1/endpoints/rte_1/hide",
      "GET /v1/endpoint-analytics",
      "PUT /v1/endpoint-analytics",
    ],
  );
});

test("a sandbox's endpoints are its public routes not taken away, added from a port and removed by their id", async () => {
  const route = (id: string, port: number, changes: Record<string, unknown> = {}) => ({ id, sandboxId: "sbx_0123456789abcdef", port, title: `port-${port}`, public: true, hidden: false, url: `https://${id}.agental.site`, ...changes });
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, { routes: [route("rte_1", 3000), route("rte_2", 4000, { public: false, url: null }), route("rte_3", 5000, { hidden: true, url: null })] }),
    json(201, route("rte_4", 8080)),
    json(201, route("rte_5", 9000, { title: "Preview" })),
    json(200, { routes: [route("rte_1", 3000), route("rte_2", 4000, { public: false, url: null })] }),
    json(200, route("rte_1", 3000, { hidden: true, url: null })),
    json(200, { routes: [route("rte_2", 4000, { public: false, url: null })] }),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.deepEqual((await box.endpoints()).map((endpoint) => endpoint.id), ["rte_1"]);
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", "/v1/sandboxes/sbx_0123456789abcdef/host"]);

  assert.equal((await box.addEndpoint(8080)).url, "https://rte_4.agental.site");
  assert.deepEqual([sent[2]?.path, sent[2]?.body], ["/v1/sandboxes/sbx_0123456789abcdef/host", { port: 8080, title: "port-8080", public: true }]);
  await box.addEndpoint(9000, { title: "Preview" });
  assert.deepEqual(sent[3]?.body, { port: 9000, title: "Preview", public: true });

  assert.equal((await box.removeEndpoint("rte_1")).hidden, true);
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["POST", "/v1/endpoints/rte_1/hide"]);

  // An id that is not one of its endpoints, as a port reached only through the API, is refused and nothing is hidden.
  await assert.rejects(box.removeEndpoint("rte_2"), (error: unknown) => error instanceof ApiError && error.code === "not_found");
  assert.equal(sent.length, 7);
});

test("an endpoint is made private when added or later, only for an endpoint of this sandbox, by its access", async () => {
  const route = (id: string, port: number, changes: Record<string, unknown> = {}) => ({ id, sandboxId: "sbx_0123456789abcdef", port, title: `port-${port}`, public: true, hidden: false, url: `https://${id}.agental.site`, ...changes });
  const routes = { routes: [route("rte_1", 3000), route("rte_2", 4000, { public: false, url: null })] };
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(201, route("rte_3", 5173, { access: "organization" })),
    json(200, routes),
    json(200, route("rte_1", 3000, { access: "organization" })),
    json(200, routes),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal((await box.addEndpoint(5173, { access: "organization" })).access, "organization");
  assert.deepEqual(sent[1]?.body, { port: 5173, title: "port-5173", public: true, access: "organization" });
  assert.equal((await box.setEndpointAccess("rte_1", "organization")).access, "organization");
  assert.deepEqual([sent[3]?.method, sent[3]?.path, sent[3]?.body], ["PUT", "/v1/endpoints/rte_1/access", { access: "organization" }]);
  const count = sent.length + 1;
  await assert.rejects(box.setEndpointAccess("rte_2", "anyone"), (error: unknown) => error instanceof ApiError && error.code === "not_found");
  assert.equal(sent.length, count, "nothing is changed for a port that is no site of this sandbox");
});

test("an endpoint's analytics are read and switched only for an endpoint of this sandbox, and informed is sent only when given", async () => {
  const route = (id: string, port: number, changes: Record<string, unknown> = {}) => ({ id, sandboxId: "sbx_0123456789abcdef", port, title: `port-${port}`, public: true, hidden: false, url: `https://${id}.agental.site`, ...changes });
  const routes = { routes: [route("rte_1", 3000), route("rte_2", 4000, { public: false, url: null })] };
  const report = { siteId: "rte_1", enabled: true, organizationEnabled: true, range: "24h", visits: 5, requests: 2 };
  const traffic = {
    from: "2026-11-23T10:01:00.000Z", to: "2026-11-23T10:30:00.000Z", partial: true,
    requests: 3, byStatus: { "200": 2, "101": 1 }, webSocketConnections: 1, averageResponseMs: 12.5,
    series: [{ at: "2026-11-23T10:00:00.000Z", requests: 3, uncertain: true }],
  };
  const setting = { enabled: true, noticeRequired: true, keptDays: 7 };
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, routes),
    json(200, { ...report, traffic, visitorsFrom: "2026-11-23T00:00:00.000Z" }),
    json(200, routes),
    json(200, { ...report, enabled: false }),
    json(200, routes),
    json(200, routes),
    json(200, setting),
    json(200, setting),
    json(200, setting),
    json(200, routes),
    json(200, report),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const read = await box.endpointAnalytics("rte_1", { range: "24h" });
  assert.equal(read.visits, 5);
  assert.equal(read.visitorsFrom, "2026-11-23T00:00:00.000Z");
  assert.equal(read.traffic?.series[0]?.uncertain, true);
  assert.deepEqual(read.traffic, traffic);
  assert.deepEqual([read.requests, read.traffic?.series[0]?.requests, read.traffic?.byStatus["101"]], [2, 3, 1]);
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["GET", "/v1/endpoints/rte_1/analytics?range=24h"]);
  const disabled = await box.setEndpointAnalytics("rte_1", false);
  assert.equal(disabled.enabled, false);
  assert.equal(disabled.traffic, undefined);
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["PUT", "/v1/endpoints/rte_1/analytics", { enabled: false }]);

  const count = sent.length + 2;
  await assert.rejects(box.endpointAnalytics("rte_2"), (error: unknown) => error instanceof ApiError && error.code === "not_found");
  await assert.rejects(box.setEndpointAnalytics("rte_2", true), (error: unknown) => error instanceof ApiError && error.code === "not_found");
  assert.equal(sent.length, count);

  assert.equal((await agental.organizationEndpointAnalytics()).keptDays, 7);
  assert.deepEqual([sent[7]?.method, sent[7]?.path], ["GET", "/v1/endpoint-analytics"]);
  await agental.setOrganizationEndpointAnalytics(true);
  assert.deepEqual(sent[8]?.body, { enabled: true });
  await agental.setOrganizationEndpointAnalytics(true, { informed: true });
  assert.deepEqual(sent[9]?.body, { enabled: true, informed: true });
  const legacy = await box.endpointAnalytics("rte_1", { range: "24h" });
  assert.deepEqual([legacy.enabled, legacy.traffic, legacy.requests], [true, undefined, 2]);
  assert.equal(legacy.visitorsFrom, undefined);
});

function stopOf(changes: Partial<SandboxAutoStop> = {}): SandboxAutoStop {
  return { sandboxId: "sbx_0123456789abcdef", status: "running", autoStopAt: "2026-10-13T02:00:00.000Z", secondsLeft: 7200, ttlSeconds: 7200, setBy: "ttl", onTimeout: "delete", ...changes };
}

test("a temporary child has a fixed deletion time even while stopped", async () => {
  const expiry = "2026-10-13T02:00:00.000Z";
  const { agental } = scripted(
    json(200, sandbox({ status: "stopped", capabilityExpiresAt: expiry })),
    json(200, stopOf({ status: "stopped", autoStopAt: null, secondsLeft: null, setBy: null, capabilityExpiresAt: expiry })),
    json(200, sandbox()), json(200, stopOf()),
  );
  const child = await agental.sandboxes.get("child");
  assert.equal(child.info.capabilityExpiresAt, expiry);
  const held = await child.autoStop();
  assert.equal(held.autoStopAt, null);
  assert.equal(held.capabilityExpiresAt, expiry);
  assert.equal(child.info.capabilityExpiresAt, expiry);
  const other = await agental.sandboxes.get("other");
  assert.equal(other.info.capabilityExpiresAt, undefined);
  assert.equal((await other.autoStop()).capabilityExpiresAt, undefined);
});

test("a sandbox is made with a time limit, and the stop of its run is read and moved, to a time or by seconds from now", async () => {
  const moved = stopOf({ autoStopAt: "2026-10-13T01:00:00.000Z", secondsLeft: 3600, setBy: "account" });
  const later = stopOf({ autoStopAt: "2026-10-13T05:00:00.000Z", secondsLeft: 18_000, setBy: "account" });
  const { agental, sent } = scripted(
    json(201, sandbox({ ttlSeconds: 7200, autoStopAt: "2026-10-13T02:00:00.000Z" })),
    json(201, sandbox({ id: "sbx_default000000000" })),
    json(200, stopOf()),
    json(200, moved),
    new TypeError("fetch failed"),
    json(200, later),
    refusal(400, "auto_stop_too_soon"),
    refusal(400, "auto_stop_too_far"),
    refusal(409, "invalid_state"),
  );

  // Its time limit as given, null for the deployment's whatever its template says, and left out its template's.
  const box = await agental.sandboxes.create({ name: "timed", ttlSeconds: 7200 });
  assert.deepEqual(sent[0]?.body, { name: "timed", ttlSeconds: 7200 });
  assert.equal(box.info.ttlSeconds, 7200);
  await agental.sandboxes.create({ name: "default-time", ttlSeconds: null });
  assert.deepEqual(sent[1]?.body, { name: "default-time", ttlSeconds: null });

  assert.deepEqual(await box.autoStop(), stopOf());
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["GET", "/v1/sandboxes/sbx_0123456789abcdef/auto-stop", undefined]);

  // Seconds from now, and what the sandbox says of its stop follows without another read.
  assert.deepEqual(await box.setAutoStop({ inSeconds: 3600 }), moved);
  assert.deepEqual([sent[3]?.method, sent[3]?.path, sent[3]?.body], ["PUT", "/v1/sandboxes/sbx_0123456789abcdef/auto-stop", { inSeconds: 3600 }]);
  assert.equal(box.info.autoStopAt, "2026-10-13T01:00:00.000Z");

  // A time, a Date here. A move whose answer is lost is sent again: it moves the stop to the same place.
  assert.equal((await box.setAutoStop({ at: new Date("2026-10-13T05:00:00Z") })).setBy, "account");
  assert.deepEqual([sent[4]?.body, sent[5]?.body], [{ at: "2026-10-13T05:00:00.000Z" }, { at: "2026-10-13T05:00:00.000Z" }]);
  assert.equal(box.info.autoStopAt, "2026-10-13T05:00:00.000Z");

  // Too soon, too far, or a sandbox that is not running: each as the API said it, none sent again, and the stop as it was.
  const refused = (status: number, code: string) => (error: unknown) => error instanceof ApiError && error.status === status && error.code === code;
  await assert.rejects(box.setAutoStop({ at: "2026-10-13T00:00:30Z" }), refused(400, "auto_stop_too_soon"));
  assert.deepEqual(sent[6]?.body, { at: "2026-10-13T00:00:30Z" });
  await assert.rejects(box.setAutoStop({ inSeconds: 9_999_999 }), refused(400, "auto_stop_too_far"));
  await assert.rejects(box.setAutoStop({ inSeconds: 3600 }), refused(409, "invalid_state"));
  assert.equal(box.info.autoStopAt, "2026-10-13T05:00:00.000Z");
  assert.equal(sent.length, 9);

  // A time or seconds from now, and a type that holds both is refused before anything is sent.
  // @ts-expect-error at or inSeconds, not both
  const both: Parameters<typeof box.setAutoStop>[0] = { at: "2026-10-13T05:00:00Z", inSeconds: 3600 };
  assert.ok(both);
});

test("a sandbox's time limit is taken away, and what it says of its stop follows", async () => {
  const none = stopOf({ autoStopAt: null, secondsLeft: null, ttlSeconds: null, setBy: null });
  const { agental, sent } = scripted(json(201, sandbox({ ttlSeconds: 7200, autoStopAt: "2026-10-13T02:00:00.000Z" })), json(200, none));
  const box = await agental.sandboxes.create({ name: "timed", ttlSeconds: 7200 });
  assert.deepEqual(await box.clearAutoStop(), none);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["DELETE", "/v1/sandboxes/sbx_0123456789abcdef/auto-stop", undefined]);
  assert.deepEqual([box.info.autoStopAt, box.info.ttlSeconds], [null, null]);
});

const MAIL = "/v1/sandboxes/sbx_0123456789abcdef/email";
const MAIL_DOMAIN = "sbx-0123456789abcdef.k7m2x9qd.agental.email";

function message(changes: Partial<EmailMessageSummary> = {}): EmailMessageSummary {
  return {
    id: "eml_9c41d0a7b2e65f38",
    sandboxId: "sbx_0123456789abcdef",
    direction: "received",
    from: "dana@example.org",
    to: `support@${MAIL_DOMAIN}`,
    subject: "Re: invoice 1042",
    sizeBytes: 512,
    attachments: [{ filename: "invoice.pdf", contentType: "application/pdf", sizeBytes: 16 }],
    checks: { spf: "pass", dkim: "pass", dmarc: "pass" },
    spamScore: 1.2,
    sentByProgram: false,
    createdAt: "2026-10-14T00:00:00.000Z",
    state: null,
    stateDetail: null,
    ...changes,
  };
}

test("a sandbox's mail is read, turned on and turned off by calls of their own", async () => {
  const off = { enabled: false, enabledAt: null, domain: MAIL_DOMAIN };
  const on = { enabled: true, enabledAt: "2026-10-14T00:00:00.000Z", domain: MAIL_DOMAIN };
  const { agental, sent } = scripted(json(200, sandbox()), json(200, off), new Response("bad gateway", { status: 502 }), json(200, on), json(200, off), refusal(501, "mail_not_configured"));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");

  assert.deepEqual(await box.email.state(), off);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["GET", MAIL, undefined]);

  // Turning it on twice does what turning it on once does, so it is asked again when a proxy answers in the API's place.
  assert.deepEqual(await box.email.enable(), on);
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["PUT", MAIL, undefined]);
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["PUT", MAIL]);

  assert.deepEqual(await box.email.disable(), off);
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["DELETE", MAIL, undefined]);

  // Where no mail is offered the API says so, in its own code.
  await assert.rejects(box.email.enable(), (error: unknown) => error instanceof ApiError && error.status === 501 && error.code === "mail_not_configured");
  assert.equal(sent.length, 6);
});

test("messages are listed a page at a time, walked page by page, read, fetched as they were transmitted, and deleted", async () => {
  const first = message();
  const second = message({ id: "eml_0000000000000002", subject: "older" });
  const third = message({ id: "eml_0000000000000003", subject: "oldest" });
  const full = { ...first, messageIdHeader: "<abc123@example.org>", headers: [{ name: "subject", value: "Re: invoice 1042" }], text: "The invoice is attached.", html: null };
  // Bytes that are no text at all come back as they are.
  const transmitted = Uint8Array.of(70, 114, 111, 109, 58, 32, 255, 0, 13, 10);
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, { messages: [first], nextCursor: "c1" }),
    json(200, { messages: [second], nextCursor: null }),
    json(200, { messages: [first, second], nextCursor: "c2" }),
    json(200, { messages: [third], nextCursor: null }),
    json(200, full),
    new Response(transmitted, { status: 200, headers: { "content-type": "message/rfc822" } }),
    new Response(null, { status: 204 }),
    refusal(404, "not_found"),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");

  const page = await box.email.list();
  assert.deepEqual(page, { messages: [first], nextCursor: "c1" });
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", `${MAIL}/messages`]);
  assert.deepEqual((await box.email.list({ cursor: "c1", limit: 1 })).messages, [second]);
  assert.equal(sent[2]?.path, `${MAIL}/messages?cursor=c1&limit=1`);

  // Every page is asked for in turn, each with the cursor the one before it gave, until one gives none.
  const walked = [];
  for await (const each of box.email.all({ limit: 2 })) {
    walked.push(each.id);
  }
  assert.deepEqual(walked, [first.id, second.id, third.id]);
  assert.equal(sent[3]?.path, `${MAIL}/messages?limit=2`);
  assert.equal(sent[4]?.path, `${MAIL}/messages?cursor=c2&limit=2`);

  assert.deepEqual(await box.email.get(first.id), full);
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["GET", `${MAIL}/messages/${first.id}`]);

  assert.deepEqual([...(await box.email.raw(first.id))], [...transmitted]);
  assert.deepEqual([sent[6]?.method, sent[6]?.path, sent[6]?.headers.get("accept")], ["GET", `${MAIL}/messages/${first.id}/raw`, "message/rfc822"]);

  await box.email.delete(first.id);
  assert.deepEqual([sent[7]?.method, sent[7]?.path], ["DELETE", `${MAIL}/messages/${first.id}`]);
  // A delete is not asked twice: the second answer would be that there is no such message.
  await assert.rejects(box.email.delete(first.id), (error: unknown) => error instanceof ApiError && error.code === "not_found");
  assert.equal(sent.length, 9);
});

test("a message is sent with a key of its own, asked again with it when the answer is lost, and a refusal is not asked again", async () => {
  const taken = message({ id: "eml_00000000000000aa", direction: "sent", from: `reports@${MAIL_DOMAIN}`, to: "ada@example.com", subject: "The build passed", attachments: [], sentByProgram: true, state: "handed_over" });
  const { agental, sent } = scripted(
    json(200, sandbox()),
    new TypeError("fetch failed"),
    json(200, taken),
    json(202, taken),
    refusal(403, "recipient_not_allowed"),
    refusal(409, "mail_off"),
    refusal(429, "mail_limit_reached"),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const attachment = { filename: "log.txt", contentType: "text/plain", contentBase64: "b2sK" };

  const said = await box.email.send({ from: "reports", fromName: "Nightly report", subject: "The build passed", text: "All 812 tests passed.", replyTo: "eml_9c41d0a7b2e65f38", attachments: [attachment] });
  assert.deepEqual(said, taken);
  assert.equal(sent.length, 3);
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["POST", `${MAIL}/messages`]);
  // Nobody is named: the message is for the account's own address, which the API knows.
  assert.deepEqual(sent[1]?.body, { from: "reports", fromName: "Nightly report", subject: "The build passed", text: "All 812 tests passed.", replyTo: "eml_9c41d0a7b2e65f38", attachments: [attachment] });
  assert.match(sent[1]?.headers.get("idempotency-key") ?? "", /^sdk-[0-9a-f]{12}$/);
  assert.equal(sent[2]?.headers.get("idempotency-key"), sent[1]?.headers.get("idempotency-key"));
  assert.deepEqual(sent[2]?.body, sent[1]?.body);

  // The caller's own key goes as the header, and is no part of the message.
  await box.email.send({ to: "ada@example.com", subject: "Again", text: "", idempotencyKey: "nightly-2026-10-14" });
  assert.equal(sent[3]?.headers.get("idempotency-key"), "nightly-2026-10-14");
  assert.deepEqual(sent[3]?.body, { to: "ada@example.com", subject: "Again", text: "" });

  await assert.rejects(box.email.send({ to: "stranger@example.org", subject: "Hello", text: "hi" }), (error: unknown) => error instanceof ApiError && error.status === 403 && error.code === "recipient_not_allowed");
  await assert.rejects(box.email.send({ subject: "Hello", text: "hi" }), (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "mail_off");
  await assert.rejects(box.email.send({ subject: "Hello", text: "hi" }), (error: unknown) => error instanceof ApiError && error.status === 429 && error.code === "mail_limit_reached");
  assert.equal(sent.length, 7);
});

test("a sandbox's mail is reached by its id without reading the sandbox, and the account's mail is read", async () => {
  const account = {
    handle: "k7m2x9qd",
    domain: "k7m2x9qd.agental.email",
    limits: { receivedPerDay: 1000, receivedBytesPerDay: 1_000_000_000, keptBytes: 5_000_000_000, sentPerHour: 30, sentPerDay: 200, sentBytesPerDay: 1_000_000_000 },
    today: { received: 2, receivedBytes: 1024, sent: 1, sentBytes: 300 },
    keptBytes: 1324,
  };
  const { agental, sent } = scripted(json(200, { messages: [message()], nextCursor: null }), refusal(403, "key_action_forbidden"), json(200, account));
  // A key with email.read and email.send on one sandbox may ask for nothing but that sandbox's mail, so the first
  // request made is for the mail itself.
  const mail = agental.sandboxes.email("sbx_0123456789abcdef");
  assert.equal(sent.length, 0);
  assert.equal((await mail.list()).messages[0]?.subject, "Re: invoice 1042");
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", `${MAIL}/messages`]);
  await assert.rejects(agental.sandboxes.get("sbx_0123456789abcdef"), (error: unknown) => error instanceof ApiError && error.status === 403 && error.code === "key_action_forbidden");

  assert.deepEqual(await agental.email(), account);
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["GET", "/v1/email"]);
});

function burst(changes: Partial<LimitsNow> = {}): LimitsNow {
  const quote = (size: BurstQuote["size"], feeMicros = 0): BurstQuote => ({ size, count: 1, feeMicros, freeInSeconds: 0, overRunningCount: false });
  return {
    enforced: true,
    plan: "plan100",
    limitsFrom: "plan",
    limitsPlan: "plan100",
    runningUnits: 100,
    freeBurstUnits: 40,
    runningMb: 8192,
    runningBySize: [{ size: "medium", runningMb: 8192 }],
    capMb: 409_600,
    freeMb: 163_840,
    meterMb: 8192,
    freeNowMb: 155_648,
    overMb: 0,
    windowMinutes: 15,
    feeMicrosPerUnit: 13_500,
    mayStart: true,
    unpaid: false,
    spentMicros: 0,
    budgetMicros: 50_000_000,
    budgetMonth: { start: "2026-11-07T14:20:00.000Z", end: "2026-12-07T14:20:00.000Z" },
    budgetSet: false,
    defaultBudgetMicros: 50_000_000,
    nextStart: [quote("tiny"), quote("small"), quote("medium")],
    quote: null,
    ...changes,
  };
}

function limits(): Record<string, unknown> {
  return {
    now: burst(),
    from: "2026-11-13T00:00:00.000Z",
    to: "2026-11-13T10:00:00.000Z",
    step: "10m",
    series: [{ at: "2026-11-13T00:00:00.000Z", runningMb: 4096, peakRunningMb: 8192, meterMb: 2048, starts: 2, feesMicros: 0, refused: 1 }],
    bursts: [],
    refused: { total: 1, byReason: [{ reason: "running_count", code: "running_limit_reached", count: 1 }] },
    speed: { count: 2, p50Ms: 900, p90Ms: 1200, p99Ms: 1200, maxMs: 1200 },
    atRunningCountMs: 0,
    peakRunningMb: 8192,
    peakAt: "2026-11-13T00:05:00.000Z",
  };
}

test("last month is read priced on every plan, with no amount where a plan would have refused it", async () => {
  const month = {
    period: { start: "2026-10-01T00:00:00.000Z", end: "2026-11-01T00:00:00.000Z" },
    yours: "plan100",
    plans: [
      { planId: "free", outcome: "not_allowed", why: "running_count", burstFeesMicros: null, billMicros: null },
      { planId: "plan100", outcome: "worked", why: null, burstFeesMicros: 640_000_000, billMicros: 820_000_000 },
    ],
  };
  const { agental, sent } = scripted(json(200, month), json(200, { period: null, yours: null, plans: [] }));
  const read = await agental.replayLastMonth();
  assert.deepEqual([read.yours, read.plans[0]?.why, read.plans[1]?.billMicros], ["plan100", "running_count", 820_000_000]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/burst/replay"]);
  assert.equal((await agental.replayLastMonth()).period, null);
});

test("the limits is read, over today or a range, and its budget is set and cleared", async () => {
  const { agental, sent } = scripted(json(200, limits()), json(200, limits()), json(200, burst({ budgetMicros: 0, budgetSet: true })), new TypeError("fetch failed"), json(200, burst()));
  const today = await agental.limits();
  assert.deepEqual([today.now.runningUnits, today.refused.byReason[0]?.reason, today.speed.p50Ms], [100, "running_count", 900]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/limits"]);
  await agental.limits({ from: new Date("2026-11-06T00:00:00Z"), to: "2026-11-13T00:00:00Z", step: "hour" });
  assert.equal(sent[1]?.path, "/v1/limits?from=2026-11-06T00%3A00%3A00.000Z&to=2026-11-13T00%3A00%3A00Z&step=hour");

  assert.equal((await agental.setLimitsBudget(0)).budgetMicros, 0);
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["PUT", "/v1/limits/budget", { budgetMicros: 0 }]);
  // Setting a budget twice sets it once, so a lost answer is sent again.
  assert.equal((await agental.setLimitsBudget(null)).budgetSet, false);
  assert.deepEqual([sent[4]?.method, sent[4]?.body], ["PUT", { budgetMicros: null }]);
});

test("a create, fork and start send the most they may pay, and say what they paid", async () => {
  const { agental, sent } = scripted(
    json(201, sandbox(), { "Agental-Burst-Fee": "32000" }),
    json(201, sandbox({ id: "sbx_fork000000000000" }), { "Agental-Burst-Fee": "0" }),
    json(200, sandbox(), { "Agental-Burst-Fee": "8000" }),
    json(200, sandbox()),
  );
  const made = await agental.sandboxes.create({ maxBurstFeeMicros: 50_000 });
  assert.equal(sent[0]?.headers.get("agental-max-burst-fee"), "50000");
  assert.equal(made.burstFeeMicros, 32_000);

  const fork = await made.fork({ maxBurstFeeMicros: 0 });
  assert.equal(sent[1]?.path, "/v1/sandboxes/sbx_0123456789abcdef/fork");
  assert.equal(sent[1]?.headers.get("agental-max-burst-fee"), "0");
  assert.equal(fork.burstFeeMicros, 0);

  await made.start({ maxBurstFeeMicros: 10_000 });
  assert.equal(sent[2]?.headers.get("agental-max-burst-fee"), "10000");
  assert.equal(made.burstFeeMicros, 8000);
  // Left out, no cap is sent, and an answer without the header says nothing of a fee.
  await made.start();
  assert.equal(sent[3]?.headers.get("agental-max-burst-fee"), null);
  assert.equal(made.burstFeeMicros, null);

  await assert.rejects(agental.sandboxes.create({ maxBurstFeeMicros: 1.5 }), (error: unknown) => error instanceof AgentalError && /whole number/.test(error.message));
  assert.equal(sent.length, 4);
});

function burstRefusal(code: string, feeMicros: number, retryAfterSeconds: number | null): Response {
  const headers: Record<string, string> = retryAfterSeconds === null ? {} : { "Retry-After": String(retryAfterSeconds) };
  return json(429, { error: { code, message: `${code} it is`, feeMicros, retryAfterSeconds, refusedLastHour: 3, limitsUrl: "https://console.agental.io/limits" } }, headers);
}

test("a start refused for its burst says what it would cost and when it would cost nothing, and is not sent again by itself", async () => {
  const { agental, sent } = scripted(burstRefusal("burst_fee_too_high", 64_000, 240), burstRefusal("running_limit_reached", 0, null));
  await assert.rejects(
    agental.sandboxes.create({ maxBurstFeeMicros: 0 }),
    (error: unknown) => error instanceof ApiError && error.status === 429 && error.code === "burst_fee_too_high" && error.feeMicros === 64_000 && error.retryAfterSeconds === 240,
  );
  await assert.rejects(
    agental.sandboxes.create(),
    (error: unknown) =>
      error instanceof ApiError &&
      error.code === "running_limit_reached" &&
      error.retryAfterSeconds === null &&
      error.refusedLastHour === 3 &&
      error.limitsUrl === "https://console.agental.io/limits",
  );
  assert.equal(sent.length, 2);
  // Any other refusal has none of them.
  await assert.rejects(
    scripted(refusal(409, "name_taken")).agental.sandboxes.create(),
    (error: unknown) => error instanceof ApiError && error.feeMicros === undefined && error.retryAfterSeconds === undefined && error.refusedLastHour === undefined && error.limitsUrl === undefined,
  );
});

test("asked to, a start refused for its burst waits until it would cost nothing and is tried once more", async () => {
  // Each of the three refusals a wait helps, on a create, a fork and a start.
  const { agental, sent } = scripted(
    burstRefusal("burst_fee_too_high", 64_000, 0),
    json(201, sandbox(), { "Agental-Burst-Fee": "0" }),
    burstRefusal("burst_budget_reached", 64_000, 0),
    json(201, sandbox({ id: "sbx_fork000000000000" })),
    burstRefusal("burst_fee_too_high", 8000, 0),
    json(200, sandbox()),
  );
  const made = await agental.sandboxes.create({ maxBurstFeeMicros: 0, maxBurstWaitMs: 60_000, idempotencyKey: "task-0002" });
  assert.equal(made.burstFeeMicros, 0);
  // The second try is the same create, with the same key and cap.
  assert.equal(sent[1]?.headers.get("idempotency-key"), "task-0002");
  assert.equal(sent[1]?.headers.get("agental-max-burst-fee"), "0");
  await made.fork({ maxBurstWaitMs: 60_000 });
  assert.equal(sent[3]?.path, "/v1/sandboxes/sbx_0123456789abcdef/fork");
  await made.start({ maxBurstWaitMs: 60_000 });
  assert.equal(sent[5]?.path, "/v1/sandboxes/sbx_0123456789abcdef/start");
  assert.equal(sent.length, 6);
});

test("a start is not tried again for its burst unless asked, past the wait allowed, more than once, or for the running count", async () => {
  const { agental, sent } = scripted(
    // Not asked.
    burstRefusal("burst_fee_too_high", 64_000, 0),
    // Longer than allowed.
    burstRefusal("burst_fee_too_high", 64_000, 240),
    // Waiting would never do.
    burstRefusal("burst_fee_too_high", 64_000, null),
    // Waiting does not help the running count.
    burstRefusal("running_limit_reached", 0, 0),
    // Once only.
    burstRefusal("burst_budget_reached", 64_000, 0),
    burstRefusal("burst_budget_reached", 64_000, 0),
  );
  await assert.rejects(agental.sandboxes.create(), (error: unknown) => error instanceof ApiError && error.code === "burst_fee_too_high");
  await assert.rejects(agental.sandboxes.create({ maxBurstWaitMs: 60_000 }), (error: unknown) => error instanceof ApiError && error.retryAfterSeconds === 240);
  await assert.rejects(agental.sandboxes.create({ maxBurstWaitMs: 60_000 }), (error: unknown) => error instanceof ApiError && error.retryAfterSeconds === null);
  await assert.rejects(agental.sandboxes.create({ maxBurstWaitMs: 60_000 }), (error: unknown) => error instanceof ApiError && error.code === "running_limit_reached");
  await assert.rejects(agental.sandboxes.create({ maxBurstWaitMs: 60_000 }), (error: unknown) => error instanceof ApiError && error.code === "burst_budget_reached");
  assert.equal(sent.length, 6);
});

test("usage takes one key or several, and reads each day apart and each hour", async () => {
  const usage = {
    since: "2026-10-01T00:00:00.000Z",
    until: "2026-10-14T00:00:00.000Z",
    seconds: 3600,
    listCostMicros: 18000,
    hours: [{ hour: "2026-10-09T02:00:00.000Z", sandboxes: 2, seconds: 3600, listCostMicros: 18000 }],
  };
  const { agental, sent } = scripted(json(200, usage), json(200, usage));
  const read = await agental.usage({ apiKeyId: ["key_1", "console"] });
  assert.equal(read.hours[0]?.sandboxes, 2);
  assert.equal(new URL(`https://api.test${sent[0]?.path}`).searchParams.get("apiKeyId"), "key_1,console");
  await agental.usage({ apiKeyId: "key_1" });
  assert.equal(new URL(`https://api.test${sent[1]?.path}`).searchParams.get("apiKeyId"), "key_1");
});

function template(changes: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "tpl_0000000000000002",
    name: "coding-agent",
    default: false,
    start: { size: "small", snapshotId: null },
    variables: ["API_TOKEN"],
    hidden: [],
    files: [".npmrc"],
    network: { outbound: "open", allow: [] },
    revision: 3,
    sandboxes: 1,
    createdAt: "2026-10-14T00:00:00.000Z",
    updatedAt: "2026-10-14T00:00:00.000Z",
    ...changes,
  };
}

function reading(changes: Partial<MetricsReading> = {}): MetricsReading {
  return {
    at: "2026-10-14T16:00:00.000Z",
    cpuUtilization: 0.25,
    memoryUsedBytes: 536_870_912,
    memoryTotalBytes: 2_147_483_648,
    diskUsedBytes: 1_073_741_824,
    diskTotalBytes: 10_737_418_240,
    networkReceivedBytesPerSecond: 1200,
    networkSentBytesPerSecond: 300,
    diskReadBytesPerSecond: 0,
    diskWrittenBytesPerSecond: 4096,
    ...changes,
  };
}

test("a sandbox is made from a template, and is put on another", async () => {
  const listed = (): Response => json(200, { templates: [template({ id: "tpl_0000000000000001", name: "default", default: true }), template()] });
  const { agental, sent } = scripted(
    listed(),
    listed(),
    json(201, sandbox({ templateId: "tpl_0000000000000002" })),
    json(200, { sandboxId: "sbx_0123456789abcdef", templateId: "tpl_0000000000000002", name: "coding-agent", default: false, upToDate: false, takenAt: "", variables: [], files: [] }),
    json(200, { sandboxId: "sbx_0123456789abcdef", templateId: "tpl_0000000000000001", name: "default", default: true, upToDate: true, takenAt: "", variables: ["TOKEN"], files: [] }),
  );
  const found = await agental.templates.find("coding-agent");
  assert.ok(found);
  assert.equal(await agental.templates.find("nowhere"), null);
  const made = await agental.sandboxes.create({ name: "on-it", template: found });
  assert.deepEqual(sent.at(-1)?.body, { name: "on-it", templateId: "tpl_0000000000000002" });
  assert.equal(made.info.templateId, "tpl_0000000000000002");

  assert.equal((await made.template()).upToDate, false);
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.path], ["GET", "/v1/sandboxes/sbx_0123456789abcdef/template"]);
  const moved = await made.setTemplate("tpl_0000000000000001");
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.body], ["PUT", { templateId: "tpl_0000000000000001" }]);
  assert.deepEqual(moved.variables, ["TOKEN"]);
  assert.equal(made.info.templateId, "tpl_0000000000000001");
});

test("a template's secrets and a sandbox's own are read one at a time, a file by its path in the query", async () => {
  const { agental, sent } = scripted(
    json(201, template()),
    json(200, { names: ["API_TOKEN"] }),
    json(200, { name: "API_TOKEN", value: "s3cret" }),
    json(200, { name: "API_TOKEN", value: "" }),
    new Response(null, { status: 204 }),
    json(200, { paths: [".config/gh/hosts.yml"] }),
    json(200, { path: ".config/gh/hosts.yml", text: "token: x" }),
    json(200, { path: ".config/gh/hosts.yml", text: "token: y" }),
    new Response(null, { status: 204 }),
    json(200, sandbox()),
    json(200, { name: "OWN", value: "mine" }),
  );
  const made = await agental.templates.create("coding-agent");
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["POST", "/v1/templates", { name: "coding-agent" }]);
  const base = "/v1/templates/tpl_0000000000000002/secrets";
  assert.deepEqual(await made.secrets.variables(), ["API_TOKEN"]);
  assert.equal(await made.secrets.get("API_TOKEN"), "s3cret");
  assert.equal(sent[2]?.path, `${base}/variables/API_TOKEN`);
  await made.secrets.set("API_TOKEN", "");
  assert.deepEqual([sent[3]?.method, sent[3]?.body], ["PUT", { value: "" }]);
  await made.secrets.delete("API_TOKEN");
  assert.deepEqual([sent[4]?.method, sent[4]?.path], ["DELETE", `${base}/variables/API_TOKEN`]);
  assert.deepEqual(await made.secrets.files(), [".config/gh/hosts.yml"]);
  assert.equal(await made.secrets.readFile(".config/gh/hosts.yml"), "token: x");
  assert.equal(sent[6]?.path, `${base}/files?path=.config%2Fgh%2Fhosts.yml`);
  assert.equal(await made.secrets.writeFile("./.config/gh/hosts.yml", "token: y"), ".config/gh/hosts.yml");
  assert.deepEqual(sent[7]?.body, { path: "./.config/gh/hosts.yml", text: "token: y" });
  await made.secrets.deleteFile(".config/gh/hosts.yml");
  assert.deepEqual([sent[8]?.method, sent[8]?.path], ["DELETE", `${base}/files?path=.config%2Fgh%2Fhosts.yml`]);

  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal(await box.secrets.get("OWN"), "mine");
  assert.equal(sent[10]?.path, "/v1/sandboxes/sbx_0123456789abcdef/secrets/variables/OWN");
});

test("a variable is kept out of the sandbox by setting it with hosts, its hosts are changed alone, and its value is never given back", async () => {
  const standIn = "agental_hidden_7hq2xk9mw4rz3st8vn1bq5c0dle6fy2p";
  const kept: HiddenVariable = { name: "GITHUB_TOKEN", hidden: true, hosts: ["api.github.com", "github.com"], standIn };
  const { agental, sent } = scripted(
    json(200, template({ variables: ["API_TOKEN", "GITHUB_TOKEN"], hidden: ["GITHUB_TOKEN"] })),
    new TypeError("fetch failed"),
    json(200, kept),
    json(200, { names: ["API_TOKEN", "GITHUB_TOKEN"], hidden: ["GITHUB_TOKEN"] }),
    json(200, { names: ["API_TOKEN", "GITHUB_TOKEN"], hidden: ["GITHUB_TOKEN"] }),
    json(200, kept),
    json(200, kept),
    json(200, { name: "API_TOKEN", hidden: false, value: "s3cret" }),
    json(200, { ...kept, hosts: ["api.github.com"] }),
    refusal(409, "not_hidden"),
    refusal(400, "invalid_host"),
    refusal(501, "hidden_variables_unavailable"),
    json(200, { name: "GITHUB_TOKEN", hidden: false, value: "ghp_plain" }),
    json(200, sandbox()),
    json(200, { ...kept, name: "OWN" }),
  );
  const made = await agental.templates.get("tpl_0000000000000002");
  assert.deepEqual(made.info.hidden, ["GITHUB_TOKEN"]);
  const base = "/v1/templates/tpl_0000000000000002/secrets";

  // The value goes with its hosts, and what comes back is its stand-in, never the value. One whose answer is lost is
  // sent again: the stand-in stays the same when the value is replaced.
  const set = await made.secrets.set("GITHUB_TOKEN", "ghp_example", { hosts: ["api.github.com", "github.com"] });
  assert.deepEqual(set, kept);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", `${base}/variables/GITHUB_TOKEN`, { value: "ghp_example", hosts: ["api.github.com", "github.com"] }]);
  assert.deepEqual(sent[2]?.body, sent[1]?.body);

  assert.deepEqual(await made.secrets.variables(), ["API_TOKEN", "GITHUB_TOKEN"]);
  assert.deepEqual(await made.secrets.hidden(), ["GITHUB_TOKEN"]);

  // One variable is either of two shapes, and hidden says which.
  const read = await made.secrets.variable("GITHUB_TOKEN");
  assert.ok(read.hidden);
  assert.deepEqual([read.hosts, read.standIn, "value" in read], [["api.github.com", "github.com"], standIn, false]);
  // get() gives a value, and a variable kept out has none to give.
  await assert.rejects(
    made.secrets.get("GITHUB_TOKEN"),
    (error: unknown) => error instanceof AgentalError && !(error instanceof ApiError) && /GITHUB_TOKEN is kept out of the sandbox/.test(error.message),
  );
  const plain = await made.secrets.variable("API_TOKEN");
  assert.equal(plain.hidden ? null : plain.value, "s3cret");

  // Its hosts alone: the value is not sent again.
  assert.deepEqual((await made.secrets.setHosts("GITHUB_TOKEN", ["api.github.com"])).hosts, ["api.github.com"]);
  assert.deepEqual([sent[8]?.method, sent[8]?.path, sent[8]?.body], ["PUT", `${base}/variables/GITHUB_TOKEN/hosts`, { hosts: ["api.github.com"] }]);

  // A plain variable has no hosts to change, a host that cannot be one is refused, and so are hosts where variables
  // cannot be kept out: each as the API said it.
  await assert.rejects(made.secrets.setHosts("API_TOKEN", ["api.github.com"]), (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "not_hidden");
  await assert.rejects(made.secrets.set("WIDE", "x", { hosts: ["*.com"] }), (error: unknown) => error instanceof ApiError && error.status === 400 && error.code === "invalid_host");
  await assert.rejects(
    made.secrets.set("GITHUB_TOKEN", "x", { hosts: ["api.github.com"] }),
    (error: unknown) => error instanceof ApiError && error.status === 501 && error.code === "hidden_variables_unavailable",
  );

  // Set without hosts it is plain from then on, and its commands read its value.
  assert.deepEqual(await made.secrets.set("GITHUB_TOKEN", "ghp_plain"), { name: "GITHUB_TOKEN", hidden: false, value: "ghp_plain" });
  assert.deepEqual(sent[12]?.body, { value: "ghp_plain" });

  // A sandbox's own the same way.
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.equal((await box.secrets.set("OWN", "mine", { hosts: ["api.github.com"] })).hidden, true);
  assert.deepEqual([sent[14]?.path, sent[14]?.body], ["/v1/sandboxes/sbx_0123456789abcdef/secrets/variables/OWN", { value: "mine", hosts: ["api.github.com"] }]);
  assert.equal(sent.length, 15);
});

test("a template's start, sandboxes and apply ask for what the API needs of them", async () => {
  const { agental, sent } = scripted(
    json(200, template()),
    json(200, { size: "large", snapshotId: "snap_1", ttlSeconds: null }),
    json(200, { sandboxes: [{ id: "sbx_0123456789abcdef", name: "agent-1", status: "running", upToDate: false, takenAt: "", allow: [] }] }),
    json(200, { templateId: "tpl_0000000000000002", revision: 4, applied: ["sbx_0123456789abcdef"], failed: [] }),
    json(200, { templateId: "tpl_0000000000000002", revision: 4, applied: [], failed: [] }),
    refusal(409, "template_in_use"),
  );
  const made = await agental.templates.get("tpl_0000000000000002");
  assert.deepEqual(await made.setStart({ size: "large", snapshotId: "snap_1" }), { size: "large", snapshotId: "snap_1", ttlSeconds: null });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", "/v1/templates/tpl_0000000000000002/start", { size: "large", snapshotId: "snap_1" }]);
  assert.deepEqual(made.info.start, { size: "large", snapshotId: "snap_1", ttlSeconds: null });
  assert.equal((await made.sandboxes())[0]?.upToDate, false);
  assert.deepEqual((await made.apply(["sbx_0123456789abcdef"])).applied, ["sbx_0123456789abcdef"]);
  assert.deepEqual(sent[3]?.body, { sandboxIds: ["sbx_0123456789abcdef"] });
  await made.apply();
  assert.deepEqual([sent[4]?.path, sent[4]?.body], ["/v1/templates/tpl_0000000000000002/apply", {}]);
  await assert.rejects(made.delete(), (error: unknown) => error instanceof ApiError && error.code === "template_in_use");
});

test("a template's start is sent whole: ttlSeconds when it is given, and not when it is left out", async () => {
  const START = "/v1/templates/tpl_0000000000000002/start";
  const { agental, sent } = scripted(
    json(200, template()),
    json(200, { size: "medium", snapshotId: null, ttlSeconds: 7200 }),
    json(200, { size: "medium", snapshotId: "snap_1", ttlSeconds: null }),
    refusal(400, "ttl_too_long"),
    json(200, { size: "small", snapshotId: null, ttlSeconds: null }),
  );
  const made = await agental.templates.get("tpl_0000000000000002");

  // Given, it is sent, and so is null: the deployment's default.
  assert.deepEqual(await made.setStart({ size: "medium", ttlSeconds: 7200 }), { size: "medium", snapshotId: null, ttlSeconds: 7200 });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", START, { size: "medium", ttlSeconds: 7200 }]);
  assert.deepEqual(made.info.start, { size: "medium", snapshotId: null, ttlSeconds: 7200 });
  await made.setStart({ size: "medium", snapshotId: "snap_1", ttlSeconds: null });
  assert.deepEqual(sent[2]?.body, { size: "medium", snapshotId: "snap_1", ttlSeconds: null });

  // Over the deployment's ceiling: refused as the API said it, not sent again, and the start as it was.
  await assert.rejects(made.setStart({ size: "medium", ttlSeconds: 2_592_000 }), (error: unknown) => error instanceof ApiError && error.status === 400 && error.code === "ttl_too_long");
  assert.deepEqual(made.info.start, { size: "medium", snapshotId: "snap_1", ttlSeconds: null });

  // Left out, it is not sent, and the API takes the deployment's default.
  assert.deepEqual(await made.setStart({ size: "small" }), { size: "small", snapshotId: null, ttlSeconds: null });
  assert.deepEqual([sent[4]?.method, sent[4]?.body], ["PUT", { size: "small" }]);
  // Nothing is read first.
  assert.deepEqual(sent.slice(1).map((each) => each.method), ["PUT", "PUT", "PUT", "PUT"]);
});

test("a template's outbound rule is read and replaced by calls of its own, and an apply says which sandboxes did not take it", async () => {
  const listed = { outbound: "allowlist" as const, allow: ["203.0.113.7", "198.51.100.0/24"] };
  const { agental, sent } = scripted(
    json(200, template()),
    json(200, { outbound: "open", allow: [] }),
    new TypeError("fetch failed"),
    json(200, listed),
    json(200, { outbound: "blocked", allow: [] }),
    refusal(409, "too_many_addresses"),
    refusal(501, "network_policy_unavailable"),
    json(200, { sandboxes: [{ id: "sbx_0123456789abcdef", name: "agent-1", status: "running", upToDate: false, takenAt: "", allow: ["192.0.2.99"] }] }),
    json(200, { templateId: "tpl_0000000000000002", revision: 5, applied: [], failed: [{ sandboxId: "sbx_0123456789abcdef", error: "the ACL could not be written" }] }),
  );
  const made = await agental.templates.get("tpl_0000000000000002");
  assert.deepEqual(made.info.network, { outbound: "open", allow: [] });
  assert.deepEqual(await made.network(), { outbound: "open", allow: [] });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["GET", "/v1/templates/tpl_0000000000000002/network", undefined]);

  // The whole rule is sent. One whose answer is lost is sent again: sending the rule it has changes nothing.
  assert.deepEqual(await made.setNetwork(listed), listed);
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["PUT", "/v1/templates/tpl_0000000000000002/network", listed]);
  assert.deepEqual([sent[3]?.method, sent[3]?.body], ["PUT", listed]);
  // What the template says of itself follows, without another read.
  assert.deepEqual(made.info.network, listed);
  assert.deepEqual(await made.setNetwork({ outbound: "blocked" }), { outbound: "blocked", allow: [] });
  assert.deepEqual(sent[4]?.body, { outbound: "blocked" });

  // A rule that comes to too many addresses with a sandbox's own, and one asked for where sandboxes are not held to
  // rules, are said as the API said them, and the template says what it said before.
  await assert.rejects(made.setNetwork(listed), (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "too_many_addresses");
  await assert.rejects(made.setNetwork(listed), (error: unknown) => error instanceof ApiError && error.status === 501 && error.code === "network_policy_unavailable");
  assert.deepEqual(made.info.network, { outbound: "blocked", allow: [] });

  // Each sandbox on it with its own addresses, and an apply that names the ones whose server did not take the rule.
  assert.deepEqual((await made.sandboxes())[0]?.allow, ["192.0.2.99"]);
  const applied = await made.apply();
  assert.deepEqual(applied.applied, []);
  assert.deepEqual(applied.failed, [{ sandboxId: "sbx_0123456789abcdef", error: "the ACL could not be written" }]);
  assert.equal(sent.length, 9);
});

test("buckets are listed, read, made and deleted by name, and one still named is refused", async () => {
  const bucket = (name: string, state = "ready") => ({ id: "bkt_0123456789abcdef", name, region: "eu", state, createdAt: "2026-12-15T00:00:00.000Z" });
  const { agental, sent } = scripted(
    json(200, { buckets: [bucket("datasets")] }),
    json(200, bucket("datasets")),
    json(201, bucket("results")),
    json(201, bucket("models")),
    json(200, bucket("results", "deleting")),
    refusal(409, "bucket_in_use"),
  );
  assert.deepEqual(await agental.buckets.list(), [bucket("datasets")]);
  assert.deepEqual(await agental.buckets.get("data/sets"), bucket("datasets"));
  assert.deepEqual(await agental.buckets.create("results"), bucket("results"));
  assert.equal((await agental.buckets.create("models", { region: "eu" })).name, "models");
  // A delete gives the bucket as it now is: its files are still being removed.
  assert.equal((await agental.buckets.delete("results")).state, "deleting");
  await assert.rejects(agental.buckets.delete("datasets"), (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "bucket_in_use");
  assert.deepEqual(
    sent.map((one) => [one.method, one.path, one.body]),
    [
      ["GET", "/v1/buckets", undefined],
      ["GET", "/v1/buckets/data%2Fsets", undefined],
      ["POST", "/v1/buckets", { name: "results" }],
      ["POST", "/v1/buckets", { name: "models", region: "eu" }],
      ["DELETE", "/v1/buckets/results", undefined],
      ["DELETE", "/v1/buckets/datasets", undefined],
    ],
  );
});

test("a template's buckets are read and replaced whole, and what was read can be sent back", async () => {
  const datasets = { bucket: "datasets", bucketId: "bkt_0000000000000001", readOnly: true, prefix: null };
  const results = { bucket: "results", bucketId: "bkt_0000000000000002", readOnly: false, prefix: "runs/{sandbox}" };
  const { agental, sent } = scripted(
    json(200, template({ buckets: [datasets] })),
    json(200, { buckets: [datasets] }),
    new TypeError("fetch failed"),
    json(200, { buckets: [datasets, results] }),
    refusal(404, "bucket_not_found"),
    json(200, { buckets: [] }),
  );
  const made = await agental.templates.get("tpl_0000000000000002");
  assert.deepEqual(made.info.buckets, [datasets]);
  const read = await made.buckets();
  assert.deepEqual(read, [datasets]);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["GET", "/v1/templates/tpl_0000000000000002/buckets", undefined]);

  // The API refuses a field it does not take, so a bucketId that was read is not sent. A lost answer is sent again.
  const whole = { buckets: [{ bucket: "datasets", readOnly: true, prefix: null }, { bucket: "results", prefix: "runs/{sandbox}" }] };
  assert.deepEqual(await made.setBuckets([...read, { bucket: "results", prefix: "runs/{sandbox}" }]), [datasets, results]);
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["PUT", "/v1/templates/tpl_0000000000000002/buckets", whole]);
  assert.deepEqual(sent[3]?.body, whole);
  // What the template says of itself follows, and a refusal leaves it as it was.
  assert.deepEqual(made.info.buckets, [datasets, results]);
  await assert.rejects(made.setBuckets([{ bucket: "gone" }]), (error: unknown) => error instanceof ApiError && error.status === 404 && error.code === "bucket_not_found");
  assert.deepEqual(made.info.buckets, [datasets, results]);

  assert.deepEqual(await made.setBuckets([]), []);
  assert.deepEqual(sent[5]?.body, { buckets: [] });
  assert.deepEqual(made.info.buckets, []);
});

test("a sandbox's readings, every sandbox's at one moment and how many were running are asked for with what was given", async () => {
  const read: SandboxMetrics = {
    sandboxId: "sbx_0123456789abcdef",
    since: "2026-10-14T15:00:00.000Z",
    until: "2026-10-14T16:00:00.000Z",
    stepSeconds: 60,
    keptDays: 15,
    points: [reading({ cpuUtilization: null })],
    complete: false,
  };
  const moment: MetricsAtMoment = {
    at: "2026-10-14T09:35:00.000Z",
    sandboxes: [
      { sandboxId: "sbx_0123456789abcdef", name: "agent-1", size: "small", reading: reading() },
      { sandboxId: "sbx_stopped000000000", name: "agent-2", size: "medium", reading: null },
    ],
    complete: false,
  };
  const counted: RunningOverTime = { since: "2026-10-13T16:00:00.000Z", until: "2026-10-14T16:00:00.000Z", stepSeconds: 300, points: [{ at: "2026-10-14T16:00:00.000Z", running: 2 }] };
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, read),
    json(200, read),
    json(200, moment),
    json(200, moment),
    json(200, counted),
    json(200, counted),
    refusal(501, "metrics_unavailable"),
    refusal(501, "metrics_unavailable"),
    refusal(503, "metrics_unreadable"),
    refusal(400, "invalid_request"),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");

  // With nothing given nothing is asked for, and the API reads the stretch it reads by itself.
  assert.deepEqual(await box.metrics(), read);
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", "/v1/sandboxes/sbx_0123456789abcdef/metrics"]);
  // A Date is sent as the moment it is, and a string as it was given.
  const some = await box.metrics({ since: new Date("2026-10-14T15:00:00Z"), until: "2026-10-14T16:00:00+00:00", stepSeconds: 60 });
  assert.equal(sent[2]?.path, "/v1/sandboxes/sbx_0123456789abcdef/metrics?since=2026-10-14T15%3A00%3A00.000Z&until=2026-10-14T16%3A00%3A00%2B00%3A00&stepSeconds=60");
  // A figure the server did not have is null, and a server that did not answer is said as the API said it.
  assert.equal(some.points[0]?.cpuUtilization, null);
  assert.equal(some.points[0]?.memoryUsedBytes, 536_870_912);
  assert.equal(some.complete, false);

  const now = await agental.metrics();
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["GET", "/v1/metrics"]);
  assert.equal(now.sandboxes[0]?.reading?.cpuUtilization, 0.25);
  // A sandbox that was stopped then has no reading.
  assert.equal(now.sandboxes[1]?.reading, null);
  assert.equal(now.complete, false);
  await agental.metrics({ at: new Date("2026-10-14T09:35:00Z") });
  assert.equal(sent[4]?.path, "/v1/metrics?at=2026-10-14T09%3A35%3A00.000Z");

  assert.deepEqual(await agental.runningOverTime(), counted);
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["GET", "/v1/metrics/running"]);
  await agental.runningOverTime({ since: "2026-10-13T16:00:00Z", until: new Date("2026-10-14T16:00:00Z"), stepSeconds: 300 });
  assert.equal(sent[6]?.path, "/v1/metrics/running?since=2026-10-13T16%3A00%3A00Z&until=2026-10-14T16%3A00%3A00.000Z&stepSeconds=300");

  // Where sandboxes are not read the API says so. Servers that did not answer are not asked again by the SDK.
  await assert.rejects(box.metrics(), (error: unknown) => error instanceof ApiError && error.status === 501 && error.code === "metrics_unavailable");
  await assert.rejects(agental.metrics(), (error: unknown) => error instanceof ApiError && error.status === 501 && error.code === "metrics_unavailable");
  await assert.rejects(box.metrics(), (error: unknown) => error instanceof ApiError && error.status === 503 && error.code === "metrics_unreadable");
  assert.equal(sent.length, 10);
  await assert.rejects(agental.runningOverTime({ since: "2026-10-14T16:00:00Z", until: "2026-10-14T15:00:00Z" }), (error: unknown) => error instanceof ApiError && error.status === 400);
});

function collector(changes: Partial<Telemetry> = {}): Telemetry {
  return {
    endpoint: "https://otlp.example.com",
    headers: ["x-key"],
    lastExportAt: null,
    lastError: null,
    createdAt: "2026-10-14T09:00:00.000Z",
    updatedAt: "2026-10-14T09:00:00.000Z",
    ...changes,
  };
}

test("a collector is read, set, tried and removed by calls of their own", async () => {
  const failed = collector({ lastExportAt: "2026-10-14T09:01:00.000Z", lastError: { message: "The collector answered 403.", status: 403, at: "2026-10-14T09:02:00.000Z" } });
  const tried: TelemetryTest = { ok: false, status: 401, message: "The collector answered 401." };
  const { agental, sent } = scripted(
    json(200, { telemetry: null }),
    json(200, { telemetry: collector() }),
    new TypeError("fetch failed"),
    json(200, { telemetry: collector({ headers: [] }) }),
    json(200, { telemetry: failed }),
    json(200, tried),
    new TypeError("fetch failed"),
    new Response(null, { status: 204 }),
    refusal(404, "not_found"),
    refusal(501, "telemetry_unavailable"),
  );

  // None is set at first.
  assert.equal(await agental.getTelemetry(), null);
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["GET", "/v1/telemetry", undefined]);

  // The headers' values are sent, and only their names come back.
  assert.deepEqual(await agental.setTelemetry({ endpoint: "https://otlp.example.com", headers: { "x-key": "secret" } }), collector());
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", "/v1/telemetry", { endpoint: "https://otlp.example.com", headers: { "x-key": "secret" } }]);
  // Without headers none are sent. A set whose answer is lost is sent again: setting a collector twice does what
  // setting it once does.
  assert.deepEqual((await agental.setTelemetry({ endpoint: "https://otlp.example.com" })).headers, []);
  assert.deepEqual([sent[2]?.method, sent[2]?.body, sent[3]?.body], ["PUT", { endpoint: "https://otlp.example.com" }, { endpoint: "https://otlp.example.com" }]);

  // How the last export went is said as the API said it.
  const read = await agental.getTelemetry();
  assert.equal(read?.lastExportAt, "2026-10-14T09:01:00.000Z");
  assert.deepEqual(read?.lastError, { message: "The collector answered 403.", status: 403, at: "2026-10-14T09:02:00.000Z" });

  // A try sends nothing of the caller's, and a collector that refused it is an answer, not an error.
  assert.deepEqual(await agental.testTelemetry(), tried);
  assert.deepEqual([sent[5]?.method, sent[5]?.path, sent[5]?.body], ["POST", "/v1/telemetry/test", undefined]);
  // One whose answer is lost is not sent again, because each try sends the collector an export.
  await assert.rejects(agental.testTelemetry(), ConnectionError);
  assert.equal(sent.length, 7);

  await agental.deleteTelemetry();
  assert.deepEqual([sent[7]?.method, sent[7]?.path, sent[7]?.body], ["DELETE", "/v1/telemetry", undefined]);
  // When none is set there is nothing to remove, and the API says so.
  await assert.rejects(agental.deleteTelemetry(), (error: unknown) => error instanceof ApiError && error.status === 404 && error.code === "not_found");
  // Where nothing is sent to a collector the API says that too.
  await assert.rejects(agental.getTelemetry(), (error: unknown) => error instanceof ApiError && error.status === 501 && error.code === "telemetry_unavailable");
  assert.equal(sent.length, 10);
});

test("billing is read, and a top-up or a plan is bought by the checkout call, which is never sent twice", async () => {
  const standing: Billing = {
    provider: "stripe",
    testMode: true,
    enforced: true,
    needsPlan: false,
    autoReload: null,
    canAutoReload: true,
    status: "active",
    plan: { id: "business", dollarsPerMonth: 500, includedMicros: 0, runningUnits: 1000, freeBurstUnits: 400, sizes: ["tiny", "small", "medium", "large"], people: null, forSale: true, billing: "postpaid", usageFeePercent: 10, minimumFeeMicros: 500_000_000 },
    period: { start: "2026-10-01T00:00:00.000Z", end: "2026-11-01T00:00:00.000Z" },
    free: null,
    includedMicros: 500_000_000,
    usedMicros: 2_000_000_000,
    mailMicros: 0,
    topUpMicros: 215_000_000,
    cancelAtPeriodEnd: false,
    canRun: true,
    reason: null,
    lapse: null,
    sponsored: null,
    stoppedMicros: 0,
    stoppedStorage: { microsPerGbMonth: 50_000, freeDays: 14, storedBytes: 0, freeStoredBytes: 0, stoppedSandboxes: 0, maxStoppedSandboxes: null, keepsMemory: true },
    snapshotMicros: 0,
    bucketMicros: 0,
    burstMicros: 0,
    carriedMicros: 0,
    postpaid: { creditsMicros: 40_000_000, invoicedMicros: 1_960_000_000, usageFeeMicros: 0, totalMicros: 1_960_000_000 },
  };
  const prices = {
    topUps: [{ id: "topup500", dollars: 500, micros: 537_000_000, bonusMicros: 37_000_000, bonusPercent: 7.4 }],
    topUpRange: { minDollars: 15, maxDollars: 100_000 },
    topUpBonus: { fromDollars: 200, fromPercent: 2, toDollars: 10_000, toPercent: 25 },
    // Retired, and still sent by the API: the client does not model it.
    volumeDiscount: [{ fromMicros: 0, percent: 0 }],
  };
  // The API still sends the retired discount and sandboxesAtOnce, and the plan's burst in the shape tiers had.
  const sentBilling = {
    ...standing,
    plan: { ...standing.plan, sandboxesAtOnce: 1000, burst: { tier: 2, perQuarterMb: 65_536, perHourMb: 196_608 } },
    discount: { micros: 0, percent: 0, next: null },
    sandboxesAtOnce: 1000,
  };
  const { agental, sent } = scripted(
    json(200, prices),
    json(200, sentBilling),
    json(200, { url: "https://pay.example/topup777", changed: false }),
    new TypeError("fetch failed"),
    json(200, { url: null, changed: true }),
  );

  const read = await agental.prices();
  assert.deepEqual([read.topUps, read.topUpRange, read.topUpBonus], [prices.topUps, prices.topUpRange, prices.topUpBonus]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/billing/plans"]);
  const billing = await agental.billing();
  assert.deepEqual([billing.plan?.runningUnits, billing.topUpMicros, billing.usedMicros], [1000, standing.topUpMicros, standing.usedMicros]);
  // Business is billed after the month: its plan says so, and postpaid what the month's invoice comes to so far.
  assert.deepEqual([billing.plan?.billing, billing.plan?.usageFeePercent, billing.plan?.people, billing.postpaid?.totalMicros], ["postpaid", 10, null, 1_960_000_000]);
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", "/v1/billing"]);

  assert.deepEqual(await agental.checkout({ topUp: 777 }), { url: "https://pay.example/topup777", changed: false });
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["POST", "/v1/billing/checkout", { topUp: 777 }]);
  // A checkout whose answer is lost is not sent again: a plan change is made at once.
  await assert.rejects(agental.checkout({ plan: "pro" }), ConnectionError);
  assert.equal(sent.length, 4);
  assert.deepEqual(await agental.checkout({ plan: "pro" }), { url: null, changed: true });
});

test("on the free plan, billing says whether a card is saved, and the checkout call saves one", async () => {
  const standing: Billing = {
    provider: "stripe",
    testMode: true,
    enforced: true,
    needsPlan: true,
    autoReload: null,
    canAutoReload: false,
    status: "none",
    plan: { id: "free", dollarsPerMonth: 0, includedMicros: 0, runningUnits: 20, freeBurstUnits: 20, sizes: ["tiny", "small"], people: 1, forSale: true, billing: "prepaid", usageFeePercent: 0, minimumFeeMicros: 0 },
    period: { start: "2026-11-01T00:00:00.000Z", end: "2026-12-01T00:00:00.000Z" },
    free: { cardSaved: false, paid: false, unpaidUnits: 2, allowanceMicros: 0, allowanceUsedMicros: 0 },
    includedMicros: 0,
    usedMicros: 0,
    mailMicros: 0,
    topUpMicros: 0,
    cancelAtPeriodEnd: false,
    canRun: false,
    reason: "billing_required",
    lapse: null,
    sponsored: null,
    stoppedMicros: 0,
    stoppedStorage: { microsPerGbMonth: 50_000, freeDays: 14, storedBytes: 0, freeStoredBytes: 0, stoppedSandboxes: 0, maxStoppedSandboxes: 5, keepsMemory: false },
    snapshotMicros: 0,
    bucketMicros: 0,
    burstMicros: 0,
    carriedMicros: 0,
    postpaid: null,
  };
  const { agental, sent } = scripted(json(200, standing), json(200, { url: "https://pay.example/card", changed: false }), refusal(409, "card_saved"));
  const billing = await agental.billing();
  assert.deepEqual([billing.plan?.id, billing.free, billing.needsPlan, billing.reason], ["free", { cardSaved: false, paid: false, unpaidUnits: 2, allowanceMicros: 0, allowanceUsedMicros: 0 }, true, "billing_required"]);
  assert.deepEqual(await agental.checkout({ card: true }), { url: "https://pay.example/card", changed: false });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/billing/checkout", { card: true }]);
  await assert.rejects(agental.checkout({ card: true }), (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "card_saved");
});

test("the auto-reload is set and turned off by one call, which sends the dollars or null", async () => {
  const { agental, sent } = scripted(json(200, { autoReload: { dollars: 50 } }), json(200, { autoReload: null }));
  assert.deepEqual(await agental.setAutoReload(50), { autoReload: { dollars: 50 } });
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["PUT", "/v1/billing/auto-reload", { dollars: 50 }]);
  assert.deepEqual(await agental.setAutoReload(null), { autoReload: null });
  assert.deepEqual(sent[1]?.body, { dollars: null });
});

test("the invoices are read a page at a time, and every one in turn; the card in one call", async () => {
  const invoice = (id: string) => ({
    id,
    number: `AG-${id}`,
    createdAt: "2026-11-09T10:00:00.000Z",
    status: "paid",
    description: "agental credits",
    currency: "usd",
    totalMicros: 100_000_000,
    taxMicros: 0,
    amountPaidMicros: 100_000_000,
    pageUrl: null,
    pdfUrl: null,
  });
  const card = { card: { brand: "visa", last4: "4242", expMonth: 8, expYear: 2028, wallet: null } };
  const { agental, sent } = scripted(
    json(200, { invoices: [invoice("in_2")], next: "in_2" }),
    json(200, { invoices: [invoice("in_2")], next: "in_2" }),
    // A page may come back empty, drafts being left out, and still have a next.
    json(200, { invoices: [], next: "in_x" }),
    json(200, { invoices: [invoice("in_1")], next: null }),
    json(200, card),
    json(200, { details: { email: "billing@example.com", name: "Example Ltd", address: null, taxIds: [{ type: "eu_vat", value: "BG123456789", verification: "verified" }] } }),
    new Response(new Uint8Array([0x25, 0x50, 0x44, 0x46]), { status: 200, headers: { "content-type": "application/pdf" } }),
  );
  const page = await agental.invoices({ limit: 1 });
  assert.deepEqual([page.invoices.map((one) => one.id), page.next], [["in_2"], "in_2"]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/billing/invoices?limit=1"]);
  const all: string[] = [];
  for await (const one of agental.allInvoices({ limit: 1 })) {
    all.push(one.id);
  }
  assert.deepEqual(all, ["in_2", "in_1"]);
  assert.equal(sent[2]?.path, "/v1/billing/invoices?limit=1&startingAfter=in_2");
  assert.equal(sent[3]?.path, "/v1/billing/invoices?limit=1&startingAfter=in_x");
  assert.deepEqual(await agental.card(), card);
  assert.deepEqual([sent[4]?.method, sent[4]?.path], ["GET", "/v1/billing/card"]);
  const details = await agental.billingDetails();
  assert.equal(details.details?.taxIds[0]?.value, "BG123456789");
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["GET", "/v1/billing/details"]);
  // agental's invoice or credit note, by its number, as the bytes of its PDF.
  assert.deepEqual([...(await agental.invoicePdf("1000000042"))], [0x25, 0x50, 0x44, 0x46]);
  assert.deepEqual([sent[6]?.method, sent[6]?.path, sent[6]?.headers.get("accept")], ["GET", "/v1/billing/invoices/1000000042/pdf", "application/pdf"]);
});

test("a desktop is turned on with the screen it is given, read and turned off, each by the call the API has for it", async () => {
  const on = { enabled: true, enabledAt: "2026-10-14T08:00:00.000Z", running: true, width: 1280, height: 800, display: ":0", url: "https://3f9c2a17b8d04e6a51c0.agental.site/vnc.html?autoconnect=1&resize=scale&reconnect=1" };
  const off = { enabled: false, enabledAt: null, running: false, width: null, height: null, display: null, url: null };
  const { agental, sent } = scripted(json(200, sandbox()), json(200, on), json(200, { ...on, width: 1920, height: 1080 }), json(200, on), json(200, off), refusal(409, "desktop_unavailable"));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");

  // With no size, no body is sent, and the API gives the screen the size it has or a new one's.
  assert.equal((await box.desktop.on()).url, on.url);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", "/v1/sandboxes/sbx_0123456789abcdef/desktop", undefined]);
  assert.equal((await box.desktop.on({ width: 1920, height: 1080 })).width, 1920);
  assert.deepEqual([sent[2]?.method, sent[2]?.body], ["PUT", { width: 1920, height: 1080 }]);

  assert.equal((await box.desktop.get()).display, ":0");
  assert.equal(sent[3]?.method, "GET");
  assert.equal((await box.desktop.off()).enabled, false);
  assert.equal(sent[4]?.method, "DELETE");

  // A machine that has no desktop is said as the API said it.
  await assert.rejects(() => box.desktop.on(), (error: unknown) => error instanceof ApiError && error.code === "desktop_unavailable");
});

test("a browser is turned on with or without a window, read and turned off, each by the call the API has for it", async () => {
  const on = { enabled: true, enabledAt: "2026-10-14T08:00:00.000Z", running: true, headless: true, cdpUrl: "wss://3f9c2a17b8d04e6a51c0.agental.site/devtools/browser", localCdpUrl: "http://127.0.0.1:9222" };
  const off = { enabled: false, enabledAt: null, running: false, headless: null, cdpUrl: null, localCdpUrl: null };
  const { agental, sent } = scripted(json(200, sandbox()), json(200, on), json(200, { ...on, headless: false }), json(200, on), json(200, off), refusal(409, "desktop_not_running"));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");

  // With nothing said, no body is sent, and the API says whether Chrome has a window.
  assert.equal((await box.browser.on()).cdpUrl, on.cdpUrl);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", "/v1/sandboxes/sbx_0123456789abcdef/browser", undefined]);
  assert.equal((await box.browser.on({ headless: false })).headless, false);
  assert.deepEqual([sent[2]?.method, sent[2]?.body], ["PUT", { headless: false }]);

  assert.equal((await box.browser.get()).localCdpUrl, "http://127.0.0.1:9222");
  assert.equal(sent[3]?.method, "GET");
  assert.equal((await box.browser.off()).enabled, false);
  assert.equal(sent[4]?.method, "DELETE");

  // A browser that cannot be on the desktop is said as the API said it.
  await assert.rejects(() => box.browser.on({ headless: false }), (error: unknown) => error instanceof ApiError && error.code === "desktop_not_running");
});

test("the screen is pictured as bytes, and the pointer and the keyboard are each used by one call that is never sent twice", async () => {
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
  const done = (): Response => new Response(null, { status: 204 });
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, { mediaType: "image/png", width: 1280, height: 800, base64: Buffer.from(png).toString("base64") }),
    done(),
    done(),
    done(),
    done(),
    done(),
    done(),
    done(),
    new Response("<html>bad gateway</html>", { status: 502 }),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const at = "/v1/sandboxes/sbx_0123456789abcdef/desktop";

  assert.deepEqual(await box.desktop.screenshot(), png);
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", `${at}/screenshot?encoding=base64`]);

  await box.desktop.click(640, 400);
  await box.desktop.click(640, 400, { button: "right", count: 2 });
  await box.desktop.move(0, 799);
  await box.desktop.drag({ x: 10, y: 20 }, { x: 300, y: 400 });
  await box.desktop.scroll(640, 400, { dy: -3 });
  await box.desktop.type("hello, world");
  await box.desktop.key("ctrl+l");
  assert.deepEqual(
    sent.slice(2).map((call) => [call.method, call.path.slice(at.length), call.body]),
    [
      ["POST", "/click", { x: 640, y: 400 }],
      ["POST", "/click", { x: 640, y: 400, button: "right", count: 2 }],
      ["POST", "/move", { x: 0, y: 799 }],
      ["POST", "/drag", { from: { x: 10, y: 20 }, to: { x: 300, y: 400 } }],
      ["POST", "/scroll", { x: 640, y: 400, dy: -3 }],
      ["POST", "/type", { text: "hello, world" }],
      ["POST", "/key", { keys: "ctrl+l" }],
    ],
  );

  // A click a proxy cut off may have been made, so it is not made again: the error is the caller's to go by.
  await assert.rejects(() => box.desktop.click(1, 1), ProxyError);
  assert.equal(sent.length, 10);
});

test("a picture of the screen is asked for as the options say, the clipboard is read and written, and links are made, listed and taken away", async () => {
  const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
  const shot = { mediaType: "image/jpeg", width: 320, height: 200, region: { x: 100, y: 50, width: 640, height: 400 }, base64: Buffer.from(jpeg).toString("base64") };
  const link = { id: "dln_4f1c2a9b0d3e7c55", access: "view", url: "https://8c41e07d2b9f6a1355de.routes.test/vnc.html?autoconnect=1&resize=scale&reconnect=1&view_only=1", createdAt: "2026-10-14T10:00:00.000Z", expiresAt: "2026-10-14T10:10:00.000Z", cutOnExpiry: true };
  const done = (): Response => new Response(null, { status: 204 });
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, shot),
    json(200, shot),
    json(200, { text: "copied — 世界" }),
    done(),
    json(201, link),
    json(200, { links: [link] }),
    done(),
    new Response("<html>bad gateway</html>", { status: 502 }),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const at = "/v1/sandboxes/sbx_0123456789abcdef/desktop";

  const options = { format: "jpeg", quality: 60, region: { x: 100, y: 50, width: 640, height: 400 }, scale: 0.5, cursor: false } as const;
  assert.deepEqual(await box.desktop.screenshot(options), jpeg);
  const asked = new URL(sent[1]?.path ?? "", "https://agental.test");
  assert.equal(asked.pathname, `${at}/screenshot`);
  assert.deepEqual(Object.fromEntries(asked.searchParams), { encoding: "base64", format: "jpeg", quality: "60", scale: "0.5", cursor: "false", x: "100", y: "50", width: "640", height: "400" });
  // With what the picture is of, for a caller that maps a point of it back to the screen.
  assert.deepEqual(await box.desktop.screenshotBase64(options), shot);

  assert.equal(await box.desktop.clipboard(), "copied — 世界");
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["GET", `${at}/clipboard`]);
  await box.desktop.setClipboard("a long text");
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["PUT", `${at}/clipboard`, { text: "a long text" }]);

  assert.deepEqual(await box.desktop.createLink({ access: "view" }), link);
  assert.deepEqual([sent[5]?.method, sent[5]?.path, sent[5]?.body], ["POST", `${at}/links`, { access: "view" }]);
  assert.deepEqual(await box.desktop.links(), [link]);
  await box.desktop.deleteLink(link.id);
  assert.deepEqual([sent[7]?.method, sent[7]?.path], ["DELETE", `${at}/links/${link.id}`]);

  // A link a proxy cut off may have been made, so it is not made again: the error is the caller's to go by.
  await assert.rejects(() => box.desktop.createLink({ access: "control", expiresIn: 3600, cutOnExpiry: false }), ProxyError);
  assert.deepEqual(sent[8]?.body, { access: "control", expiresIn: 3600, cutOnExpiry: false });
  assert.equal(sent.length, 9);
});

test("the desktop's tree is asked for as the options say, and only what was given is sent", async () => {
  const tree = {
    windows: [{ index: 0, program: "Thunar", title: "root - Thunar", bounds: { x: 0, y: 27, width: 650, height: 514 }, active: true }],
    elements: [{ index: 0, window: 0, role: "push button", name: "Home", bounds: { x: 120, y: 85, width: 37, height: 35 }, states: ["focused"] }],
    truncated: false,
  };
  const { agental, sent } = scripted(json(200, sandbox()), json(200, tree), json(200, tree));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const at = "/v1/sandboxes/sbx_0123456789abcdef/desktop/tree";
  assert.deepEqual(await box.desktop.tree(), tree);
  assert.equal(new URL(sent[1]?.path ?? "", "https://agental.test").search, "");
  assert.deepEqual(await box.desktop.tree({ window: "Thunar", query: "home", limit: 50 }), tree);
  const asked = new URL(sent[2]?.path ?? "", "https://agental.test");
  assert.equal(asked.pathname, at);
  assert.deepEqual(Object.fromEntries(asked.searchParams), { window: "Thunar", query: "home", limit: "50" });
});

/** Runs with these environment variables set, or unset where undefined, and puts back what was there. */
async function withEnvironment(changes: Record<string, string | undefined>, run: () => Promise<void> | void): Promise<void> {
  const kept = Object.fromEntries(Object.keys(changes).map((name) => [name, process.env[name]]));
  const set = (values: Record<string, string | undefined>) => {
    for (const [name, value] of Object.entries(values)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  };
  set(changes);
  try {
    await run();
  } finally {
    set(kept);
  }
}

// A controller outside Agental can use an environment key or its own saved sign-in.
// The test runner itself can be in a VM. Set this context only for controller tests.
const outsideSandbox = { AGENTAL_SANDBOX_ID: undefined, AGENTAL_SANDBOX_TOKEN: undefined };

test("an external CI controller uses the job key and says where one comes from when missing", async () => {
  const nowhere = mkdtempSync(path.join(os.tmpdir(), "agental-sdk-"));
  try {
    await withEnvironment({ ...outsideSandbox, GITHUB_ACTIONS: "true", AGENTAL_API_KEY: undefined, AGENTAL_API_URL: "https://api.test", XDG_CONFIG_HOME: nowhere }, async () => {
      assert.throws(() => new Agental(), /AGENTAL_API_KEY.*npx agental@latest/);
      process.env["AGENTAL_API_KEY"] = "key_from_env";
      const controller = new Agental({ fetch: async (url, init) => {
        assert.equal(String(url), "https://api.test/v1/sandboxes?limit=200");
        assert.equal(new Headers(init?.headers).get("authorization"), "Bearer key_from_env");
        return json(200, { sandboxes: [] });
      } });
      assert.deepEqual(await controller.sandboxes.list(), []);
    });
  } finally {
    rmSync(nowhere, { recursive: true, force: true });
  }
});

test("with no key given, a client uses the one the agental command signed in with, for that API alone", async () => {
  const config = mkdtempSync(path.join(os.tmpdir(), "agental-sdk-"));
  mkdirSync(path.join(config, "agental"));
  writeFileSync(path.join(config, "agental", "credentials.json"), JSON.stringify({ apiUrl: "http://127.0.0.1:8742", apiKey: "ag_signed_in_here" }));
  const asked: Array<{ url: string; authorization: string | null }> = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    asked.push({ url: String(input), authorization: new Headers(init?.headers).get("authorization") });
    return new Response(JSON.stringify({ sandboxes: [] }), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof globalThis.fetch;
  try {
    await withEnvironment({ ...outsideSandbox, AGENTAL_API_KEY: undefined, AGENTAL_API_URL: undefined, XDG_CONFIG_HOME: config }, async () => {
      await new Agental({ fetch }).sandboxes.list();
      assert.deepEqual(asked.at(-1), { url: "http://127.0.0.1:8742/v1/sandboxes?limit=200", authorization: "Bearer ag_signed_in_here" });

      // A key given is the one used, at agental.io unless the API is named too.
      await new Agental({ fetch, apiKey: "ag_given" }).sandboxes.list();
      assert.deepEqual(asked.at(-1), { url: "https://agental.io/v1/sandboxes?limit=200", authorization: "Bearer ag_given" });

      // The kept key goes to its own API and no other.
      process.env["AGENTAL_API_URL"] = "https://other.example";
      assert.throws(() => new Agental({ fetch }), /No API key/);
    });
  } finally {
    rmSync(config, { recursive: true, force: true });
  }
});

test("a CI job with either guest marker cannot use an implicit key or a saved sign-in", async () => {
  const config = mkdtempSync(path.join(os.tmpdir(), "agental-sdk-"));
  mkdirSync(path.join(config, "agental"));
  writeFileSync(path.join(config, "agental", "credentials.json"), JSON.stringify({ apiUrl: "https://api.test", apiKey: "ag_saved" }));
  const id = "sbx_job";
  const token = `ags_${id}.1.synthetic`;
  try {
    for (const [sandboxId, runToken] of [[id, undefined], [undefined, token], [id, token]]) {
      await withEnvironment({
        GITHUB_ACTIONS: "true", XDG_CONFIG_HOME: config, AGENTAL_API_URL: "https://api.test",
        AGENTAL_SANDBOX_ID: sandboxId, AGENTAL_SANDBOX_TOKEN: runToken, AGENTAL_API_KEY: "ag_job",
      }, () => {
        assert.throws(() => new Agental(), /SandboxSelf/);
        delete process.env.AGENTAL_API_KEY;
        assert.throws(() => new Agental(), /SandboxSelf/);
        if (!sandboxId || !runToken) assert.throws(() => new SandboxSelf(), /AGENTAL_SANDBOX_TOKEN/);
      });
    }
  } finally {
    rmSync(config, { recursive: true, force: true });
  }
});

test("a guest Guild client uses the run token and does not switch identities on refusal", async () => {
  const token = "ags_sbx_job.1.synthetic";
  await withEnvironment({
    GITHUB_ACTIONS: "true", AGENTAL_API_URL: "https://api.test", AGENTAL_SANDBOX_ID: "sbx_job",
    AGENTAL_SANDBOX_TOKEN: token, AGENTAL_API_KEY: "ag_job", AGENTAL_GUILD_TOKEN: "agg_outside.synthetic",
  }, async () => {
    const sent: Request[] = [];
    const agent = new Agental({
      apiKey: process.env.AGENTAL_SANDBOX_TOKEN, baseUrl: process.env.AGENTAL_API_URL,
      fetch: async (url, init) => {
        sent.push(new Request(url, init));
        return sent.length === 1 ? json(200, { guilds: [] }) : refusal(401, "unauthorized");
      },
    });
    assert.deepEqual(await agent.guilds.mine(), []);
    await assert.rejects(agent.guilds.mine(), ApiError);
    assert.equal(sent.length, 2);
    assert.ok(sent.every((r) => r.url === "https://api.test/v1/guilds/mine" && r.headers.get("authorization") === `Bearer ${token}`));
  });
});

test("a guild is made, attached, joined, listed, left and handed over by calls of their own", async () => {
  const guild = { id: "gld_1", name: "marketing", brief: "", roles: [{ name: "reviewer", seats: 2, onDelete: "release" }], form: [], templates: [], createdAt: "t", updatedAt: "t" };
  const member = { id: "gmb_1", name: "Atlas", role: "reviewer", answers: {}, holder: "sandbox", sandboxId: "sbx_1", joinedAt: "t" };
  const { agental, sent } = scripted(
    json(201, guild),
    json(200, { templateId: "tpl_1", roles: ["reviewer"] }),
    json(201, member),
    json(200, { members: [member] }),
    json(200, { guilds: [{ guild, rolesOpen: null, held: [member] }] }),
    json(200, { ...member, sandboxId: "sbx_2" }),
    new Response(null, { status: 204 }),
  );
  assert.equal((await agental.guilds.create({ name: "marketing", roles: [{ name: "reviewer", seats: 2 }] })).id, "gld_1");
  await agental.guilds.attach("marketing", "tpl_1", ["reviewer"]);
  assert.equal((await agental.guilds.join("marketing", { name: "Atlas", role: "reviewer" })).name, "Atlas");
  assert.equal((await agental.guilds.members("marketing")).length, 1);
  assert.equal((await agental.guilds.mine())[0]?.held[0]?.name, "Atlas");
  assert.equal((await agental.guilds.handOver("marketing", "gmb_1", "sbx_2")).sandboxId, "sbx_2");
  await agental.guilds.leave("marketing", "gmb_1");
  assert.deepEqual(
    sent.map((one) => [one.method, one.path, one.body]),
    [
      ["POST", "/v1/guilds", { name: "marketing", roles: [{ name: "reviewer", seats: 2 }] }],
      ["PUT", "/v1/guilds/marketing/templates/tpl_1", { roles: ["reviewer"] }],
      ["POST", "/v1/guilds/marketing/members", { name: "Atlas", role: "reviewer" }],
      ["GET", "/v1/guilds/marketing/members", undefined],
      ["GET", "/v1/guilds/mine", undefined],
      ["POST", "/v1/guilds/marketing/members/gmb_1/handover", { sandboxId: "sbx_2" }],
      ["DELETE", "/v1/guilds/marketing/members/gmb_1", undefined],
    ],
  );
});

test("role updates distinguish omission from clearing, and identity instructions are set and read", async () => {
  const role = { name: "reviewer", seats: 2, onDelete: "release" };
  const guild = { id: "gld_1", name: "shop", brief: "", roles: [role], form: [], templates: [], paused: null, createdAt: "t", updatedAt: "t" };
  const roleInstructions = "Check the tests.";
  const withRoleInstructions = { ...guild, roles: [{ ...role, instructions: roleInstructions }] };
  const member = { id: "gmb_1", name: "Atlas", role: "reviewer", answers: {}, holder: "sandbox", sandboxId: "sbx_1", joinedAt: "t" };
  const memberInstructions = "Check the payment tests first.";
  const withMemberInstructions = { ...member, instructions: memberInstructions };
  const { agental, sent } = scripted(
    json(201, withRoleInstructions),
    json(200, withRoleInstructions),
    json(200, guild),
    json(200, withMemberInstructions),
    json(200, { members: [withMemberInstructions] }),
    json(200, { guilds: [{ guild: withRoleInstructions, rolesOpen: null, held: [withMemberInstructions] }] }),
    json(200, member),
  );
  assert.equal((await agental.guilds.create({ name: "shop", roles: [{ name: "reviewer", instructions: roleInstructions }] })).roles[0]?.instructions, roleInstructions);
  assert.equal((await agental.guilds.update("shop", { roles: [{ name: "reviewer", seats: 2 }] })).roles[0]?.instructions, roleInstructions);
  assert.equal((await agental.guilds.update("shop", { roles: [{ name: "reviewer", instructions: "" }] })).roles[0]?.instructions, undefined);
  assert.deepEqual(await agental.guilds.setMemberInstructions("shop", member.id, memberInstructions), withMemberInstructions);
  assert.equal((await agental.guilds.members("shop"))[0]?.instructions, memberInstructions);
  const [mine] = await agental.guilds.mine();
  assert.equal(mine?.guild.roles[0]?.instructions, roleInstructions);
  assert.equal(mine?.held[0]?.instructions, memberInstructions);
  assert.deepEqual(await agental.guilds.setMemberInstructions("shop", member.id, ""), member);

  const memberPath = "/v1/guilds/shop/members/gmb_1/instructions";
  assert.deepEqual(sent.map((one) => [one.method, one.path, one.body]), [
    ["POST", "/v1/guilds", { name: "shop", roles: [{ name: "reviewer", instructions: roleInstructions }] }],
    ["PATCH", "/v1/guilds/shop", { roles: [{ name: "reviewer", seats: 2 }] }],
    ["PATCH", "/v1/guilds/shop", { roles: [{ name: "reviewer", instructions: "" }] }],
    ["PUT", memberPath, { instructions: memberInstructions }],
    ["GET", "/v1/guilds/shop/members", undefined],
    ["GET", "/v1/guilds/mine", undefined],
    ["PUT", memberPath, { instructions: "" }],
  ]);
});

test("a guild bucket binding is read, set and cleared by calls of their own", async () => {
  const empty = { binding: null, templates: null };
  const shared = {
    binding: { bucketId: "bkt_1", prefix: "results", region: "eu-central" },
    templates: [{ templateId: "tpl_1", access: "write", reason: null }],
  };
  const { agental, sent } = scripted(json(200, empty), json(200, shared), new Response(null, { status: 204 }));
  assert.deepEqual(await agental.guilds.bucket("shop"), empty);
  assert.deepEqual(await agental.guilds.setBucket("shop", { bucketId: "bkt_1", prefix: "results" }), shared);
  await agental.guilds.clearBucket("shop");
  assert.deepEqual(sent.map((one) => [one.method, one.path, one.body]), [
    ["GET", "/v1/guilds/shop/bucket", undefined],
    ["PUT", "/v1/guilds/shop/bucket", { bucketId: "bkt_1", prefix: "results" }],
    ["DELETE", "/v1/guilds/shop/bucket", undefined],
  ]);
});

test("file paths are sent with the answer and paged across the guild or for one request", async () => {
  const file = {
    id: "gfl_1", requestId: "gms_1", answerId: "gms_2", memberId: "gmb_1",
    bucketId: "bkt_1", path: "résumé.pdf", createdAt: "t",
  };
  const message = {
    id: "gms_2", seq: 2, channel: "general", from: { kind: "member", memberId: "gmb_1", name: "Atlas" },
    to: null, toRole: null, text: "Done.", createdAt: "t", kind: "answer", answers: "gms_1", request: null,
  };
  const { agental, sent } = scripted(
    json(201, message),
    json(200, { files: [file], nextCursor: "gfl_1" }),
    json(200, { files: [], nextCursor: null }),
    json(200, { files: [file], nextCursor: null }),
  );
  const answer = { as: "gmb_1", answers: "gms_1", retryKey: "reply-1", text: "Done.", files: [{ path: file.path }] };
  assert.deepEqual(await agental.guilds.post("shop", answer), message);
  const page = await agental.guilds.files("shop", { limit: 1 });
  assert.deepEqual(page, { files: [file], nextCursor: "gfl_1" });
  assert.deepEqual(await agental.guilds.files("shop", { cursor: page.nextCursor!, limit: 1 }), { files: [], nextCursor: null });
  assert.deepEqual(await agental.guilds.requestFiles("shop", "gms_1"), { files: [file], nextCursor: null });
  assert.deepEqual(sent.map((one) => [one.method, one.path, one.body]), [
    ["POST", "/v1/guilds/shop/channels/general/messages", answer],
    ["GET", "/v1/guilds/shop/files?limit=1", undefined],
    ["GET", "/v1/guilds/shop/files?cursor=gfl_1&limit=1", undefined],
    ["GET", "/v1/guilds/shop/requests/gms_1/files", undefined],
  ]);
});

test("a role is served by Claude Haiku in one call, and its runner taken away in another", async () => {
  const runner = { agent: "claude", model: "haiku", templateId: "tpl_1" };
  const guild = { id: "gld_1", name: "shop", brief: "", roles: [{ name: "reviewer", seats: 1, onDelete: "keep", runner }], form: [], templates: [], createdAt: "t", updatedAt: "t" };
  const { agental, sent } = scripted(json(200, guild), json(200, { ...guild, roles: [{ ...guild.roles[0], runner: null }] }));
  assert.deepEqual((await agental.guilds.setRunner("shop", "blog manager", { agent: "claude", model: "haiku", templateName: "guild-review" })).roles[0]?.runner, runner);
  assert.equal((await agental.guilds.deleteRunner("shop", "reviewer")).roles[0]?.runner, null);
  assert.deepEqual(
    sent.map((one) => [one.method, one.path, one.body]),
    [
      ["PUT", "/v1/guilds/shop/roles/blog%20manager/runner", { agent: "claude", model: "haiku", templateName: "guild-review" }],
      ["DELETE", "/v1/guilds/shop/roles/reviewer/runner", undefined],
    ],
  );
});

test("guarded identity instructions send the prior text and refuse a conflict", async () => {
  const member = { id: "gmb_1", name: "Atlas", role: "reviewer", answers: {}, holder: "sandbox", sandboxId: "sbx_1", joinedAt: "t" };
  const instructions = "Check the payment tests.";
  const { agental, sent } = scripted(
    json(200, { ...member, instructions }),
    refusal(409, "guild_member_instructions_conflict"),
    new Response("bad gateway", { status: 502 }),
  );
  const saved = await agental.guilds.setMemberInstructions("shop", member.id, instructions, { expectedInstructions: "" });
  assert.equal(saved.instructions, instructions);
  await assert.rejects(
    agental.guilds.setMemberInstructions("shop", member.id, "", { expectedInstructions: "old instructions" }),
    (error: unknown) => error instanceof ApiError && error.code === "guild_member_instructions_conflict",
  );
  await assert.rejects(
    agental.guilds.setMemberInstructions("shop", member.id, "", { expectedInstructions: instructions }),
    ProxyError,
  );

  const path = "/v1/guilds/shop/members/gmb_1/instructions";
  assert.deepEqual(sent.map((one) => [one.method, one.path, one.body]), [
    ["PUT", path, { instructions, expectedInstructions: "" }],
    ["PUT", path, { instructions: "", expectedInstructions: "old instructions" }],
    ["PUT", path, { instructions: "", expectedInstructions: instructions }],
  ]);
});

test("a guild update preview supplies the revision for a guarded edit", async () => {
  const baseRevision = "a".repeat(64);
  const revision = "b".repeat(64);
  const plan = {
    ok: true, baseRevision, changes: ["brief"], problems: [],
    guild: { brief: "Check the tests.", roles: [], form: [] },
  };
  const updated = {
    ...plan.guild, id: "gld_1", name: "shop", templates: [], paused: null,
    createdAt: "t", updatedAt: "t", revision,
  };
  const { agental, sent } = scripted(json(200, plan), json(200, updated), new Response("bad gateway", { status: 502 }));

  const change = { brief: "Check the tests." };
  const preview = await agental.guilds.planUpdate("shop", change);
  assert.deepEqual(preview, plan);
  assert.equal((await agental.guilds.update("shop", { ...change, expectedRevision: preview.baseRevision })).revision, revision);
  await assert.rejects(agental.guilds.update("shop", { ...change, expectedRevision: revision }), ProxyError);
  assert.deepEqual(sent.map((one) => [one.method, one.path, one.body]), [
    ["POST", "/v1/guilds/shop/plan", change],
    ["PATCH", "/v1/guilds/shop", { ...change, expectedRevision: baseRevision }],
    ["PATCH", "/v1/guilds/shop", { ...change, expectedRevision: revision }],
  ]);
});

test("a guild is planned with one call that makes nothing, and its problems come back as data, not as an error", async () => {
  const plan = {
    ok: false,
    problems: [{ field: "templates[0]", code: "template_not_found", message: "Your organization has no template \"writers\"." }],
    guild: { name: "shop", brief: "", roles: [{ name: "pm", seats: 1, onDelete: "keep", claimMinutes: null, postsPerMinute: null, postsTo: null }], form: [], templates: [] },
  };
  const { agental, sent } = scripted(json(200, plan));
  const answered = await agental.guilds.plan({ name: "shop", roles: [{ name: "pm", seats: 1 }], templates: [{ templateName: "writers" }] });
  assert.equal(answered.ok, false);
  assert.equal(answered.problems[0]?.code, "template_not_found");
  assert.equal(answered.guild.roles[0]?.onDelete, "keep");
  assert.deepEqual(sent.map((one) => [one.method, one.path, one.body]), [["POST", "/v1/guilds/plan", { name: "shop", roles: [{ name: "pm", seats: 1 }], templates: [{ templateName: "writers" }] }]]);
});

test("a ready-made guild is planned and made from its pattern by one call each, and the create's trigger secret comes back once", async () => {
  const plan = { ok: true, problems: [], guild: { name: "support-desk", brief: "", roles: [], form: [], templates: [], triggers: [{ name: "helpdesk", toRole: "triage" }] } };
  const made = {
    id: "gld_1",
    name: "support-desk",
    brief: "",
    roles: [],
    form: [],
    templates: [],
    paused: null,
    mail: null,
    createdAt: "t",
    updatedAt: "t",
    triggers: [{ trigger: { id: "gtr_1", name: "helpdesk", toRole: "triage", channel: "general", url: "https://agental.run/gtr_1", signature: "bearer", header: null, ratePerMinute: 10, signingSecretSet: false, events: null, createdAt: "t", rotatedAt: null }, secret: "s3cret" }],
  };
  const { agental, sent } = scripted(json(200, plan), json(201, made));
  assert.deepEqual((await agental.guilds.planFrom("support-desk", { templateName: "agents" })).guild.triggers, [{ name: "helpdesk", toRole: "triage" }]);
  const created = await agental.guilds.createFrom("support-desk", { templateName: "agents", monthlyCapMicros: null });
  assert.equal(created.triggers?.[0]?.secret, "s3cret");
  assert.deepEqual(
    sent.map((one) => [one.method, one.path, one.body]),
    [
      ["POST", "/v1/guilds/plan", { templateName: "agents", from: "support-desk" }],
      ["POST", "/v1/guilds", { templateName: "agents", monthlyCapMicros: null, from: "support-desk" }],
    ],
  );
});

test("a guild's messages are posted, read, confirmed, asked, taken, closed, noted and paused by calls of their own", async () => {
  const message = { id: "gms_1", seq: 1, channel: "general", from: { kind: "member", memberId: "gmb_1", name: "Atlas" }, to: null, toRole: "reviewer", text: "Review a1b2c3", createdAt: "t", kind: "request", answers: null, request: { open: true, claimedBy: null, claimedUntil: null, closedReason: null, answerId: null } };
  const guild = { id: "gld_1", name: "crew", brief: "", roles: [], form: [], templates: [], paused: "person", createdAt: "t", updatedAt: "t" };
  const { agental, sent } = scripted(
    json(200, { channels: [{ id: "gch_1", name: "general", latest: 0 }] }),
    json(201, message),
    json(200, { messages: [message], place: null }),
    json(200, { place: 1 }),
    json(200, { owed: [message], waiting: [], open: [] }),
    json(200, message),
    json(200, message),
    json(200, { text: "", updatedAt: null }),
    json(200, { text: "on it", updatedAt: "t" }),
    json(200, guild),
    json(200, { ...guild, paused: null }),
  );
  assert.equal((await agental.guilds.channels("crew"))[0]?.name, "general");
  assert.equal((await agental.guilds.post("crew", { as: "gmb_1", text: "Review a1b2c3", toRole: "reviewer", request: true, retryKey: "r-1" })).kind, "request");
  assert.equal((await agental.guilds.read("crew", { as: "gmb_2", wait: 30 })).messages.length, 1);
  assert.equal(await agental.guilds.confirm("crew", "gmb_2", 1), 1);
  assert.equal((await agental.guilds.requests("crew", { as: "gmb_2" })).owed.length, 1);
  await agental.guilds.claim("crew", "gms_1", "gmb_2");
  await agental.guilds.close("crew", "gms_1", { as: "gmb_1" });
  assert.equal((await agental.guilds.notes("crew", "gmb_1")).text, "");
  assert.equal((await agental.guilds.setNotes("crew", "gmb_1", "on it")).text, "on it");
  assert.equal((await agental.guilds.pause("crew")).paused, "person");
  assert.equal((await agental.guilds.resume("crew")).paused, null);
  assert.deepEqual(
    sent.map((one) => [one.method, one.path, one.body]),
    [
      ["GET", "/v1/guilds/crew/channels", undefined],
      ["POST", "/v1/guilds/crew/channels/general/messages", { as: "gmb_1", text: "Review a1b2c3", toRole: "reviewer", request: true, retryKey: "r-1" }],
      ["GET", "/v1/guilds/crew/channels/general/messages?as=gmb_2&wait=30", undefined],
      ["POST", "/v1/guilds/crew/channels/general/place", { as: "gmb_2", upTo: 1 }],
      ["GET", "/v1/guilds/crew/requests?as=gmb_2", undefined],
      ["POST", "/v1/guilds/crew/requests/gms_1/claim", { as: "gmb_2" }],
      ["POST", "/v1/guilds/crew/requests/gms_1/close", { as: "gmb_1" }],
      ["GET", "/v1/guilds/crew/members/gmb_1/notes", undefined],
      ["PUT", "/v1/guilds/crew/members/gmb_1/notes", { text: "on it" }],
      ["POST", "/v1/guilds/crew/pause", undefined],
      ["POST", "/v1/guilds/crew/resume", undefined],
    ],
  );
});

test("a webhook is taken for agental's only with the signature its secret gives its body", async () => {
  const body = JSON.stringify({ event: "sandbox.stopped", data: { id: "sbx_1" } });
  const signature = `sha256=${createHmac("sha256", "whsec_1").update(body).digest("hex")}`;
  assert.equal(await verifyWebhook(body, signature, "whsec_1"), true);
  assert.equal(await verifyWebhook(new TextEncoder().encode(body), signature, "whsec_1"), true);
  assert.equal(await verifyWebhook(`${body} `, signature, "whsec_1"), false);
  assert.equal(await verifyWebhook(body, signature, "whsec_2"), false);
  assert.equal(await verifyWebhook(body, signature.replace("sha256=", ""), "whsec_1"), false);
  assert.equal(await verifyWebhook(body, null, "whsec_1"), false);
});

function hook(changes: Partial<Webhook> = {}): Webhook {
  return {
    id: "wh_5b0e1d7c93a24f68",
    url: "https://example.com/hooks/agental",
    events: ["sandbox.stopped"],
    description: "build bot",
    createdAt: "2026-10-15T09:00:00.000Z",
    updatedAt: "2026-10-15T09:00:00.000Z",
    enabled: true,
    disabledAt: null,
    disabledReason: null,
    enabledAt: null,
    deliveries: [],
    ...changes,
  };
}

test("webhooks are listed, added, read, changed, given a new secret and deleted by calls of their own", async () => {
  const { agental, sent } = scripted(
    json(200, { webhooks: [hook()] }),
    json(201, hook({ signingSecret: "whsec_one" })),
    json(200, hook()),
    json(200, hook()),
    json(200, hook({ events: ["*"] })),
    json(200, hook({ signingSecret: "whsec_two" })),
    new Response(null, { status: 204 }),
  );

  assert.deepEqual(await agental.listWebhooks(), [hook()]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/webhooks"]);

  // The secret is in the answer to the create, the one time it is given.
  const made = await agental.createWebhook({ url: "https://example.com/hooks/agental", events: ["sandbox.stopped"], description: "build bot" });
  assert.equal(made.signingSecret, "whsec_one");
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/webhooks", { url: "https://example.com/hooks/agental", events: ["sandbox.stopped"], description: "build bot" }]);

  assert.deepEqual(await agental.getWebhook("wh_5b0e1d7c93a24f68"), hook());
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["GET", "/v1/webhooks/wh_5b0e1d7c93a24f68"]);

  assert.deepEqual(await agental.getWebhook("wh_5b0e1d7c93a24f68", { limit: 40, before: "dlv_001" }), hook());
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["GET", "/v1/webhooks/wh_5b0e1d7c93a24f68?limit=40&before=dlv_001"]);

  // Only what is changed is sent.
  assert.deepEqual((await agental.updateWebhook("wh_5b0e1d7c93a24f68", { events: ["*"] })).events, ["*"]);
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["PATCH", "/v1/webhooks/wh_5b0e1d7c93a24f68", { events: ["*"] }]);

  assert.equal((await agental.rotateWebhookSecret("wh_5b0e1d7c93a24f68")).signingSecret, "whsec_two");
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["POST", "/v1/webhooks/wh_5b0e1d7c93a24f68/rotate"]);

  await agental.deleteWebhook("wh_5b0e1d7c93a24f68");
  assert.deepEqual([sent[6]?.method, sent[6]?.path], ["DELETE", "/v1/webhooks/wh_5b0e1d7c93a24f68"]);
  assert.equal(sent.length, 7);
});

test("a webhook is turned off and on again by calls of their own, and says when and why it is off", async () => {
  const off = hook({ enabled: false, disabledAt: "2026-11-22T08:00:00.000Z", disabledReason: "Turned off by hand." });
  const { agental, sent } = scripted(json(200, off), json(200, hook({ enabledAt: "2026-11-23T08:00:00.000Z" })));

  const turnedOff = await agental.disableWebhook("wh_5b0e1d7c93a24f68");
  assert.deepEqual([turnedOff.enabled, turnedOff.disabledAt, turnedOff.disabledReason], [false, "2026-11-22T08:00:00.000Z", "Turned off by hand."]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["PATCH", "/v1/webhooks/wh_5b0e1d7c93a24f68", { enabled: false }]);

  const on = await agental.enableWebhook("wh_5b0e1d7c93a24f68");
  assert.deepEqual([on.enabled, on.enabledAt], [true, "2026-11-23T08:00:00.000Z"]);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PATCH", "/v1/webhooks/wh_5b0e1d7c93a24f68", { enabled: true }]);
  assert.equal(sent.length, 2);
});

function apiKey(changes: Partial<ApiKey> = {}): ApiKey {
  return {
    id: "key_38b536dc2eabdb52",
    name: "ci-github",
    prefix: "ag_1f2e3d4c5",
    createdAt: "2026-10-16T09:00:00.000Z",
    seesAll: false,
    preset: "ci",
    actions: ["sandbox.read", "sandbox.create", "exec"],
    sandboxIds: [],
    templateIds: ["tpl_coding_agent"],
    madeOnly: false,
    expiresAt: null,
    allowFrom: ["203.0.113.0/24"],
    lastUsedAt: null,
    lastUsedFrom: null,
    organizationId: "org_5f0c2a9e1b7d3c46",
    createdBy: "usr_ada",
    ...changes,
  };
}

test("API keys are listed, made, read, given new addresses, counted and deleted by calls of their own", async () => {
  const keyUsage: ApiKeyUsage = {
    apiKeyId: "key_38b536dc2eabdb52",
    createdAt: "2026-10-16T09:00:00.000Z",
    ageMs: 3_600_000,
    since: "2026-10-16T00:00:00.000Z",
    until: "2026-10-16T10:00:00.000Z",
    sandboxes: 2,
    seconds: 1800,
    listCostMicros: 9000,
    currency: "usd",
    cost: null,
    billing: "not_configured",
  };
  const { agental, sent } = scripted(
    json(200, { apiKeys: [apiKey()] }),
    json(201, { ...apiKey(), secret: "ag_1f2e3d4c5b6a" }),
    json(201, { ...apiKey({ preset: null, actions: ["email.read", "email.send"], sandboxIds: ["sbx_0123456789abcdef"], templateIds: [], expiresAt: "2026-11-15T00:00:00.000Z" }), secret: "ag_9e8d7c6b5a4f" }),
    json(200, apiKey()),
    json(200, apiKey({ allowFrom: [] })),
    json(200, keyUsage),
    new Response(null, { status: 204 }),
  );

  assert.deepEqual(await agental.apiKeys.list(), [apiKey()]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/api-keys"]);

  // The secret is in the answer to the create, the one time it is given, and only what was given is sent.
  const made = await agental.apiKeys.create({ name: "ci-github", preset: "ci", templateIds: ["tpl_coding_agent"], allowFrom: ["203.0.113.0/24"] });
  assert.equal(made.secret, "ag_1f2e3d4c5b6a");
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/api-keys", { name: "ci-github", preset: "ci", templateIds: ["tpl_coding_agent"], allowFrom: ["203.0.113.0/24"] }]);
  // A create is never sent again by itself: a second one would be a second key.
  assert.equal(sent[1]?.headers.get("idempotency-key"), null);

  // The actions named in place of a preset, and a Date for when it stops working.
  const mailOnly = await agental.apiKeys.create({
    name: "mail-agent",
    actions: ["email.read", "email.send"],
    sandboxIds: ["sbx_0123456789abcdef"],
    expiresAt: new Date("2026-11-15T00:00:00Z"),
  });
  assert.deepEqual(mailOnly.actions, ["email.read", "email.send"]);
  assert.deepEqual(sent[2]?.body, { name: "mail-agent", actions: ["email.read", "email.send"], sandboxIds: ["sbx_0123456789abcdef"], expiresAt: "2026-11-15T00:00:00.000Z" });

  assert.deepEqual(await agental.apiKeys.get("key_38b536dc2eabdb52"), apiKey());
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["GET", "/v1/api-keys/key_38b536dc2eabdb52"]);

  // An empty list is anywhere.
  assert.deepEqual((await agental.apiKeys.setAllowFrom("key_38b536dc2eabdb52", [])).allowFrom, []);
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["PUT", "/v1/api-keys/key_38b536dc2eabdb52/allow-from", { allowFrom: [] }]);

  assert.deepEqual(await agental.apiKeys.usage("key_38b536dc2eabdb52", { since: new Date("2026-10-16T00:00:00Z") }), keyUsage);
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["GET", "/v1/api-keys/key_38b536dc2eabdb52/usage?since=2026-10-16T00%3A00%3A00.000Z"]);

  await agental.apiKeys.delete("key_38b536dc2eabdb52");
  assert.deepEqual([sent[6]?.method, sent[6]?.path], ["DELETE", "/v1/api-keys/key_38b536dc2eabdb52"]);
  assert.equal(sent.length, 7);
});

test("a key's refusals come with the API's codes, and none is sent again", async () => {
  const { agental, sent } = scripted(
    refusal(401, "key_expired"),
    refusal(403, "key_address_forbidden"),
    refusal(403, "key_exceeds_caller"),
    refusal(400, "template_required"),
  );
  const refused = (status: number, code: string) => (error: unknown) => error instanceof ApiError && error.status === status && error.code === code;
  await assert.rejects(agental.apiKeys.list(), refused(401, "key_expired"));
  await assert.rejects(agental.apiKeys.get("key_38b536dc2eabdb52"), refused(403, "key_address_forbidden"));
  await assert.rejects(agental.apiKeys.create({ name: "wider", preset: "admin" }), refused(403, "key_exceeds_caller"));
  // A key limited to several templates, none of them the default, has to name one to make a sandbox.
  await assert.rejects(agental.sandboxes.create({ name: "where" }), refused(400, "template_required"));
  assert.equal(sent.length, 4);

  // A key is made with a preset or with actions, and a type that holds both is refused before anything is sent.
  // @ts-expect-error preset or actions, not both
  const both: Parameters<typeof agental.apiKeys.create>[0] = { name: "both", preset: "ci", actions: ["exec"] };
  assert.ok(both);
});

test("a create sends one region or the regions to try, regions() lists them, and a full region's refusal says where there is room", async () => {
  const full = json(409, { error: { code: "capacity_exceeded", message: "No room in eu.", regionsWithRoom: ["us"] } });
  const listed = json(200, { regions: [{ name: "eu", label: "Europe", about: "Servers in the EEA or the UK.", default: true, sizesWithRoom: ["small"] }] });
  const { agental, sent } = scripted(json(201, sandbox()), json(201, sandbox()), full, listed);
  await agental.sandboxes.create({ name: "one", region: "us" });
  assert.deepEqual(sent[0]?.body, { name: "one", region: "us" });
  await agental.sandboxes.create({ name: "two", region: ["eu", "us"] });
  assert.deepEqual(sent[1]?.body, { name: "two", regions: ["eu", "us"] });
  await assert.rejects(agental.sandboxes.create({ name: "three", region: "eu" }), (error: unknown) => error instanceof ApiError && error.code === "capacity_exceeded" && error.regionsWithRoom?.[0] === "us");
  const regions = await agental.regions();
  assert.deepEqual([regions[0]?.name, regions[0]?.default, sent.at(-1)?.path], ["eu", true, "/v1/regions"]);
});

test("SSH is turned on, read and off, and its keys listed, added and removed, each by the call the API has for it", async () => {
  const on = { enabled: true, enabledAt: "2026-10-26T08:00:00.000Z", address: "203.0.113.7:22041", host: "203.0.113.7", port: 22041, user: "root", hostKey: "ssh-ed25519 AAAAC3Nza" };
  const off = { enabled: false, enabledAt: null, address: null, host: null, port: null, user: null, hostKey: null };
  const key = { id: "3q2-7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", fingerprint: "SHA256:3q2+7w", type: "ssh-ed25519", comment: "me@laptop" };
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, on),
    json(200, on),
    json(200, { keys: [key] }),
    json(201, key),
    new Response(null, { status: 204 }),
    json(200, off),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const base = "/v1/sandboxes/sbx_0123456789abcdef/ssh";

  assert.equal((await box.ssh.on()).port, 22041);
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["PUT", base]);
  assert.equal((await box.ssh.get()).user, "root");
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["GET", base]);
  assert.deepEqual(await box.ssh.keys(), [key]);
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["GET", `${base}/keys`]);
  assert.equal((await box.ssh.addKey("ssh-ed25519 AAAAC3Nza me@laptop")).comment, "me@laptop");
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["POST", `${base}/keys`, { publicKey: "ssh-ed25519 AAAAC3Nza me@laptop" }]);
  await box.ssh.removeKey(key.id);
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["DELETE", `${base}/keys/${encodeURIComponent(key.id)}`]);
  assert.equal((await box.ssh.off()).enabled, false);
  assert.deepEqual([sent[6]?.method, sent[6]?.path], ["DELETE", base]);
});

test("a stuck sandbox is recovered by one call, never sent twice, with the burst fee it may pay and the one it paid", async () => {
  const recovered = new Response(JSON.stringify(sandbox({ status: "running" })), { status: 200, headers: { "content-type": "application/json", "agental-burst-fee": "1200" } });
  const { agental, sent } = scripted(json(200, sandbox({ status: "error" })), recovered);
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  await box.recover({ maxBurstFeeMicros: 5000 });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.headers.get("agental-max-burst-fee")], ["POST", "/v1/sandboxes/sbx_0123456789abcdef/recover", "5000"]);
  assert.deepEqual([box.status, box.burstFeeMicros], ["running", 1200]);
});

test("who the key belongs to, and the account's port addresses, listed and hidden", async () => {
  const me = { id: "usr_1", name: "Ian", email: "ian@example.com", role: "owner", activeOrganizationId: "org_1", closed: null };
  const route = { id: "hr_1", sandboxId: "sbx_0123456789abcdef", port: 3000, title: "port-3000", public: true, hidden: false, proxyPath: "/v1/endpoints/hr_1/proxy", registered: true, listening: true, proxy: "https://x.agental.site", url: "https://x.agental.site" };
  const { agental, sent } = scripted(json(200, me), json(200, { routes: [route] }), json(200, { ...route, hidden: true }));
  assert.equal((await agental.me()).email, "ian@example.com");
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/me"]);
  assert.deepEqual(await agental.hostRoutes(), [route]);
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", "/v1/endpoints"]);
  assert.equal((await agental.hideHostRoute("hr_1")).hidden, true);
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["POST", "/v1/endpoints/hr_1/hide"]);
});

test("data retention is read, and set to a period or until the sandbox is deleted", async () => {
  const kept: DataRetention = {
    keepDays: 30,
    enabled: true,
    choices: [1, 7, 30, 90],
    defaultKeepDays: 30,
    lastCleared: null,
    retained: [{ what: "Sandbox metrics", kept: "15 days" }],
  };
  const { agental, sent } = scripted(json(200, kept), json(200, { ...kept, keepDays: 7 }), json(200, { ...kept, keepDays: null, enabled: false }));
  assert.deepEqual(await agental.getDataRetention(), kept);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/data-retention"]);
  assert.equal((await agental.setDataRetention(7)).keepDays, 7);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PATCH", "/v1/data-retention", { keepDays: 7 }]);
  assert.equal((await agental.setDataRetention(null)).enabled, false);
  assert.deepEqual(sent[2]?.body, { keepDays: null });
});

test("a sandbox is made, found, changed and tagged by its tags and metadata", async () => {
  const labelled = sandbox({ tags: ["claude", "run-7f3a"], ownTags: ["run-7f3a"], metadata: { repo: "acme/web", team: "infra" }, ownMetadata: { repo: "acme/web" } });
  const { agental, sent } = scripted(
    json(201, labelled),
    json(200, { sandboxes: [labelled] }),
    json(200, labelled),
    json(200, { ...labelled, tags: ["claude", "run-7f3a", "pr-412"] }),
    json(200, labelled),
  );
  const made = await agental.sandboxes.create({ name: "agent-1", tags: ["run-7f3a"], metadata: { repo: "acme/web" } });
  assert.deepEqual(sent.at(-1)?.body, { name: "agent-1", tags: ["run-7f3a"], metadata: { repo: "acme/web" } });
  assert.deepEqual(made.tags, ["claude", "run-7f3a"]);
  assert.deepEqual(made.metadata, { repo: "acme/web", team: "infra" });

  const found = await agental.sandboxes.list({ tag: ["run-7f3a", "claude"], metadata: { repo: "acme/web" } });
  assert.equal(found.length, 1);
  assert.equal(sent.at(-1)?.path, `/v1/sandboxes?tag=run-7f3a&tag=claude&${encodeURIComponent("metadata[repo]")}=${encodeURIComponent("acme/web")}&limit=200`);

  await made.update({ tags: ["run-7f3a"], metadata: { repo: null } });
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.body], ["PATCH", { tags: ["run-7f3a"], metadata: { repo: null } }]);
  await made.addTag("pr-412");
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.path], ["PUT", "/v1/sandboxes/sbx_0123456789abcdef/tags/pr-412"]);
  assert.deepEqual(made.tags, ["claude", "run-7f3a", "pr-412"]);
  await made.removeTag("pr-412");
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.path], ["DELETE", "/v1/sandboxes/sbx_0123456789abcdef/tags/pr-412"]);
});

test("a list follows every page, and a page is read alone with its filter, sort and cursor", async () => {
  const one = sandbox({ id: "sbx_0000000000000001", name: "a" });
  const two = sandbox({ id: "sbx_0000000000000002", name: "b" });
  const { agental, sent } = scripted(
    json(200, { sandboxes: [one], nextCursor: "c1" }),
    json(200, { sandboxes: [two], nextCursor: null }),
    json(200, { sandboxes: [two], nextCursor: "c2" }),
    // An API from before pages answers every sandbox and no nextCursor: the list ends there.
    json(200, { sandboxes: [one, two] }),
  );
  const all = await agental.sandboxes.list({ status: ["running", "stopped"], archived: false, notMetadata: { repo: "*" } });
  assert.deepEqual(all.map((each) => each.name), ["a", "b"]);
  assert.equal(sent[0]?.path, `/v1/sandboxes?status=running&status=stopped&archived=false&${encodeURIComponent("notMetadata[repo]")}=${encodeURIComponent("*")}&limit=200`);
  assert.equal(sent[1]?.path, `/v1/sandboxes?status=running&status=stopped&archived=false&${encodeURIComponent("notMetadata[repo]")}=${encodeURIComponent("*")}&limit=200&cursor=c1`);

  const page = await agental.sandboxes.page({ text: "b", createdAfter: new Date("2026-11-06T00:00:00Z") }, { sort: "-created", limit: 1 });
  assert.deepEqual([page.sandboxes.map((each) => each.name), page.nextCursor], [["b"], "c2"]);
  assert.equal(sent[2]?.path, `/v1/sandboxes?createdAfter=${encodeURIComponent("2026-11-06T00:00:00.000Z")}&q=b&sort=-created&limit=1`);

  assert.equal((await agental.sandboxes.list()).length, 2);
});

test("a summary is asked with the list's filter and the facets named, and answered as the API says it", async () => {
  const counted = {
    since: "2026-11-07T00:00:00.000Z",
    total: { count: 2, microsPerHour: 108000, spentMicros: 1200 },
    byState: { running: { count: 2, microsPerHour: 108000, spentMicros: 1200 } },
    ifStopped: { microsPerHour: 5400, withMemoryMicrosPerHour: 10800 },
    facets: { "metadata.repo": { values: [{ value: "acme/web", count: 2, microsPerHour: 108000 }], more: 0 } },
  };
  const { agental, sent } = scripted(json(200, counted));
  const summary = await agental.sandboxes.summary({ status: "running", metadata: { repo: "*" } }, { facets: ["status", "metadata.repo"] });
  assert.equal(summary.total.microsPerHour, 108000);
  assert.equal(sent[0]?.path, `/v1/sandbox-summary?status=running&${encodeURIComponent("metadata[repo]")}=${encodeURIComponent("*")}&facets=${encodeURIComponent("status,metadata.repo")}`);
});

test("a job is previewed by a filter, made from the preview with a key that makes it once, and waited on to its end", async () => {
  const counts = { pending: 0, acting: 0, accepted: 0, done: 2, skipped: 0, failed: 0, uncertain: 0 };
  const job = { id: "sjb_1", action: "stop", options: {}, state: "running", total: 2, counts, createdAt: "2026-11-07T00:00:00.000Z", endedAt: null, problems: [] };
  const { agental, sent } = scripted(
    json(201, { id: "sjp_1", action: "stop", options: {}, count: 2, capabilityForkCount: 1, sample: [], microsPerHour: { now: 108000, after: 5400 }, expiresAt: "2026-11-07T00:15:00.000Z" }),
    json(202, job),
    json(200, job),
    json(200, { ...job, state: "done", endedAt: "2026-11-07T00:01:00.000Z" }),
  );
  const preview = await agental.bulkActions.preview("stop", { filter: { status: "running", tag: "ci" } }, { keepMemory: true });
  assert.deepEqual(sent[0]?.body, { action: "stop", options: { keepMemory: true }, select: { filter: { status: "running", tag: "ci" } } });
  assert.equal(preview.capabilityForkCount, 1);
  const made = await agental.bulkActions.create({ previewId: preview.id }, { idempotencyKey: "nightly-stop-1" });
  assert.equal(sent[1]?.headers.get("idempotency-key"), "nightly-stop-1");
  assert.deepEqual(sent[1]?.body, { previewId: "sjp_1" });
  const seen: string[] = [];
  const done = await agental.bulkActions.wait(made.id, { onProgress: (each) => seen.push(each.state) });
  assert.deepEqual([done.state, seen], ["done", ["running", "done"]]);
  assert.equal(sent[3]?.path, "/v1/bulk-actions/sjb_1");
});

test("a template is made with tags and metadata, changed, and tagged", async () => {
  const labelled = template({ tags: ["team-infra"], metadata: { team: "infra" } });
  const { agental, sent } = scripted(json(201, labelled), json(200, labelled), json(200, { ...labelled, tags: ["claude", "team-infra"] }), json(200, labelled), json(200, labelled));
  const made = await agental.templates.create("coding-agent", { tags: ["team-infra"], metadata: { team: "infra" } });
  assert.deepEqual(sent.at(-1)?.body, { name: "coding-agent", tags: ["team-infra"], metadata: { team: "infra" } });
  assert.deepEqual(made.tags, ["team-infra"]);
  assert.deepEqual(made.metadata, { team: "infra" });
  await made.update({ metadata: { team: null } });
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.body], ["PATCH", { metadata: { team: null } }]);
  await made.addTag("claude");
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.path], ["PUT", `/v1/templates/${made.id}/tags/claude`]);
  await made.removeTag("claude");
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.path], ["DELETE", `/v1/templates/${made.id}/tags/claude`]);
  await made.rename("other");
  assert.deepEqual([sent.at(-1)?.method, sent.at(-1)?.body], ["PATCH", { name: "other" }]);
});

test("a tag that is not one is refused before anything is sent, so no word can make its path another", async () => {
  const { agental, sent } = scripted(json(201, sandbox()), json(201, template()));
  const made = await agental.sandboxes.create({ name: "agent-1" });
  const tpl = await agental.templates.create("coding-agent");
  for (const bad of ["..", ".", "a/b", "", "-x", "no spaces"]) {
    await assert.rejects(made.removeTag(bad), AgentalError);
    await assert.rejects(made.addTag(bad), AgentalError);
    await assert.rejects(tpl.removeTag(bad), AgentalError);
  }
  assert.equal(sent.length, 2);
});

test("a team's members and invites are read and changed through organizations, in the team the key acts in", async () => {
  const own = { id: "org_own", name: "Ada", personal: true, role: "owner", membersAllowed: false, createdAt: "2026-10-30T10:00:00.000Z", ownerUserId: "usr_ada" };
  const acme = { id: "org_acme", name: "Acme", personal: false, role: "owner", membersAllowed: true, createdAt: "2026-10-30T11:00:00.000Z", ownerUserId: "usr_ada" };
  const cy = { userId: "usr_cy", name: "Cy", email: "cy@example.com", role: "member", addedAt: "2026-10-31T10:00:00.000Z", addedBy: "usr_ada" };
  const invite = {
    id: "inv_1",
    email: "dee@example.com",
    role: "admin",
    status: "open",
    invitedBy: "usr_ada",
    createdAt: "2026-10-31T10:00:00.000Z",
    expiresAt: "2026-11-07T10:00:00.000Z",
    delivery: "sent",
  };
  const { agental, sent } = scripted(
    json(200, { organizations: [own, acme] }),
    json(200, { organizations: [own, acme] }),
    json(200, { id: "usr_ada", activeOrganizationId: "org_acme" }),
    json(201, { organization: { ...acme, id: "org_beta", name: "Beta" }, created: true }),
    json(200, { members: [cy] }),
    json(200, { userId: "usr_cy", role: "admin" }),
    json(200, { revokedKeys: 2 }),
    json(201, invite),
    json(200, { invites: [invite] }),
    new Response(null, { status: 204 }),
  );

  assert.deepEqual((await agental.organizations.list()).map((organization) => organization.name), ["Ada", "Acme"]);
  assert.equal((await agental.organizations.current()).id, "org_acme");
  assert.equal((await agental.organizations.createTeam("Beta")).id, "org_beta");
  assert.deepEqual(sent[3]?.body, { kind: "team", name: "Beta" });
  assert.deepEqual(await agental.organizations.members("org_acme"), [cy]);
  assert.equal(await agental.organizations.setRole("org_acme", "usr_cy", "admin"), "admin");
  assert.deepEqual([sent[5]?.method, sent[5]?.path, sent[5]?.body], ["PATCH", "/v1/organizations/org_acme/members/usr_cy", { role: "admin" }]);
  assert.deepEqual(await agental.organizations.removeMember("org_acme", "usr_cy", { revokeKeys: true }), { revokedKeys: 2 });
  assert.deepEqual([sent[6]?.method, sent[6]?.path], ["DELETE", "/v1/organizations/org_acme/members/usr_cy?revokeKeys=true"]);
  assert.equal((await agental.organizations.invite("dee@example.com", { role: "admin" })).id, "inv_1");
  assert.deepEqual(sent[7]?.body, { email: "dee@example.com", role: "admin" });
  assert.deepEqual(await agental.organizations.invites(), [invite]);
  await agental.organizations.revokeInvite("inv_1");
  assert.deepEqual([sent[9]?.method, sent[9]?.path], ["DELETE", "/v1/invites/inv_1"]);
});

test("organizations: an organization's sign-in rules are read, and two-factor sign-in is required of everyone in it", async () => {
  const { agental, sent } = scripted(json(200, { requireTwoFactor: false }), json(200, { requireTwoFactor: true }));
  assert.deepEqual(await agental.organizations.signInRules("org_acme"), { requireTwoFactor: false });
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/organizations/org_acme/sign-in-rules"]);
  assert.deepEqual(await agental.organizations.requireTwoFactor("org_acme"), { requireTwoFactor: true });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", "/v1/organizations/org_acme/sign-in-rules", { requireTwoFactor: true }]);
});

test("organizations: the sign-in rules say whether single sign-on is required, and from when", async () => {
  const rules = { requireTwoFactor: false, startsAt: null, requireSso: true, ssoStartsAt: "2026-12-18T09:00:00.000Z" };
  const { agental } = scripted(json(200, rules));
  assert.deepEqual(await agental.organizations.signInRules("org_acme"), rules);
});

test("organizations: two-factor sign-in is required with seven days' notice, and the answer says the day it starts", async () => {
  const { agental, sent } = scripted(json(200, { requireTwoFactor: true, startsAt: "2026-12-16T09:00:00.000Z" }));
  assert.deepEqual(await agental.organizations.requireTwoFactor("org_acme", { notice: true }), { requireTwoFactor: true, startsAt: "2026-12-16T09:00:00.000Z" });
  assert.deepEqual(sent[0]?.body, { requireTwoFactor: true, notice: true });
});

test("organizations: notice false ends a notice that runs, and is sent only when asked", async () => {
  const { agental, sent } = scripted(json(200, { requireTwoFactor: true, startsAt: null }));
  await agental.organizations.requireTwoFactor("org_acme", { notice: false });
  assert.deepEqual(sent[0]?.body, { requireTwoFactor: true, notice: false });
});

test("organizations: a team's single sign-on is read, with the record each waiting domain needs, and there is no way to change it with a key", async () => {
  const sso = {
    connection: { id: "sso_1", protocol: "oidc" as const, issuer: "https://acme.okta.com", clientId: "0oa9x2", discoveryUrl: "https://acme.okta.com/.well-known/openid-configuration", createdAt: "2026-12-10T09:00:00.000Z", updatedAt: "2026-12-10T09:00:00.000Z" },
    domains: [{ domain: "acme.com", status: "pending" as const, record: { name: "_agental.acme.com", value: "agental-verify=one" }, provedAt: null }],
    callbackUrl: "https://agental.io/api/auth/sso/callback",
    saml: { entityId: "https://agental.io/v1/sso/sso_1/saml-metadata", acsUrl: "https://agental.io/api/auth/sso/saml2/sp/acs/sso_1", metadataUrl: "https://agental.io/v1/sso/sso_1/saml-metadata" },
    plan: { oidc: true, saml: false, scim: false, requireSso: false },
  };
  const { agental, sent } = scripted(json(200, sso));
  const read = await agental.organizations.sso("org_acme");
  assert.deepEqual(read, sso);
  assert.equal(read.domains[0]?.record.name, "_agental.acme.com");
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/organizations/org_acme/sso"]);
  // Setup is an owner's, signed in, in the console: the SDK offers no call a key would always be refused.
  const methods = Object.getOwnPropertyNames(Object.getPrototypeOf(agental.organizations));
  assert.deepEqual(methods.filter((name) => /sso/i.test(name)), ["sso"]);
});

test("organizations: a team's SCIM tokens are read with the base URL, never a secret, and there is no way to make or revoke one with a key", async () => {
  const scim = {
    baseUrl: "https://agental.io/scim/v2",
    tokens: [{ id: "scimtok_1", name: "Okta", prefix: "scim_AbCd", createdAt: "2026-12-11T09:00:00.000Z", createdBy: "usr_1", createdByName: "Ada", lastUsedAt: null }],
  };
  const { agental, sent } = scripted(json(200, scim));
  assert.deepEqual(await agental.organizations.scimTokens("org_acme"), scim);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/organizations/org_acme/sso/scim-tokens"]);
  const methods = Object.getOwnPropertyNames(Object.getPrototypeOf(agental.organizations));
  assert.deepEqual(methods.filter((name) => /scim/i.test(name)), ["scimTokens"]);
});

test("organizations: a SAML connection is read with its certificate, narrowed by its protocol", async () => {
  const connection = {
    id: "sso_0123456789abcdef",
    protocol: "saml" as const,
    entryPoint: "https://acme.okta.com/app/acme/exk1/sso/saml",
    idpEntityId: "http://www.okta.com/exk1",
    idpCertificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    certificate: { fingerprintSha256: "AB:CD", subject: "CN=acme", validFrom: "2026-01-01T00:00:00.000Z", validTo: "2029-01-01T00:00:00.000Z" },
    createdAt: "2026-12-11T09:00:00.000Z",
    updatedAt: "2026-12-11T09:00:00.000Z",
  };
  const saml = { entityId: "https://agental.io/v1/sso/sso_0123456789abcdef/saml-metadata", acsUrl: "https://agental.io/api/auth/sso/saml2/sp/acs/sso_0123456789abcdef", metadataUrl: "https://agental.io/v1/sso/sso_0123456789abcdef/saml-metadata" };
  const { agental } = scripted(json(200, { connection, domains: [], callbackUrl: "https://agental.io/api/auth/sso/callback", saml, plan: { oidc: true, saml: true, scim: true, requireSso: true } }));
  const read = await agental.organizations.sso("org_acme");
  assert.equal(read.connection?.protocol, "saml");
  if (read.connection?.protocol === "saml") {
    assert.equal(read.connection.certificate.validTo, "2029-01-01T00:00:00.000Z");
    assert.equal(read.connection.idpEntityId, "http://www.okta.com/exk1");
  }
  assert.equal(read.saml.acsUrl, saml.acsUrl);
});

function jobRun(changes: Partial<JobRun> = {}): JobRun {
  return {
    id: "run_1",
    jobId: "job_1",
    jobName: "scrape",
    sandboxId: "sbx_0123456789abcdef",
    fresh: false,
    dueAt: "2026-11-03T16:00:00.000Z",
    startedAt: null,
    finishedAt: null,
    outcome: "running",
    reason: null,
    exitCode: null,
    commandId: null,
    startedSandbox: false,
    stoppedSandbox: null,
    deletedSandbox: false,
    startedBy: "api",
    keepUntil: null,
    sandboxKept: false,
    attempt: 1,
    failedForGood: false,
    inputs: {},
    trigger: null,
    ...changes,
  };
}

function job(changes: Partial<Job> = {}): Job {
  return {
    id: "job_1",
    name: "scrape",
    organizationId: "org_1",
    target: { sandbox: "sbx_0123456789abcdef", sandboxName: "box", template: null, templateName: null, size: null },
    command: "python scrape.py",
    every: "1h",
    cron: null,
    at: null,
    timeZone: "UTC",
    timeoutMs: 600000,
    overlap: "skip",
    ifStopped: "start",
    after: "stop",
    keepFailedFor: null,
    enabled: true,
    pausedReason: null,
    nextRunAt: "2026-11-03T17:00:00.000Z",
    lastRun: null,
    madeBy: { kind: "key", name: "ci" },
    retries: 0,
    alerts: "email",
    failingSince: null,
    inputs: {},
    events: [],
    maxMonthlySpendMicros: null,
    spentThisMonthMicros: null,
    createdAt: "2026-11-03T16:00:00.000Z",
    updatedAt: "2026-11-03T16:00:00.000Z",
    ...changes,
  };
}

test("jobs are listed, made, read, changed, paused, resumed, run, their runs read, and deleted, each by the call the API has for it", async () => {
  const run = jobRun();
  const { agental, sent } = scripted(
    json(200, { jobs: [job()] }),
    json(200, { jobs: [job()] }),
    json(201, job()),
    json(200, job()),
    json(200, job({ enabled: false, nextRunAt: null })),
    json(200, job({ enabled: false, nextRunAt: null })),
    json(200, job()),
    json(202, run),
    json(200, { runs: [run] }),
    json(200, { ...run, finishedAt: "2026-11-03T16:00:05.000Z", outcome: "succeeded", exitCode: 0, stdout: "ok\n", stderr: "" }),
    new Response(null, { status: 204 }),
  );

  assert.equal((await agental.jobs.list())[0]?.id, "job_1");
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/jobs"]);
  await agental.jobs.list({ sandbox: "box" });
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", "/v1/jobs?sandbox=box"]);
  const body = { name: "scrape", target: { sandbox: "box" }, command: "python scrape.py", every: "1h" };
  assert.equal((await agental.jobs.create(body)).every, "1h");
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["POST", "/v1/jobs", body]);
  assert.equal((await agental.jobs.get("scrape")).name, "scrape");
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["GET", "/v1/jobs/scrape"]);
  assert.equal((await agental.jobs.update("job_1", { enabled: false })).nextRunAt, null);
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["PATCH", "/v1/jobs/job_1", { enabled: false }]);
  assert.equal((await agental.jobs.pause("job_1")).enabled, false);
  assert.deepEqual([sent[5]?.method, sent[5]?.path, sent[5]?.body], ["PATCH", "/v1/jobs/job_1", { enabled: false }]);
  assert.equal((await agental.jobs.resume("job_1")).enabled, true);
  assert.deepEqual([sent[6]?.method, sent[6]?.path, sent[6]?.body], ["PATCH", "/v1/jobs/job_1", { enabled: true }]);
  assert.equal((await agental.jobs.run("job_1")).outcome, "running");
  assert.deepEqual([sent[7]?.method, sent[7]?.path], ["POST", "/v1/jobs/job_1/run"]);
  assert.equal((await agental.jobs.runs("job_1", { limit: 5 }))[0]?.id, "run_1");
  assert.deepEqual([sent[8]?.method, sent[8]?.path], ["GET", "/v1/jobs/job_1/runs?limit=5"]);
  assert.equal((await agental.jobs.runOutput("job_1", "run_1")).stdout, "ok\n");
  assert.deepEqual([sent[9]?.method, sent[9]?.path], ["GET", "/v1/jobs/job_1/runs/run_1"]);
  await agental.jobs.delete("job_1");
  assert.deepEqual([sent[10]?.method, sent[10]?.path], ["DELETE", "/v1/jobs/job_1"]);
});

test("a job's triggers are listed, made with their secret, changed, rotated and deleted, and its refused calls read, each by the call the API has for it", async () => {
  const trigger = {
    id: "trg_1",
    jobId: "job_1",
    url: "https://agental.run/trg_1",
    signature: "github",
    header: null,
    respond: "accepted",
    ratePerMinute: 60,
    createdAt: "2026-11-16T10:00:00.000Z",
    rotatedAt: null,
  } as const;
  const refused = { id: "call_1", triggerId: "trg_1", at: "2026-11-16T10:05:00.000Z", status: 401, reason: "no X-Hub-Signature-256 header was sent", from: "203.0.113.9" };
  const { agental, sent } = scripted(
    json(200, { triggers: [trigger] }),
    json(201, { trigger, secret: "jts_first" }),
    json(201, { trigger: { ...trigger, id: "trg_2", signature: "bearer" }, secret: "jts_plain" }),
    json(200, { ...trigger, respond: "wait", ratePerMinute: 10 }),
    json(200, { trigger: { ...trigger, rotatedAt: "2026-11-16T11:00:00.000Z" }, secret: "jts_second" }),
    new Response(null, { status: 204 }),
    json(200, { calls: [refused] }),
  );
  assert.equal((await agental.jobs.triggers.list("report"))[0]?.url, "https://agental.run/trg_1");
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/jobs/report/triggers"]);
  const made = await agental.jobs.triggers.create("report", { signature: "github", ratePerMinute: 60 });
  assert.equal(made.secret, "jts_first");
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/jobs/report/triggers", { signature: "github", ratePerMinute: 60 }]);
  // Given nothing, it makes a bearer trigger with the API's defaults.
  assert.equal((await agental.jobs.triggers.create("report")).trigger.signature, "bearer");
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["POST", "/v1/jobs/report/triggers", {}]);
  assert.equal((await agental.jobs.triggers.update("report", "trg_1", { respond: "wait", ratePerMinute: 10 })).respond, "wait");
  assert.deepEqual([sent[3]?.method, sent[3]?.path, sent[3]?.body], ["PATCH", "/v1/jobs/report/triggers/trg_1", { respond: "wait", ratePerMinute: 10 }]);
  assert.equal((await agental.jobs.triggers.rotate("report", "trg_1")).secret, "jts_second");
  assert.deepEqual([sent[4]?.method, sent[4]?.path], ["POST", "/v1/jobs/report/triggers/trg_1/rotate"]);
  await agental.jobs.triggers.delete("report", "trg_1");
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["DELETE", "/v1/jobs/report/triggers/trg_1"]);
  assert.deepEqual(await agental.jobs.calls("report"), [refused]);
  assert.deepEqual([sent[6]?.method, sent[6]?.path], ["GET", "/v1/jobs/report/calls"]);
});

test("a job run with wait reads the run until it has finished, and answers it with its output", async () => {
  const { agental, sent } = scripted(
    json(202, jobRun()),
    json(200, { ...jobRun(), stdout: null, stderr: null }),
    json(200, { ...jobRun({ finishedAt: "2026-11-03T16:00:05.000Z", outcome: "failed", exitCode: 2 }), stdout: "", stderr: "boom\n" }),
  );
  const run = await agental.jobs.run("scrape", { wait: 60 });
  assert.equal(run.outcome, "failed");
  assert.equal(run.stderr, "boom\n");
  // The API held the call for 60 seconds, and answered 202: the run still went, and is read until it ends.
  assert.deepEqual(sent.map((call) => [call.method, call.path]), [
    ["POST", "/v1/jobs/scrape/run?wait=60"],
    ["GET", "/v1/jobs/job_1/runs/run_1"],
    ["GET", "/v1/jobs/job_1/runs/run_1"],
  ]);
});

test("a job run whose wait runs out answers the run as it last read it, still running", async () => {
  const { agental, sent } = scripted(json(202, jobRun()), json(200, { ...jobRun(), stdout: "half", stderr: "" }));
  const run = await agental.jobs.run("scrape", { wait: 0 });
  assert.equal(run.finishedAt, null);
  assert.equal(run.stdout, "half");
  assert.equal(sent.length, 2);
  assert.equal(sent[0]?.path, "/v1/jobs/scrape/run?wait=0");
});

test("a job run is given its inputs, and with wait the API holds the call: a 200 is the run ended, with its output, read no more", async () => {
  const ended = { ...jobRun({ finishedAt: "2026-11-03T16:00:05.000Z", outcome: "succeeded", exitCode: 0, inputs: { REPORT_DAY: "2026-11-15", API_TOKEN: "••••" } }), stdout: "ok\n", stderr: "" };
  const { agental, sent } = scripted(json(200, ended), json(202, jobRun({ inputs: { REPORT_DAY: "yesterday" } })), json(202, jobRun({ id: "run_2" })), json(200, { ...ended, id: "run_2" }));
  const run = await agental.jobs.run("report", { inputs: { REPORT_DAY: "2026-11-15", API_TOKEN: "s3cret" }, wait: 600 });
  assert.equal(run.stdout, "ok\n");
  assert.deepEqual(run.inputs, { REPORT_DAY: "2026-11-15", API_TOKEN: "••••" });
  // A wait longer than a call is held asks for 90 seconds, and the rest is spent reading the run.
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["POST", "/v1/jobs/report/run?wait=90", { inputs: { REPORT_DAY: "2026-11-15", API_TOKEN: "s3cret" } }]);
  assert.equal(sent.length, 1);

  // Without wait it answers as the run begins; inputs without wait are sent all the same.
  const started = await agental.jobs.run("report", { inputs: { REPORT_DAY: "yesterday" } });
  assert.equal(started.outcome, "running");
  assert.deepEqual([sent[1]?.path, sent[1]?.body], ["/v1/jobs/report/run", { inputs: { REPORT_DAY: "yesterday" } }]);

  // runAgain runs it once more with what a run was given, and waits as run() does.
  const again = await agental.jobs.runAgain("report", "run_1", { wait: 30 });
  assert.equal(again.stdout, "ok\n");
  assert.deepEqual(sent.slice(2).map((call) => [call.method, call.path, call.body]), [
    ["POST", "/v1/jobs/report/runs/run_1/again?wait=30", undefined],
    ["GET", "/v1/jobs/job_1/runs/run_2", undefined],
  ]);
});

test("a job is put by its name: made, changed, or as it was, as the status and Agental-Changed say", async () => {
  const { agental, sent } = scripted(
    json(201, job({ name: "report", inputs: { REPORT_DAY: { default: "yesterday", secret: false } } })),
    json(200, job({ name: "report" }), { "Agental-Changed": "true" }),
    json(200, job({ name: "report" }), { "Agental-Changed": "false" }),
  );
  const body = { target: { template: "ci", size: "medium" }, command: "python report.py", inputs: { REPORT_DAY: "yesterday", API_TOKEN: { default: null, secret: true } } };
  const made = await agental.jobs.put("report", body);
  assert.deepEqual([made.created, made.changed, made.job.inputs], [true, true, { REPORT_DAY: { default: "yesterday", secret: false } }]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["PUT", "/v1/jobs/report", body]);
  const changed = await agental.jobs.put("report", body);
  assert.deepEqual([changed.created, changed.changed], [false, true]);
  const same = await agental.jobs.put("report", body);
  assert.deepEqual([same.created, same.changed], [false, false]);
});

test("a job that runs once is asked to delete its sandbox after, and its run says it did", async () => {
  const run = jobRun({ startedAt: "2026-11-04T09:00:21.000Z", finishedAt: "2026-11-04T09:00:30.000Z", outcome: "succeeded", exitCode: 0, commandId: "cmd_1", deletedSandbox: true, startedBy: "timer" });
  const { agental, sent } = scripted(json(201, job({ every: null, at: "2026-11-04T09:00:00.000Z", after: "delete", nextRunAt: null, lastRun: run })), json(200, { runs: [run] }));
  const made = await agental.jobs.create({ target: { sandbox: "sbx_0123456789abcdef" }, command: "./finish.sh", at: "2026-11-04T09:00:00Z", after: "delete" });
  assert.equal(made.after, "delete");
  assert.deepEqual(sent[0]?.body, { target: { sandbox: "sbx_0123456789abcdef" }, command: "./finish.sh", at: "2026-11-04T09:00:00Z", after: "delete" });
  assert.equal((await agental.jobs.runs("job_1"))[0]?.deletedSandbox, true);
});

test("a job on fresh sandboxes is made from a template, listed by it, and a failed run's kept sandbox is kept for good", async () => {
  const fresh = job({
    name: "tests",
    target: { sandbox: null, sandboxName: null, template: "tpl_0000000000000002", templateName: "coding-agent", size: "medium" },
    ifStopped: null,
    after: null,
    keepFailedFor: "30m",
  });
  const failed = jobRun({ fresh: true, sandboxId: "sbx_00000000000000f1", outcome: "failed", exitCode: 1, finishedAt: "2026-11-03T16:00:05.000Z", keepUntil: "2026-11-03T16:30:05.000Z" });
  const { agental, sent } = scripted(
    json(201, fresh),
    json(200, { jobs: [fresh] }),
    json(200, { runs: [failed] }),
    json(200, { ...failed, keepUntil: null, sandboxKept: true }),
    refusal(409, "not_fresh"),
  );
  const body = { name: "tests", target: { template: "coding-agent", size: "medium" }, keepFailedFor: "30m", command: "npm test", every: "1h" };
  const made = await agental.jobs.create(body);
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["POST", "/v1/jobs", body]);
  assert.equal(made.target.sandbox, null);
  assert.equal(made.target.templateName, "coding-agent");
  assert.equal(made.keepFailedFor, "30m");
  await agental.jobs.list({ template: "coding-agent" });
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", "/v1/jobs?template=coding-agent"]);
  const [last] = await agental.jobs.runs("tests");
  assert.equal(last?.keepUntil, "2026-11-03T16:30:05.000Z");
  const kept = await agental.jobs.keepSandbox("tests", "run_1");
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["POST", "/v1/jobs/tests/runs/run_1/keep-sandbox"]);
  assert.equal(kept.sandboxKept, true);
  assert.equal(kept.keepUntil, null);
  await assert.rejects(agental.jobs.keepSandbox("scrape", "run_2"), (error: unknown) => error instanceof ApiError && error.code === "not_fresh");
});

test("a job's retries and alerts are sent as given, and its runs say which try each is and whether it failed for good", async () => {
  const failing = job({ retries: 2, alerts: "webhook", failingSince: "2026-11-03T16:00:00.000Z" });
  const tries = [
    jobRun({ id: "run_3", attempt: 3, outcome: "failed", exitCode: 1, failedForGood: true }),
    jobRun({ id: "run_2", attempt: 2, outcome: "timed_out" }),
    jobRun({ id: "run_1", attempt: 1, outcome: "failed", exitCode: 1 }),
  ];
  const { agental, sent } = scripted(json(201, failing), json(200, failing), json(200, { runs: tries }));
  const body = { name: "scrape", target: { sandbox: "box" }, command: "python scrape.py", every: "1h", retries: 2, alerts: "webhook" as const };
  const made = await agental.jobs.create(body);
  assert.deepEqual(sent[0]?.body, body);
  assert.equal(made.retries, 2);
  assert.equal(made.alerts, "webhook");
  assert.equal(made.failingSince, "2026-11-03T16:00:00.000Z");
  await agental.jobs.update("scrape", { retries: 0, alerts: "both" });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PATCH", "/v1/jobs/scrape", { retries: 0, alerts: "both" }]);
  const runs = await agental.jobs.runs("scrape");
  assert.deepEqual(
    runs.map((run) => [run.attempt, run.failedForGood]),
    [
      [3, true],
      [2, false],
      [1, false],
    ],
  );
});

test("a job's monthly spending limit is sent as given, null takes it away, and it is read back with what the month cost", async () => {
  const limited = job({ maxMonthlySpendMicros: 25_000_000, spentThisMonthMicros: 1_200_000 });
  const { agental, sent } = scripted(json(201, limited), json(200, job()));
  const body = { name: "scrape", target: { sandbox: "box" }, command: "python scrape.py", every: "1h", maxMonthlySpendMicros: 25_000_000 };
  const made = await agental.jobs.create(body);
  assert.deepEqual(sent[0]?.body, body);
  assert.deepEqual([made.maxMonthlySpendMicros, made.spentThisMonthMicros], [25_000_000, 1_200_000]);
  const cleared = await agental.jobs.update("scrape", { maxMonthlySpendMicros: null });
  assert.deepEqual(sent[1]?.body, { maxMonthlySpendMicros: null });
  assert.equal(cleared.maxMonthlySpendMicros, null);
});

test("a delete of a template that jobs make their fresh sandboxes from pauses them only when asked", async () => {
  const { agental, sent } = scripted(json(200, { templates: [template()] }), refusal(409, "in_use_by_jobs"), new Response(null, { status: 204 }));
  const found = await agental.templates.find("coding-agent");
  assert.ok(found);
  await assert.rejects(found.delete(), (error: unknown) => error instanceof ApiError && error.code === "in_use_by_jobs");
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["DELETE", "/v1/templates/tpl_0000000000000002"]);
  await found.delete({ pauseJobs: true });
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["DELETE", "/v1/templates/tpl_0000000000000002?pauseJobs=true"]);
});

test("every job's runs are read with limit, job and outcome, and job usage over a window", async () => {
  const { agental, sent } = scripted(json(200, { runs: [jobRun({ outcome: "failed" })] }), json(200, { since: "2026-11-01T00:00:00.000Z", until: "2026-11-03T00:00:00.000Z", runningSeconds: 0, listCostMicros: 0, jobs: [] }));
  assert.equal((await agental.jobRuns({ limit: 10, job: "scrape", outcome: "failed" }))[0]?.outcome, "failed");
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/job-runs?limit=10&job=scrape&outcome=failed"]);
  await agental.jobs.usage({ since: new Date("2026-11-01T00:00:00Z") });
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", "/v1/usage/jobs?since=2026-11-01T00%3A00%3A00.000Z"]);
});

test("usage by day reads GET /v1/usage/days over a window", async () => {
  const { agental, sent } = scripted(json(200, { since: "2026-11-01T00:00:00.000Z", until: "2026-11-03T00:00:00.000Z", days: [], snapshots: { kept: 0, free: 10, chargedSeconds: 0, listCostMicros: 0 } }));
  const usage = await agental.usageByDay({ since: new Date("2026-11-01T00:00:00Z"), until: "2026-11-03T00:00:00Z" });
  assert.equal(usage.snapshots.free, 10);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/usage/days?since=2026-11-01T00%3A00%3A00.000Z&until=2026-11-03T00%3A00%3A00Z"]);
});

function egressAccount(changes: Partial<EgressAccount> = {}): EgressAccount {
  return {
    offered: true,
    enabled: false,
    missing: ["use_case"],
    refused: null,
    useCase: null,
    microsPerGb: 3_000_000,
    spentMicros: 0,
    budgetMicros: 50_000_000,
    budgetSet: false,
    defaultBudgetMicros: 50_000_000,
    blocked: null,
    ...changes,
  };
}

test("residential egress: the account's standing is read, its use case told and its budget set, and a sandbox and a template are sent out residential", async () => {
  const useCase = "Our agents test our customers' sign-up flows from the countries they sell in.";
  const residential = { via: "residential" as const, country: "de", session: "sticky" as const };
  const { agental, sent } = scripted(
    json(200, egressAccount()),
    json(200, egressAccount({ enabled: true, missing: [], useCase: { text: useCase, submittedAt: "2026-11-08T00:00:00.000Z" } })),
    json(200, egressAccount({ enabled: true, missing: [], budgetMicros: 0, budgetSet: true })),
    json(200, egressAccount({ enabled: true, missing: [] })),
    json(201, sandbox()),
    json(200, residential),
    json(200, { via: "box", country: null, session: null }),
    refusal(403, "egress_not_enabled"),
    json(200, { id: "tpl_0000000000000002", name: "coding-agent" }),
    json(200, residential),
    json(200, { via: "box", country: null, session: null }),
  );
  assert.deepEqual((await agental.egress()).missing, ["use_case"]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/egress"]);
  assert.equal((await agental.setEgressUseCase(useCase)).useCase?.text, useCase);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", "/v1/egress/use-case", { useCase }]);
  assert.equal((await agental.setEgressBudget(0)).budgetMicros, 0);
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["PUT", "/v1/egress/budget", { budgetMicros: 0 }]);
  assert.equal((await agental.setEgressBudget(null)).budgetSet, false);
  assert.deepEqual(sent[3]?.body, { budgetMicros: null });

  // A create sends where it leaves from its first boot.
  const made = await agental.sandboxes.create({ name: "abroad", egress: { via: "residential", country: "de" } });
  assert.deepEqual(sent[4]?.body, { name: "abroad", egress: { via: "residential", country: "de" } });
  assert.deepEqual(await made.setEgress({ via: "residential", country: "de", session: "sticky" }), residential);
  assert.deepEqual([sent[5]?.method, sent[5]?.path, sent[5]?.body], ["PUT", "/v1/sandboxes/sbx_0123456789abcdef/egress", residential]);
  assert.equal((await made.egress()).via, "box");
  assert.deepEqual([sent[6]?.method, sent[6]?.path], ["GET", "/v1/sandboxes/sbx_0123456789abcdef/egress"]);
  // An account that may not use it is told what it still needs.
  await assert.rejects(made.setEgress(residential), (error: unknown) => error instanceof ApiError && error.status === 403 && error.code === "egress_not_enabled");

  const template = await agental.templates.get("tpl_0000000000000002");
  assert.deepEqual(await template.setEgress(residential), residential);
  assert.deepEqual([sent[9]?.method, sent[9]?.path, sent[9]?.body], ["PUT", "/v1/templates/tpl_0000000000000002/egress", residential]);
  assert.equal((await template.egress()).via, "box");
  assert.deepEqual([sent[10]?.method, sent[10]?.path], ["GET", "/v1/templates/tpl_0000000000000002/egress"]);
  assert.equal(sent.length, 11);
});


test("Claude connections are connected, read, changed and disconnected", async () => {
  const connection = {
    id: "ccn_7f3a91c2d04e5b18",
    environmentId: "env_01UykHXsjAbCdEfGhIjKlMnO",
    templateId: null,
    keepDays: 7,
    hasWebhookSecret: true,
    webhookUrl: "https://agental.io/v1/claude/webhook/ccn_7f3a91c2d04e5b18",
    createdAt: "2026-11-13T20:00:00.000Z",
    updatedAt: "2026-11-13T20:00:00.000Z",
  };
  const { agental, sent } = scripted(
    json(201, { connection }),
    json(200, { data: [connection] }),
    json(200, { connection: { ...connection, keepDays: 3, hasWebhookSecret: false } }),
    new Response(null, { status: 204 }),
    new TypeError("fetch failed"),
  );
  const made = await agental.connectClaude({ environmentId: connection.environmentId, environmentKey: "sk-ant-oat01-key", webhookSecret: "whsec_s" });
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["POST", "/v1/claude/connections", { environmentId: connection.environmentId, environmentKey: "sk-ant-oat01-key", webhookSecret: "whsec_s" }]);
  assert.equal(made.id, connection.id);
  assert.deepEqual((await agental.listClaudeConnections()).map((one) => one.environmentId), [connection.environmentId]);
  const changed = await agental.updateClaudeConnection(made.id, { keepDays: 3, webhookSecret: null });
  assert.deepEqual([sent[2]?.method, sent[2]?.body], ["PATCH", { keepDays: 3, webhookSecret: null }]);
  assert.equal(changed.hasWebhookSecret, false);
  await agental.disconnectClaude(made.id);
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["DELETE", "/v1/claude/connections/ccn_7f3a91c2d04e5b18"]);
  // A connect whose answer is lost is not sent again: a second would be refused as connected already, or connect twice.
  await assert.rejects(agental.connectClaude({ environmentId: connection.environmentId, environmentKey: "sk-ant-oat01-key" }), ConnectionError);
  assert.equal(sent.length, 5);
});

test("a connection's sessions are listed", async () => {
  const session = { sessionId: "sesn_01", sandboxId: "sbx_1", sandboxStatus: "stopped", state: "sleeping" as const, lastTurnAt: "2026-11-13T20:00:00.000Z", lastActiveAt: "2026-11-13T20:05:00.000Z", deletesAt: "2026-11-20T20:05:00.000Z", error: null };
  const { agental, sent } = scripted(json(200, { data: [session] }));
  assert.deepEqual(await agental.listClaudeSessions("ccn_7f3a91c2d04e5b18"), [session]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/claude/connections/ccn_7f3a91c2d04e5b18/sessions"]);
});

test("a job is made with events that start it, and a run says which event started it", async () => {
  const events: Job["events"] = [
    { on: "job.run_finished", job: "job_build", jobName: "build", outcome: "succeeded" },
    { on: "email.received", sandbox: "sbx_inbox", sandboxName: "inbox" },
  ];
  const trigger = { on: "job.run_finished" as const, job: "job_build", jobName: "build", run: "run_9", outcome: "succeeded" as const };
  const { agental, sent } = scripted(json(201, job({ events })), json(200, { runs: [jobRun({ startedBy: "event", trigger })] }));
  const made = await agental.jobs.create({
    target: { sandbox: "box" },
    command: "./deploy.sh",
    events: [
      { on: "job.run_finished", job: "build", outcome: "succeeded" },
      { on: "email.received", sandbox: "inbox" },
    ],
  });
  assert.deepEqual(made.events, events);
  assert.deepEqual((sent[0]?.body as { events: unknown }).events, [
    { on: "job.run_finished", job: "build", outcome: "succeeded" },
    { on: "email.received", sandbox: "inbox" },
  ]);
  const [run] = await agental.jobs.runs("job_1");
  assert.deepEqual(run?.trigger, trigger);
});

test("what a sandbox's time limit does is sent when it is said, on a create and an update", async () => {
  const { agental, sent } = scripted(json(201, sandbox({ ttlSeconds: 7200, onTimeout: "stop" })), json(200, sandbox({ onTimeout: "delete" })));
  const box = await agental.sandboxes.create({ name: "timed-stop", ttlSeconds: 7200, onTimeout: "stop" });
  assert.deepEqual(sent[0]?.body, { name: "timed-stop", ttlSeconds: 7200, onTimeout: "stop" });
  assert.equal(box.info.onTimeout, "stop");
  await box.update({ onTimeout: "delete" });
  assert.deepEqual(sent[1]?.body, { onTimeout: "delete" });
  assert.equal(box.info.onTimeout, "delete");
});

test("a spot sandbox is asked for on a create, its chance read, what a reclaim does changed, and made standard with spot null", async () => {
  const spot = { onReclaim: "delete" as const, warnAt: 0.3, reclaimChance: 0.12 };
  const { agental, sent } = scripted(json(201, sandbox({ spot })), json(200, sandbox({ spot: { ...spot, onReclaim: "delete" } })), json(200, sandbox({ spot: null })));
  const box = await agental.sandboxes.create({ name: "cheap", spot: { onReclaim: "delete", warnAt: 0.3 } });
  assert.deepEqual(sent[0]?.body, { name: "cheap", spot: { onReclaim: "delete", warnAt: 0.3 } });
  assert.deepEqual(box.spot, spot);
  await box.update({ spot: { onReclaim: "delete" } });
  assert.deepEqual([sent[1]?.method, sent[1]?.body], ["PATCH", { spot: { onReclaim: "delete" } }]);
  assert.equal(box.spot?.onReclaim, "delete");
  await box.update({ spot: null });
  assert.deepEqual(sent[2]?.body, { spot: null });
  assert.equal(box.spot, null);
});

test("an upload or download link is asked for by path, with its time when given", async () => {
  const link = { url: "https://api.example/v1/file-links/afl_x", method: "PUT", path: "/opt/agental/a.tgz", expiresAt: "2026-11-18T12:15:00.000Z", mostBytes: 10_000_000 };
  const { agental, sent } = scripted(json(200, sandbox()), json(200, link), json(200, { ...link, method: "GET" }));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  assert.deepEqual(await box.files.uploadLink("a.tgz"), link);
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/sandboxes/sbx_0123456789abcdef/files/upload-link", { path: "a.tgz" }]);
  await box.files.downloadLink("a.tgz", { expiresInSeconds: 120 });
  assert.deepEqual([sent[2]?.path, sent[2]?.body], ["/v1/sandboxes/sbx_0123456789abcdef/files/download-link", { path: "a.tgz", expiresInSeconds: 120 }]);
});

test("Node 26.4.0 to 26.5.0, whose fetch sends concurrent requests one at a time, is refused with the version to use", async () => {
  const { refuseNodeThatStallsRequests } = await import("../src/http.js");
  for (const node of ["26.4.0", "26.4.3", "26.5.0", "26.5.0-rc.1"]) {
    assert.throws(
      () => refuseNodeThatStallsRequests({ node }),
      (error: unknown) => error instanceof AgentalError && error.message.includes(`Node ${node}`) && error.message.includes("26.5.1"),
      node,
    );
  }
});

test("every other Node, a runtime with a fetch of its own, and one with no versions are let through", async () => {
  const { refuseNodeThatStallsRequests } = await import("../src/http.js");
  for (const node of ["20.16.0", "24.11.0", "26.3.9", "26.5.1", "26.6.0", "27.4.0"]) {
    assert.doesNotThrow(() => refuseNodeThatStallsRequests({ node }), node);
  }
  assert.doesNotThrow(() => refuseNodeThatStallsRequests({ node: "26.4.0", bun: "1.3.0" }));
  assert.doesNotThrow(() => refuseNodeThatStallsRequests({ node: "26.4.0", deno: "2.5.0" }));
  assert.doesNotThrow(() => refuseNodeThatStallsRequests(undefined));
});

test("a client is refused as it is made on such a Node, and made when it is given a fetch of its own", () => {
  const versions = Object.getOwnPropertyDescriptor(process, "versions");
  assert.ok(versions);
  Object.defineProperty(process, "versions", { ...versions, value: { node: "26.4.0" } });
  try {
    assert.throws(() => new Agental({ apiKey: "ag_test" }), (error: unknown) => error instanceof AgentalError && error.message.includes("26.5.1"));
    assert.doesNotThrow(() => new Agental({ apiKey: "ag_test", fetch: async () => new Response("{}") }));
  } finally {
    Object.defineProperty(process, "versions", versions);
  }
});

function commandOf(changes: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "cmd_0123456789abcdef",
    sandboxId: "sbx_0123456789abcdef",
    pid: 7,
    status: "running",
    exitCode: null,
    endReason: null,
    signal: null,
    paused: false,
    launched: true,
    cwd: null,
    timeoutMs: null,
    stdoutBytes: 0,
    stderrBytes: 0,
    outputFrom: { stdout: 0, stderr: 0 },
    stdin: null,
    stdout: "",
    stderr: "",
    startedAt: "2026-11-24T00:00:00.000Z",
    finishedAt: null,
    ...changes,
  };
}

test("a command is started with a folder, its own variables, stdin and no time limit, as asked", async () => {
  const { agental, sent } = scripted(json(200, sandbox()), json(201, { id: "cmd_0123456789abcdef", pid: 7, status: "running" }), json(200, commandOf({ cwd: "/opt/agental/app" })));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const started = await box.commands.start(["make"], { cwd: "/opt/agental/app", env: { CI: "1" }, stdin: true, timeoutMs: null });
  assert.equal(started.cwd, "/opt/agental/app");
  assert.deepEqual(sent[1]?.body, { command: ["make"], timeoutMs: null, cwd: "/opt/agental/app", env: { CI: "1" }, stdin: true });
});

test("a command's output is followed by offset, bytes as written, a gap said, and read on by itself after a cut or a continue until its end", async () => {
  const bytes = (text: string): string => Buffer.from(text).toString("base64");
  const { agental, sent } = scripted(
    json(200, sandbox()),
    stream(`event: gap\ndata: {"stream":"stdout","from":0,"to":4}\n\nevent: output\ndata: {"stream":"stdout","offset":4,"data":"${bytes("four")}"}\n\n`),
    stream(`: heartbeat\n\nevent: output\ndata: {"stream":"stderr","offset":0,"data":"${bytes("e")}"}\n\nevent: continue\ndata: {"stdout":8,"stderr":1}\n\n`),
    stream(`event: end\ndata: ${JSON.stringify(commandOf({ status: "succeeded", exitCode: 0, endReason: "exited" }))}\n\n`),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const seen: string[] = [];
  for await (const event of box.commands.output("cmd_0123456789abcdef")) {
    seen.push(event.type === "gap" ? `gap ${event.stream} ${event.from}-${event.to}` : event.type === "end" ? `end ${event.command.exitCode}` : `${event.type}@${event.offset} ${Buffer.from(event.data).toString()}`);
  }
  assert.deepEqual(seen, ["gap stdout 0-4", "stdout@4 four", "stderr@0 e", "end 0"]);
  // Each read goes on from where the one before got to: the cut one from what it read, the continued one from what it said.
  assert.deepEqual(
    sent.slice(1).map((request) => request.path),
    [
      "/v1/sandboxes/sbx_0123456789abcdef/commands/cmd_0123456789abcdef/output?stdout=0&stderr=0&follow=1",
      "/v1/sandboxes/sbx_0123456789abcdef/commands/cmd_0123456789abcdef/output?stdout=8&stderr=0&follow=1",
      "/v1/sandboxes/sbx_0123456789abcdef/commands/cmd_0123456789abcdef/output?stdout=8&stderr=1&follow=1",
    ],
  );
});

test("stdin is written by offset: what the command did not take is sent again, a write past its next byte is sent again from there, and close sends EOF", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, { offset: 3 }),
    json(200, { offset: 5 }),
    json(409, { error: { code: "stdin_offset", message: "the next byte is at 4", offset: 4 } }),
    json(200, { offset: 7 }),
    json(200, { offset: 7 }),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const writer = box.commands.stdin("cmd_0123456789abcdef", { offset: 0 }).getWriter();
  await writer.write(new TextEncoder().encode("abc"));
  await writer.write(new TextEncoder().encode("defg"));
  await writer.close();
  const writes = sent.slice(1).map((request) => request.path.replace("/v1/sandboxes/sbx_0123456789abcdef/commands/cmd_0123456789abcdef", ""));
  assert.deepEqual(writes, ["/stdin?offset=0", "/stdin?offset=3", "/stdin?offset=5", "/stdin?offset=4", "/stdin/close"]);
  assert.equal(sent[1]?.headers.get("content-type"), "application/octet-stream");
});

test("a read of output cut part way, or that the API turns away while it restarts, is read again from where it got to", async () => {
  const bytes = (text: string): string => Buffer.from(text).toString("base64");
  let pulls = 0;
  const cut = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulls += 1;
      if (pulls === 1) {
        controller.enqueue(new TextEncoder().encode(`event: output\ndata: {"stream":"stdout","offset":0,"data":"${bytes("ab")}"}\n\n`));
      } else {
        controller.error(new TypeError("terminated"));
      }
    },
  });
  const { agental, sent } = scripted(
    json(200, sandbox()),
    new Response(cut, { status: 200, headers: { "content-type": "text/event-stream" } }),
    json(503, { error: { code: "restarting", message: "the API is restarting" } }),
    stream(`event: end\ndata: ${JSON.stringify(commandOf({ status: "succeeded", exitCode: 0 }))}\n\n`),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const seen: string[] = [];
  for await (const event of box.commands.output("cmd_0123456789abcdef")) {
    seen.push(event.type);
  }
  assert.deepEqual(seen, ["stdout", "end"]);
  assert.match(sent.at(-1)?.path ?? "", /stdout=2&stderr=0/);
});

test("kill sends TERM, and KILL only when the command has not ended within its grace", async () => {
  const { agental, sent } = scripted(
    json(200, sandbox()),
    json(200, { signaled: 2 }),
    json(200, commandOf()),
    json(200, { signaled: 2 }),
    json(200, commandOf({ status: "failed", endReason: "signaled", signal: 9 })),
  );
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const ended = await box.commands.kill("cmd_0123456789abcdef", { graceMs: 0 });
  assert.equal(ended.endReason, "signaled");
  const signals = sent.filter((request) => request.path.endsWith("/signal")).map((request) => (request.body as { signal: string }).signal);
  assert.deepEqual(signals, ["TERM", "KILL"]);
});

test("a stdin stream with no offset starts where the command's stdin stands, so nothing written is taken as sent before", async () => {
  const { agental, sent } = scripted(json(200, sandbox()), json(200, commandOf({ stdin: { open: true, offset: 40 } })), json(200, { offset: 43 }));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const writer = box.commands.stdin("cmd_0123456789abcdef").getWriter();
  await writer.write(new TextEncoder().encode("abc"));
  assert.match(sent[2]?.path ?? "", /\/stdin\?offset=40$/);
});

test("output cut each time by the sandbox's agent not answering gives up with AgentSilentError, code agent_silent, a ConnectionError still", async () => {
  const silent = 'event: failed\ndata: {"code":"agent_silent","message":"The agent in this sandbox that runs its commands is not answering."}\n\nevent: error\ndata: The agent in this sandbox that runs its commands is not answering.\n\n';
  const { agental } = scripted(json(200, sandbox()), ...Array.from({ length: 5 }, () => stream(silent)));
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const reading = async (): Promise<void> => {
    for await (const _ of box.commands.output("cmd_0123456789abcdef")) {
      // Nothing comes.
    }
  };
  await assert.rejects(reading(), (error: unknown) => {
    assert.ok(error instanceof AgentSilentError);
    assert.ok(error instanceof ConnectionError);
    assert.equal(error.code, "agent_silent");
    assert.match(error.message, /not answering/);
    return true;
  });
  // Any other failure is a ConnectionError as before.
  const other = 'event: failed\ndata: {"code":"read_failed","message":"The request failed on our side."}\n\nevent: error\ndata: The request failed on our side.\n\n';
  const again = scripted(json(200, sandbox()), ...Array.from({ length: 5 }, () => stream(other)));
  const box2 = await again.agental.sandboxes.get("sbx_0123456789abcdef");
  await assert.rejects(
    (async () => {
      for await (const _ of box2.commands.output("cmd_0123456789abcdef")) {
        // Nothing comes.
      }
    })(),
    (error: unknown) => error instanceof ConnectionError && !(error instanceof AgentSilentError),
  );
});

function server(changes: Partial<Server> = {}): Server {
  return {
    id: "box_7c1e9a40b2d35f86",
    label: "rack-2 server-01",
    state: "open",
    agent: { state: "waiting", version: null, lastSeenAt: null, joinTokenExpiresAt: "2026-12-02T09:00:00.000Z" },
    publicAddress: null,
    cores: null,
    memoryMb: null,
    pilotHold: null,
    joinSteps: [],
    installStoppedAt: null,
    smt: { on: null, allowed: null },
    ksm: { on: null },
    holds: { creating: 0, running: 0, stopped: 0, failed: 0, withSnapshots: 0 },
    ownBucket: null,
    sealingKey: null,
    dataPlane: null,
    stays: [],
    addedAt: "2026-12-01T09:00:00.000Z",
    update: { runs: null, wanted: "0.2.64", waitingFor: null, urgent: false, needsApproval: false },
    ...changes,
  };
}

test("the disk for sandboxes is sent with an add or a new join token only when it is named", async () => {
  const join = { token: "join_one", expiresAt: "2026-12-02T09:00:00.000Z", installCommand: "(echo AGENTAL_JOIN_TOKEN=join_one; curl -fsSL https://agental.io/server) | sudo bash -s -- --disk /dev/nvme1n1" };
  const { agental, sent } = scripted(json(201, { server: server(), join }), json(200, { server: server(), join }), json(200, { server: server(), join }));
  await agental.servers.add("rack-2 server-01", { disk: "/dev/nvme1n1" });
  assert.deepEqual(sent[0]?.body, { label: "rack-2 server-01", disk: "/dev/nvme1n1" });
  await agental.servers.newJoinToken("box_7c1e9a40b2d35f86", { disk: "/dev/nvme1n1" });
  assert.deepEqual([sent[1]?.path, sent[1]?.body], ["/v1/servers/box_7c1e9a40b2d35f86/join-token", { disk: "/dev/nvme1n1" }]);
  await agental.servers.newJoinToken("box_7c1e9a40b2d35f86");
  assert.equal(sent[2]?.body, undefined);
});

test("an organization's own servers are listed, added, read, drained, declared gone and removed by calls of their own", async () => {
  const join = { token: "join_one", expiresAt: "2026-12-02T09:00:00.000Z", installCommand: "curl -fsSL https://agental.io/agent | sudo sh -s -- join_one /dev/DISK" };
  const readings = {
    since: "2026-11-30T09:00:00.000Z",
    until: "2026-12-01T09:00:00.000Z",
    everyMinutes: 5,
    readings: [{ from: "2026-11-30T09:00:00.000Z", minutesRead: 0, memoryUsedPercent: null, cpuBusyPercent: null, diskUsedPercent: null }],
  };
  const { agental, sent } = scripted(
    json(200, { servers: [server()] }),
    json(201, { server: server(), join }),
    json(200, server({ cores: 32 })),
    json(200, readings),
    json(200, { server: server(), join: { ...join, token: "join_two" } }),
    json(200, server({ state: "draining" })),
    json(200, { gone: true, sandboxesWaiting: 3 }),
    json(200, { removed: true, uninstallCommand: "sudo agental-agent uninstall" }),
  );

  assert.deepEqual(await agental.servers.list(), [server()]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/servers"]);

  // The join token is in the answer to the add, the one time it is given.
  const added = await agental.servers.add("rack-2 server-01");
  assert.equal(added.join.token, "join_one");
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/servers", { label: "rack-2 server-01" }]);

  assert.equal((await agental.servers.get("box_7c1e9a40b2d35f86")).cores, 32);
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["GET", "/v1/servers/box_7c1e9a40b2d35f86"]);

  // A Date is sent as its ISO time, and what is left out is not sent.
  assert.deepEqual(await agental.servers.readings("box_7c1e9a40b2d35f86", { since: new Date("2026-11-30T09:00:00.000Z"), everyMinutes: 5 }), readings);
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["GET", "/v1/servers/box_7c1e9a40b2d35f86/readings?since=2026-11-30T09%3A00%3A00.000Z&everyMinutes=5"]);

  assert.equal((await agental.servers.newJoinToken("box_7c1e9a40b2d35f86")).join.token, "join_two");
  assert.deepEqual([sent[4]?.method, sent[4]?.path, sent[4]?.body], ["POST", "/v1/servers/box_7c1e9a40b2d35f86/join-token", undefined]);

  assert.equal((await agental.servers.drain("box_7c1e9a40b2d35f86")).state, "draining");
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["POST", "/v1/servers/box_7c1e9a40b2d35f86/drain"]);

  const gone = await agental.servers.declareGone("box_7c1e9a40b2d35f86", { label: "rack-2 server-01", reason: "The machine's motherboard failed." });
  assert.deepEqual(gone, { gone: true, sandboxesWaiting: 3 });
  assert.deepEqual(
    [sent[6]?.method, sent[6]?.path, sent[6]?.body],
    ["POST", "/v1/servers/box_7c1e9a40b2d35f86/declare-gone", { label: "rack-2 server-01", reason: "The machine's motherboard failed." }],
  );

  assert.equal((await agental.servers.remove("box_7c1e9a40b2d35f86")).uninstallCommand, "sudo agental-agent uninstall");
  assert.deepEqual([sent[7]?.method, sent[7]?.path, sent[7]?.body], ["DELETE", "/v1/servers/box_7c1e9a40b2d35f86", undefined]);
  assert.equal(sent.length, 8);
});

test("a server says its own bucket, and an organization key said lost is sent once, by its id, and refused while held", async () => {
  const ownBucket = { bucketId: "a".repeat(64), keyIds: ["0123456789abcdef0123456789abcdef"], checkedAt: "2026-12-03T09:00:00.000Z", ok: true, differs: null };
  const { agental, sent } = scripted(json(200, server({ ownBucket, stays: [] })), json(200, { sandboxesLost: ["sbx_1"] }), refusal(409, "key_still_held"));
  assert.deepEqual((await agental.servers.get("box_7c1e9a40b2d35f86")).ownBucket, ownBucket);
  assert.deepEqual(await agental.servers.ownKeyLost("0123456789abcdef0123456789abcdef"), { sandboxesLost: ["sbx_1"] });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["POST", "/v1/own-bucket/keys/0123456789abcdef0123456789abcdef/lost", {}]);
  await assert.rejects(agental.servers.ownKeyLost("0123456789abcdef0123456789abcdef"), (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "key_still_held");
});

test("a month's core-days are read for the month running now, or for the month named", async () => {
  const month = { month: "2026-11", of: "calendar", fromDay: "2026-11-01", throughDay: "2026-11-30", days: [], coreDays: 0, extraCoreDays: 0 };
  const { agental, sent } = scripted(json(200, month), json(200, month));
  assert.deepEqual(await agental.servers.coreDays(), month);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/core-days"]);
  await agental.servers.coreDays("2026-11");
  assert.equal(sent[1]?.path, "/v1/core-days?month=2026-11");
});

test("adding a server, a new join token and declaring one gone are not sent again after a lost answer", async () => {
  const lost = () => new TypeError("fetch failed");
  const { agental, sent } = scripted(lost(), lost(), lost());
  const isLost = (error: unknown) => error instanceof ConnectionError;
  await assert.rejects(agental.servers.add("rack-2 server-01"), isLost);
  assert.equal(sent.length, 1);
  // A second token would end the first, which the lost answer may have carried.
  await assert.rejects(agental.servers.newJoinToken("box_7c1e9a40b2d35f86"), isLost);
  assert.equal(sent.length, 2);
  await assert.rejects(agental.servers.declareGone("box_7c1e9a40b2d35f86", { label: "rack-2 server-01", reason: "Gone." }), isLost);
  assert.equal(sent.length, 3);
});

test("a server's refusals come back as the API's", async () => {
  const { agental } = scripted(refusal(403, "enterprise_required"), refusal(409, "box_not_lost"), refusal(409, "box_not_empty"));
  const refused = (status: number, code: string) => (error: unknown) => error instanceof ApiError && error.status === status && error.code === code;
  await assert.rejects(agental.servers.add("rack-2 server-01"), refused(403, "enterprise_required"));
  await assert.rejects(agental.servers.declareGone("box_7c1e9a40b2d35f86", { label: "rack-2 server-01", reason: "Gone." }), refused(409, "box_not_lost"));
  await assert.rejects(agental.servers.remove("box_7c1e9a40b2d35f86"), refused(409, "box_not_empty"));
});

test("offload is read, and turned on with how busy the organization's own servers may be first", async () => {
  const { agental, sent } = scripted(json(200, { enabled: false, overPercent: 80 }), json(200, { enabled: true, overPercent: 70 }), json(200, { enabled: false, overPercent: 70 }));
  assert.deepEqual(await agental.offload.get(), { enabled: false, overPercent: 80 });
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/offload"]);
  assert.deepEqual(await agental.offload.set({ enabled: true, overPercent: 70 }), { enabled: true, overPercent: 70 });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", "/v1/offload", { enabled: true, overPercent: 70 }]);
  // overPercent left out is not sent, and stays as it was.
  await agental.offload.set({ enabled: false });
  assert.deepEqual(sent[2]?.body, { enabled: false });
});

test("what offload sent is listed since a time, newest first, with how many in all", async () => {
  const listed = { since: "2026-11-27T00:00:00.000Z", count: 1, sent: [{ sandboxId: "sbx_one", name: "build-1", size: "small", region: "eu", overPercent: 80, sentAt: "2026-12-02T10:00:00.000Z" }] };
  const { agental, sent } = scripted(json(200, listed), json(200, listed));
  assert.deepEqual(await agental.offload.sent(), listed);
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/offload/sent"]);
  await agental.offload.sent({ since: new Date("2026-11-01T00:00:00.000Z"), limit: 10 });
  assert.deepEqual(sent[1]?.path, "/v1/offload/sent?since=2026-11-01T00%3A00%3A00.000Z&limit=10");
});

test("offload's load is asked for over a time, with the lines to count, as one comma-separated list", async () => {
  const load = { since: "2026-11-27T00:00:00.000Z", until: "2026-12-04T00:00:00.000Z", everyMinutes: 15, servers: 1, points: [], lines: [{ overPercent: 80, crossings: 2, minutesOver: 40 }], method: "How." };
  const { agental, sent } = scripted(json(200, load), json(200, load));
  assert.deepEqual(await agental.offload.load(), load);
  assert.deepEqual(sent[0]?.path, "/v1/offload/load");
  await agental.offload.load({ since: new Date("2026-12-01T00:00:00.000Z"), everyMinutes: 60, lines: [70, 80] });
  assert.deepEqual(sent[1]?.path, "/v1/offload/load?since=2026-12-01T00%3A00%3A00.000Z&everyMinutes=60&lines=70%2C80");
});

test("the update window is read, set with its hours left out, and taken away with null", async () => {
  const window = { day: "sunday", hour: 2, timeZone: "Europe/Berlin", hours: 4 };
  const { agental, sent } = scripted(json(200, { window: null, nextStart: null }), json(200, { window, nextStart: "2026-12-06T01:00:00.000Z" }), json(200, { window: null, nextStart: null }));
  assert.deepEqual(await agental.updateWindow.get(), { window: null, nextStart: null });
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["GET", "/v1/update-window"]);
  assert.deepEqual(await agental.updateWindow.set({ day: "sunday", hour: 2, timeZone: "Europe/Berlin" }), { window, nextStart: "2026-12-06T01:00:00.000Z" });
  assert.deepEqual([sent[1]?.method, sent[1]?.path, sent[1]?.body], ["PUT", "/v1/update-window", { window: { day: "sunday", hour: 2, timeZone: "Europe/Berlin" } }]);
  await agental.updateWindow.set(null);
  assert.deepEqual(sent[2]?.body, { window: null });
});

// Keys signed by the root key of the shared test vectors, not agental's, which the client trusts by default.
const sealedVectors = JSON.parse(readFileSync(new URL("./sealed-vectors.json", import.meta.url), "utf8")) as {
  root: { seed: string; publicKey: string };
  keys: Record<string, { kid: string; owner: string } & Record<string, unknown>>;
};

/** The account's secrets of a scripted client, trusting the vectors' root key. */
function accountSecretsOf(agental: Agental): AccountSecrets {
  return new AccountSecrets((agental as unknown as { http: ConstructorParameters<typeof AccountSecrets>[0] }).http, [sealedVectors.root.publicKey]);
}

test("an account secret is sealed here to each of agental's keys for the organization, then made, or set again where it exists", async () => {
  const key = sealedVectors.keys.key!;
  const kept = { name: "GITHUB_TOKEN", hosts: ["api.github.com"], sealedTo: [key.kid], usedBy: { templates: [], sandboxes: [] }, refused: [], createdAt: "", updatedAt: "" };
  const { agental, sent } = scripted(
    json(200, { keys: [key, { ...key, kid: "sk_theirs", owner: "organization" }] }),
    json(200, { activeOrganizationId: "org_1" }),
    json(201, kept),
    json(200, { keys: [key] }),
    json(200, { activeOrganizationId: "org_1" }),
    refusal(409, "secret_exists"),
    json(200, kept),
  );
  const secrets = accountSecretsOf(agental);
  assert.deepEqual(await secrets.set("GITHUB_TOKEN", "ghp_0123456789", { hosts: [" API.github.com", "api.github.com"] }), kept);
  assert.deepEqual([sent[0]?.path, sent[1]?.path], ["/v1/secrets/key", "/v1/me"]);
  const made = sent[2]!;
  assert.deepEqual([made.method, made.path], ["POST", "/v1/secrets"]);
  const body = made.body as { name: string; hosts: string[]; sealed: Array<{ kid: string }> };
  assert.deepEqual([body.name, body.hosts, body.sealed.map((e) => e.kid)], ["GITHUB_TOKEN", ["api.github.com"], [key.kid]]);
  assert.ok(!JSON.stringify(body).includes("ghp_0123456789"));

  await secrets.set("GITHUB_TOKEN", "ghp_9876543210", { hosts: ["api.github.com"] });
  assert.deepEqual([sent[6]?.method, sent[6]?.path], ["PUT", "/v1/secrets/GITHUB_TOKEN"]);
  assert.deepEqual((sent[6]?.body as { sealed: unknown[] }).sealed, (sent[5]?.body as { sealed: unknown[] }).sealed);
  assert.ok(!JSON.stringify(sent[6]?.body).includes("ghp_9876543210"));
});

test("an account secret ignores test keys by default, seals to agental and test when opted in, excludes test for connection-app/sign-in-code, and rejects test-only", async () => {
  const agentalKey = sealedVectors.keys.key!;
  const otherPub = sealedVectors.keys.orgKey!;
  const root = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(sealedVectors.root.seed, "base64url")]), format: "der", type: "pkcs8" });
  const testUnsigned = { kid: otherPub.kid, suite: otherPub.suite as string, owner: "test", publicKey: otherPub.publicKey as string, seq: 1, notAfter: "2029-12-19T00:00:00Z" };
  const testKey = { ...testUnsigned, signature: sign(null, Buffer.from(`agental sealing key v2\n${testUnsigned.kid}\n${testUnsigned.suite}\n${testUnsigned.owner}\n${testUnsigned.publicKey}\n1\n${testUnsigned.notAfter}`), root).toString("base64url") };

  // Default (no opt-in): ignores testKey and seals solely to agentalKey (SEC-SEAL-1, SEC-SEAL-3).
  const kept = { name: "GITHUB_TOKEN", hosts: ["api.github.com"], sealedTo: [agentalKey.kid], usedBy: { templates: [], sandboxes: [] }, refused: [], createdAt: "", updatedAt: "" };
  const { agental: aDefault, sent: sDefault } = scripted(
    json(200, { keys: [testKey, agentalKey] }),
    json(200, { activeOrganizationId: "org_1" }),
    json(201, kept),
  );
  await accountSecretsOf(aDefault).set("GITHUB_TOKEN", "ghp_0123456789", { hosts: ["api.github.com"] });
  assert.deepEqual((sDefault[2]!.body as { sealed: Array<{ kid: string }> }).sealed.map((e) => e.kid), [agentalKey.kid]);

  // Opted-in AccountSecrets: seals to [agentalKey, testKey] in that exact order.
  const { agental: aOpt, sent: sOpt } = scripted(
    json(200, { keys: [testKey, agentalKey] }),
    json(200, { activeOrganizationId: "org_1" }),
    json(201, { ...kept, sealedTo: [agentalKey.kid, testKey.kid] }),
  );
  const optSecrets = new AccountSecrets((aOpt as unknown as { http: ConstructorParameters<typeof AccountSecrets>[0] }).http, [sealedVectors.root.publicKey], true);
  await optSecrets.set("GITHUB_TOKEN", "ghp_0123456789", { hosts: ["api.github.com"] });
  assert.deepEqual((sOpt[2]!.body as { sealed: Array<{ kid: string }> }).sealed.map((e) => e.kid), [agentalKey.kid, testKey.kid]);

  // Opted-in sealForAccount includes testKey for tailscale-oauth, excludes it for connection-app and sign-in-code, and rejects test-only.
  const { sealForAccount } = await import("../src/secrets.js");
  const { agental: aTs } = scripted(json(200, { keys: [testKey, agentalKey] }), json(200, { activeOrganizationId: "org_1" }));
  const tsEnv = await sealForAccount((aTs as unknown as { http: Parameters<typeof sealForAccount>[0] }).http, [sealedVectors.root.publicKey], "TAILSCALE_OAUTH", "tskey-client-1", ["api.tailscale.com"], "tailscale-oauth", true);
  assert.deepEqual(tsEnv.map((e) => e.kid), [agentalKey.kid, testKey.kid]);

  const { agental: a2 } = scripted(json(200, { keys: [testKey, agentalKey] }), json(200, { activeOrganizationId: "org_1" }));
  const appEnvelopes = await sealForAccount((a2 as unknown as { http: Parameters<typeof sealForAccount>[0] }).http, [sealedVectors.root.publicKey], "MY_APP", "secret-val", ["github.com"], "connection-app", true);
  assert.deepEqual(appEnvelopes.map((e) => e.kid), [agentalKey.kid]);

  const { agental: a3 } = scripted(json(200, { keys: [testKey, agentalKey] }), json(200, { activeOrganizationId: "org_1" }));
  const codeEnvelopes = await sealForAccount((a3 as unknown as { http: Parameters<typeof sealForAccount>[0] }).http, [sealedVectors.root.publicKey], "CLAUDE_CODE_OAUTH_TOKEN", "code#state", ["platform.claude.com"], "sign-in-code", true);
  assert.deepEqual(codeEnvelopes.map((e) => e.kid), [agentalKey.kid]);

  const { agental: aOnly } = scripted(json(200, { keys: [testKey] }));
  await assert.rejects(sealForAccount((aOnly as unknown as { http: Parameters<typeof sealForAccount>[0] }).http, [sealedVectors.root.publicKey], "GITHUB_TOKEN", "ghp_0123456789", ["api.github.com"], "variable", true), /no key of agental's servers/);
});

test("an account secret is not sent when its value is short, no key of agental's is published, or the key is not signed by a known root", async () => {
  const key = sealedVectors.keys.key!;
  const { agental, sent } = scripted(
    json(200, { keys: [{ ...key, owner: "organization" }] }),
    json(200, { keys: [key] }),
    json(200, { activeOrganizationId: "org_1" }),
  );
  const secrets = accountSecretsOf(agental);
  await assert.rejects(secrets.set("TOKEN", "short", { hosts: ["a.test"] }), /at least 8/);
  await assert.rejects(secrets.set("TOKEN", "long enough", { hosts: ["a.test"] }), /no key of agental's servers/);
  await assert.rejects(agental.secrets.set("TOKEN", "long enough", { hosts: ["a.test"] }), (error) => error instanceof AgentalError && /not signed/.test(String(error)));
  assert.ok(sent.every((request) => request.method === "GET"));
});

test("an account secret is listed, read, narrowed and deleted, and a template or sandbox uses one by name", async () => {
  const kept = { name: "GITHUB_TOKEN", hosts: ["api.github.com"], sealedTo: ["sk_1"], usedBy: { templates: [], sandboxes: [] }, refused: [], createdAt: "", updatedAt: "" };
  const { agental, sent } = scripted(
    json(200, { secrets: [kept] }),
    json(200, kept),
    json(200, kept),
    json(200, { usedBy: { templates: ["tpl_0000000000000002"], sandboxes: [] } }),
    json(200, template()),
    json(200, { ...kept, usedBy: { templates: ["tpl_0000000000000002"], sandboxes: [] } }),
    new Response(null, { status: 204 }),
  );
  assert.deepEqual(await agental.secrets.list(), [kept]);
  assert.deepEqual(await agental.secrets.get("GITHUB_TOKEN"), kept);
  await agental.secrets.narrowHosts("GITHUB_TOKEN", ["api.github.com"]);
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["PUT", "/v1/secrets/GITHUB_TOKEN", { hosts: ["api.github.com"] }]);
  assert.deepEqual(await agental.secrets.delete("GITHUB_TOKEN"), { templates: ["tpl_0000000000000002"], sandboxes: [] });
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["DELETE", "/v1/secrets/GITHUB_TOKEN"]);

  const made = await agental.templates.get("tpl_0000000000000002");
  assert.deepEqual((await made.secrets.use("GITHUB_TOKEN")).usedBy.templates, ["tpl_0000000000000002"]);
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["PUT", "/v1/templates/tpl_0000000000000002/secrets/GITHUB_TOKEN"]);
  await made.secrets.unuse("GITHUB_TOKEN");
  assert.deepEqual([sent[6]?.method, sent[6]?.path], ["DELETE", "/v1/templates/tpl_0000000000000002/secrets/GITHUB_TOKEN"]);
});

/** The account's Tailscale client of a scripted client, trusting the vectors' root key. */
function tailscaleOf(agental: Agental): Tailscale {
  return new Tailscale((agental as unknown as { http: ConstructorParameters<typeof Tailscale>[0] }).http, [sealedVectors.root.publicKey]);
}

test("Tailscale: the OAuth client's secret is sealed here to agental's keys and sent with its id, never in the clear; a sandbox and a template join and leave the tailnet", async () => {
  const key = sealedVectors.keys.key!;
  const connected = { connected: true, clientId: "kTest1CNTRL", sealedTo: [key.kid], connectedAt: "2026-12-02T00:00:00.000Z", updatedAt: "2026-12-02T00:00:00.000Z" };
  const node = { on: true, name: "build", tags: ["tag:ci"], acceptRoutes: ["10.1.0.0/16"], exitNode: null, keepAddress: true, updatedAt: "2026-12-02T00:00:00.000Z" };
  const { agental, sent } = scripted(
    json(200, { keys: [key, { ...key, kid: "sk_theirs", owner: "organization" }] }),
    json(200, { activeOrganizationId: "org_1" }),
    json(200, connected),
    json(200, connected),
    new Response(null, { status: 204 }),
    json(201, sandbox()),
    json(200, node),
    json(200, node),
    new Response(null, { status: 204 }),
    json(200, template()),
    json(200, { on: true, tags: ["tag:ci"], acceptRoutes: [], exitNode: null, keepAddress: false, updatedAt: "2026-12-02T00:00:00.000Z" }),
    new Response(null, { status: 204 }),
  );
  const tailscale = tailscaleOf(agental);
  assert.deepEqual(await tailscale.connect("kTest1CNTRL", "tskey-client-kTest1CNTRL-averysecretvalue"), connected);
  const put = sent[2]!;
  assert.deepEqual([put.method, put.path], ["PUT", "/v1/integrations/tailscale"]);
  const body = put.body as { clientId: string; clientSecret: Array<{ kid: string }> };
  assert.deepEqual([body.clientId, body.clientSecret.map((one) => one.kid)], ["kTest1CNTRL", [key.kid]]);
  assert.ok(!JSON.stringify(sent).includes("averysecretvalue"));
  assert.equal((await tailscale.get()).clientId, "kTest1CNTRL");
  await tailscale.disconnect();
  assert.deepEqual([sent[4]?.method, sent[4]?.path], ["DELETE", "/v1/integrations/tailscale"]);

  // A create joins; a sandbox joins, reads and leaves.
  const made = await agental.sandboxes.create({ name: "build", tailnet: { tags: ["tag:ci"] } });
  assert.deepEqual(sent[5]?.body, { name: "build", tailnet: { tags: ["tag:ci"] } });
  assert.deepEqual(await made.joinTailnet({ tags: ["tag:ci"], acceptRoutes: ["10.1.0.0/16"], keepAddress: true }), node);
  assert.deepEqual([sent[6]?.method, sent[6]?.path, sent[6]?.body], ["PUT", "/v1/sandboxes/sbx_0123456789abcdef/tailnet", { tags: ["tag:ci"], acceptRoutes: ["10.1.0.0/16"], keepAddress: true }]);
  assert.equal((await made.tailnet()).on, true);
  await made.leaveTailnet();
  assert.deepEqual([sent[8]?.method, sent[8]?.path], ["DELETE", "/v1/sandboxes/sbx_0123456789abcdef/tailnet"]);

  const tpl = await agental.templates.get("tpl_0000000000000002");
  assert.equal((await tpl.setTailnet({ tags: ["tag:ci"] })).on, true);
  assert.deepEqual([sent[10]?.method, sent[10]?.path, sent[10]?.body], ["PUT", "/v1/templates/tpl_0000000000000002/tailnet", { tags: ["tag:ci"] }]);
  await tpl.removeTailnet();
  assert.deepEqual([sent[11]?.method, sent[11]?.path], ["DELETE", "/v1/templates/tpl_0000000000000002/tailnet"]);
  assert.equal(sent.length, 12);
});

test("Tailscale: a value that is not a client's secret, or a key not signed by a known root, sends nothing", async () => {
  const key = sealedVectors.keys.key!;
  const { agental, sent } = scripted(json(200, { keys: [key] }), json(200, { activeOrganizationId: "org_1" }));
  await assert.rejects(tailscaleOf(agental).connect("kTest1CNTRL", "tskey-auth-notaclientsecret"), /not Tailscale OAuth client kTest1CNTRL's secret/);
  await assert.rejects(tailscaleOf(agental).connect("kTest1CNTRL", "tskey-client-kOther1CNTRL-averysecretvalue"), /not Tailscale OAuth client kTest1CNTRL's secret/);
  await assert.rejects(agental.tailscale.connect("kTest1CNTRL", "tskey-client-kTest1CNTRL-averysecretvalue"), (error) => error instanceof AgentalError && /not signed/.test(String(error)));
  assert.ok(sent.every((request) => request.method === "GET"));
});

function connection(changes: Partial<Connection> = {}): Connection {
  return {
    id: "conn_0123456789abcdef01234567",
    name: "GITHUB_TOKEN",
    user: null,
    app: "agental:github",
    service: "github",
    state: "signing_in",
    signIn: { url: "https://api.test/v1/connections/begin?t=one-time", expiresAt: "2026-12-04T12:30:00.000Z" },
    scopes: ["repo"],
    granted: [],
    hosts: ["api.github.com", "github.com"],
    expiresAt: null,
    renewAfter: null,
    why: null,
    signedInAt: null,
    createdAt: "2026-12-04T12:00:00.000Z",
    ...changes,
  };
}

/** The connections of a scripted client, trusting the vectors' root key. */
function connectionsOf(agental: Agental): Connections {
  return new Connections((agental as unknown as { http: ConstructorParameters<typeof Connections>[0] }).http, [sealedVectors.root.publicKey]);
}

test("connections: a sign-in is begun through agental's app or one of yours, its link answered once, and asked after until it is signed in", async () => {
  const { agental, sent } = scripted(
    json(201, connection()),
    json(201, connection({ id: "conn_1", user: "user_123", app: "MY_APP", service: null })),
    json(200, connection({ signIn: { url: null, expiresAt: "" } })),
    json(200, connection({ state: "signed_in", signIn: null, signedInAt: "2026-12-04T12:01:00.000Z" })),
    json(200, { connections: [connection({ state: "signed_in" })] }),
    json(200, { connections: [] }),
  );
  const begun = await agental.connections.connect({ name: "GITHUB_TOKEN", service: "github", scopes: ["repo"] });
  assert.equal(begun.signIn?.url, "https://api.test/v1/connections/begin?t=one-time");
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["POST", "/v1/connections", { name: "GITHUB_TOKEN", service: "github", scopes: ["repo"] }]);

  await agental.connections.connect({ name: "GITHUB_TOKEN", app: "MY_APP", user: "user_123", returnUrl: "https://app.example.com/connected" });
  assert.deepEqual(sent[1]?.body, { name: "GITHUB_TOKEN", app: "MY_APP", user: "user_123", returnUrl: "https://app.example.com/connected" });

  const done = await agental.connections.waitUntilConnected(begun.id, { intervalMs: 0 });
  assert.equal(done.state, "signed_in");
  assert.deepEqual([sent[2]?.path, sent[3]?.path], ["/v1/connections/conn_0123456789abcdef01234567", "/v1/connections/conn_0123456789abcdef01234567"]);

  assert.equal((await agental.connections.list())[0]?.state, "signed_in");
  assert.equal(sent[4]?.path, "/v1/connections");
  assert.deepEqual(await agental.connections.list({ user: "user+123" }), []);
  // Percent-encoded: a bare + in a query is a space.
  assert.equal(sent[5]?.path, "/v1/connections?user=user%2B123");
});

test("connections: waitUntilConnected answers the connection as it is once its time is up", async () => {
  const { agental, sent } = scripted(json(200, connection()));
  assert.equal((await agental.connections.waitUntilConnected("conn_0123456789abcdef01234567", { timeoutMs: 0 })).state, "signing_in");
  assert.equal(sent.length, 1);
});

test("connections: one is removed by id, and all of one user's by their id", async () => {
  const { agental, sent } = scripted(new Response(null, { status: 204 }), json(200, { removed: 3 }));
  await agental.connections.remove("conn_0123456789abcdef01234567");
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["DELETE", "/v1/connections/conn_0123456789abcdef01234567"]);
  assert.equal(await agental.connections.removeUser("user_123"), 3);
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["DELETE", "/v1/connections?user=user_123"]);
});

test("connections: an app's id, secret and service are sealed here for connection-app to its token host, and its secret is never sent in the clear", async () => {
  const key = sealedVectors.keys.key!;
  const kept = { name: "MY_APP", usedBy: [], endUsers: 0, returnUrls: ["https://app.example.com/connected"], createdAt: "", updatedAt: "" };
  const { agental, sent } = scripted(
    json(200, { keys: [key, { ...key, kid: "sk_theirs", owner: "organization" }] }),
    json(200, { activeOrganizationId: "org_1" }),
    json(200, kept),
    json(200, { apps: [kept], returnUrl: "https://api.test/v1/connections/return" }),
    new Response(null, { status: 204 }),
  );
  const app = {
    clientId: "Iv1.0123456789",
    clientSecret: "averysecretclientsecret",
    service: { authorizeUrl: "https://auth.example.com/authorize", tokenUrl: "https://Auth.Example.com/token", hosts: ["API.example.com", "api.example.com"], clientAuth: "basic" as const },
    returnUrls: ["https://app.example.com/connected"],
  };
  assert.deepEqual(await connectionsOf(agental).apps.put("MY_APP", app), kept);
  const put = sent[2]!;
  assert.deepEqual([put.method, put.path], ["PUT", "/v1/connections/apps/MY_APP"]);
  const body = put.body as { sealed: { kid: string; v: number }; returnUrls: string[] };
  // One envelope, to agental's key alone, never the organization's own.
  assert.deepEqual([body.sealed.kid, body.sealed.v, body.returnUrls], [key.kid, 1, ["https://app.example.com/connected"]]);
  assert.ok(!JSON.stringify(sent).includes("averysecretclientsecret"));

  // What the box opens: the app as connect.go's connectApp reads it, sealed for the token host alone.
  const { value, tokenHost } = connectionAppValue(app);
  assert.equal(tokenHost, "auth.example.com");
  assert.deepEqual(JSON.parse(value), {
    clientId: "Iv1.0123456789",
    clientSecret: "averysecretclientsecret",
    // The host in lower case, as the box takes an address.
    service: { authorizeUrl: "https://auth.example.com/authorize", tokenUrl: "https://auth.example.com/token", hosts: ["api.example.com"], clientAuth: "basic" },
  });

  assert.equal((await agental.connections.apps.list()).returnUrl, "https://api.test/v1/connections/return");
  await agental.connections.apps.remove("MY_APP");
  assert.deepEqual([sent[4]?.method, sent[4]?.path], ["DELETE", "/v1/connections/apps/MY_APP"]);
});

test("connections: an app for a service agental's servers list is sealed with no addresses, to that service's token host, and connect names both", async () => {
  const key = sealedVectors.keys.key!;
  const { agental, sent } = scripted(json(200, { keys: [key] }), json(200, { activeOrganizationId: "org_1" }), json(200, { name: "GITHUB_APP" }), json(201, {}));
  const connections = connectionsOf(agental);
  const app = { clientId: "Iv23li", clientSecret: "averysecretclientsecret" };
  await assert.rejects(connections.apps.put("GMAIL_APP", { ...app, service: "gmail" }), /knows no service gmail .* it knows github/);
  assert.equal(sent.length, 0);
  await connections.apps.put("GITHUB_APP", { ...app, service: "github" });
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["PUT", "/v1/connections/apps/GITHUB_APP"]);
  assert.ok(!JSON.stringify(sent).includes(app.clientSecret));
  const { value, tokenHost } = connectionAppValue({ ...app, service: "github" });
  assert.deepEqual([JSON.parse(value), tokenHost], [app, "github.com"]);

  await connections.connect({ name: "GITHUB_TOKEN", service: "github", app: "GITHUB_APP", user: "user_1", returnUrl: "https://app.example.com/connected" });
  assert.deepEqual(sent[3]?.body, { name: "GITHUB_TOKEN", service: "github", app: "GITHUB_APP", user: "user_1", returnUrl: "https://app.example.com/connected" });
});

test("connections: an app the box would refuse, or a key not signed by a known root, sends nothing", async () => {
  const key = sealedVectors.keys.key!;
  const service = { authorizeUrl: "https://auth.example.com/authorize", tokenUrl: "https://auth.example.com/token", hosts: ["api.example.com"] };
  const { agental, sent } = scripted(json(200, { keys: [key] }), json(200, { activeOrganizationId: "org_1" }));
  const apps = connectionsOf(agental).apps;
  await assert.rejects(apps.put("MY_APP", { clientId: "has space", clientSecret: "averysecretclientsecret", service }), /client id/);
  await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: "short", service }), /client secret is 8 to 4096 bytes/);
  const secret = "averysecretclientsecret";
  for (const tokenUrl of [
    "http://auth.example.com/token",
    "https://auth.example.com/token?x=1",
    "https://auth.example.com/token?",
    "https://auth.example.com/token#",
    "https://user@auth.example.com/token",
    "https://auth.example.com:8443/token",
    "https://192.0.2.1/token",
    "https://localhost/token",
    "https://auth.example.com/a/../token",
    "https://auth.example.com//token",
    "https://auth.example.com/t%6Fken",
    "https://auth.example.com\t/token",
    " https://auth.example.com/token",
    "https://\u212Aey.example.com/token",
  ]) {
    await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: secret, service: { ...service, tokenUrl } }), /tokenUrl is https to a named host/, tokenUrl);
  }
  assert.equal(JSON.parse(connectionAppValue({ clientId: "id", clientSecret: secret, service: { ...service, tokenUrl: "https://auth.example.com:443/token" } }).value).service.tokenUrl, "https://auth.example.com/token");
  await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: secret, service: { ...service, authorizeUrl: "https://[bad/authorize" } }), /authorizeUrl is not an address/);
  await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: secret, service: { ...service, hosts: [] } }), /1 to 16 hosts/);
  await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: secret, service: { ...service, hosts: ["localhost"] } }), /1 to 16 hosts/);
  await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: secret, service: { ...service, hosts: ["\u212Aey.example.com"] } }), /1 to 16 hosts/);
  await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: secret, service: { ...service, authorizeParams: { state: "mine" } } }), /authorizeParams/);
  await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: secret, service: { ...service, clientAuth: "header" as never } }), /clientAuth/);
  // Bytes, as the box counts them: four characters, nine bytes.
  assert.doesNotThrow(() => connectionAppValue({ clientId: "id", clientSecret: "ééé€", service }));
  await assert.rejects(apps.put("MY_APP", { clientId: "id", clientSecret: "éé", service }), /8 to 4096 bytes/);
  assert.equal(sent.length, 0);
  await assert.rejects(agental.connections.apps.put("MY_APP", { clientId: "id", clientSecret: "averysecretclientsecret", service }), (error) => error instanceof AgentalError && /not signed/.test(String(error)));
  assert.ok(sent.every((request) => request.method === "GET"));
});

test("a create names the account's connections it uses, and the user it is made for with theirs", async () => {
  const { agental, sent } = scripted(json(201, sandbox()));
  await agental.sandboxes.create({ name: "agent-1", connections: ["GITHUB_TOKEN"], user: "user_123", userConnections: ["GOOGLE_TOKEN"] });
  assert.deepEqual(sent[0]?.body, { name: "agent-1", connections: ["GITHUB_TOKEN"], user: "user_123", userConnections: ["GOOGLE_TOKEN"] });
});

test("a subscription's sign-in is begun and asked after; Claude's pasted code is sealed here for sign-in-code alone; a template and a sandbox pick each agent", async () => {
  const key = sealedVectors.keys.key!;
  const view = { agent: "claude", secret: "CLAUDE_CODE_OAUTH_TOKEN", state: "signing_in", signIn: { userCode: null, verificationUrl: null, authorizeUrl: "https://claude.com/x", expiresAt: "" }, expiresAt: null, renewAfter: null, account: null, why: null, signedInAt: null, revokeAt: "" };
  const { agental, sent } = scripted(
    json(201, view),
    json(200, view),
    json(200, { keys: [key] }),
    json(200, { activeOrganizationId: "org_1" }),
    json(200, { ...view, state: "signed_in", signIn: null }),
    json(200, { agents: [{ agent: "claude", use: "subscription", secret: "CLAUDE_CODE_OAUTH_TOKEN", kept: "secret", signedOut: false, from: "template" }] }),
  );
  const subscriptions = new Subscriptions((agental as unknown as { http: ConstructorParameters<typeof Subscriptions>[0] }).http, [sealedVectors.root.publicKey]);
  assert.equal((await subscriptions.signIn("claude")).state, "signing_in");
  assert.deepEqual([sent[0]?.method, sent[0]?.path], ["POST", "/v1/subscriptions/claude/sign-in"]);
  await assert.rejects(subscriptions.pasteCode("claude", "no-state-part"), /after its #/);
  assert.equal((await subscriptions.pasteCode("claude", " pasted-code#state ")).state, "signed_in");
  const pasted = sent[4]!;
  assert.deepEqual([pasted.method, pasted.path], ["POST", "/v1/subscriptions/claude/code"]);
  assert.equal((pasted.body as { sealed: { kid: string } }).sealed.kid, key.kid);
  assert.ok(!JSON.stringify(pasted.body).includes("pasted-code"));
  const template = new Template((agental as unknown as { http: ConstructorParameters<typeof Template>[0] }).http, { id: "tpl_1", name: "default", default: true } as never);
  assert.equal((await template.setAgent("claude", "subscription"))[0]?.use, "subscription");
  assert.deepEqual([sent[5]?.method, sent[5]?.path, sent[5]?.body], ["PUT", "/v1/templates/tpl_1/agents/claude", { use: "subscription" }]);
});

test("the organization's SSH keys are listed, let in to every template or picked ones, moved between templates and removed, each answering the sandboxes it could not reach", async () => {
  const key = { id: "key_0", fingerprint: "SHA256:abc", type: "ssh-ed25519", comment: "ian@laptop", templates: ["*"], addedBy: "acct_1", addedAt: "2026-12-04T10:00:00.000Z" };
  const { agental, sent } = scripted(
    json(201, { key, added: true, fromTemplates: [], notReached: [] }),
    json(201, { key: { ...key, templates: ["tpl_1", "tpl_2"] }, added: true, fromTemplates: ["tpl_2"], notReached: [] }),
    json(200, { keys: [key] }),
    json(200, key),
    json(200, { key: { ...key, templates: ["tpl_1", "tpl_2"] }, notReached: ["sbx_0123456789abcdef"] }),
    json(200, { notReached: [] }),
  );
  const line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ian@laptop";
  assert.deepEqual((await agental.sshKeys.add(line)).key.templates, ["*"]);
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["POST", "/v1/ssh-keys", { publicKey: line }]);
  const picked = await agental.sshKeys.add(line, { templates: ["tpl_1"] });
  assert.deepEqual([picked.added, picked.fromTemplates], [true, ["tpl_2"]]);
  assert.deepEqual(sent[1]?.body, { publicKey: line, templates: ["tpl_1"] });
  assert.deepEqual(await agental.sshKeys.list(), [key]);
  assert.equal(sent[2]?.path, "/v1/ssh-keys");
  assert.deepEqual(await agental.sshKeys.get("key_0"), key);
  assert.equal(sent[3]?.path, "/v1/ssh-keys/key_0");
  assert.deepEqual((await agental.sshKeys.setTemplates("key_0", ["tpl_1", "tpl_2"])).notReached, ["sbx_0123456789abcdef"]);
  assert.deepEqual([sent[4]?.method, sent[4]?.body], ["PUT", { templates: ["tpl_1", "tpl_2"] }]);
  assert.deepEqual(await agental.sshKeys.remove("key_0"), []);
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["DELETE", "/v1/ssh-keys/key_0"]);
});

test("an organization's own size is made, listed and retired by its name", async () => {
  const made = { name: "build-64", vcpu: 16, memoryMb: 65536, diskGb: 200, custom: true, where: "agental", units: 32, priceMicrosPerHour: 324000, retiredAt: null, createdAt: "2026-12-04T00:00:00Z" };
  const catalog = { region: "eu", regions: ["eu"], used: 0, vmIsolation: true, sizes: [{ name: "small", vcpu: 2, memoryMb: 4096, diskGb: 40 }, made] };
  const { agental, sent } = scripted(json(201, made), json(200, catalog), json(200, { ...made, retiredAt: "2026-12-05T00:00:00Z" }));

  const size = await agental.createSize({ name: "build-64", vcpus: 16, memoryGb: 64, diskGb: 200, where: "agental" });
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["POST", "/v1/sizes", { name: "build-64", vcpus: 16, memoryGb: 64, diskGb: 200, where: "agental" }]);
  assert.equal(size.priceMicrosPerHour, 324000);

  const own = (await agental.sizes()).sizes.filter((each) => "custom" in each);
  assert.deepEqual(own.map((each) => each.name), ["build-64"]);

  const retired = await agental.retireSize("build-64");
  assert.deepEqual([sent[2]?.method, sent[2]?.path], ["DELETE", "/v1/sizes/build-64"]);
  assert.equal(retired.retiredAt, "2026-12-05T00:00:00Z");
});

test("a size made is not sent again after a failing host, since a second try would find its name taken", async () => {
  const { agental, sent } = scripted(refusal(500, "host_error"));
  await assert.rejects(agental.createSize({ name: "build-64", vcpus: 16, memoryGb: 64, diskGb: 200 }), (error: unknown) => error instanceof ApiError && error.code === "host_error");
  assert.equal(sent.length, 1);
});

test("a guild's addresses are made, listed, changed, rotated and deleted, a request waits on an event from outside, and refused calls are read", async () => {
  const trigger = {
    id: "gtr_1",
    name: "ci",
    toRole: "builder",
    channel: "general",
    url: "https://agental.run/gtr_1",
    signature: "github",
    header: null,
    ratePerMinute: 10,
    signingSecretSet: false,
    events: ["workflow_run.completed"],
    createdAt: "2026-12-08T10:00:00.000Z",
    rotatedAt: null,
  };
  const refused = { id: "call_1", triggerId: "gtr_1", at: "2026-12-08T10:05:00.000Z", status: 401, reason: "no X-Hub-Signature-256 header was sent", from: "203.0.113.9" };
  const { agental, sent } = scripted(
    json(201, { trigger, secret: "gts_first" }),
    json(200, { triggers: [trigger] }),
    json(200, { ...trigger, events: null }),
    json(200, { trigger, secret: "gts_second" }),
    new Response(null, { status: 204 }),
    json(200, { calls: [refused] }),
    json(201, { id: "gms_1", kind: "request", waitsFor: { subject: "github:acme/shop#12", event: "workflow_run.completed" } }),
  );
  const made = await agental.guilds.triggers.create("shop", { name: "ci", toRole: "builder", signature: "github", events: ["workflow_run.completed"] });
  assert.equal(made.secret, "gts_first");
  assert.deepEqual([sent[0]?.method, sent[0]?.path, sent[0]?.body], ["POST", "/v1/guilds/shop/triggers", { name: "ci", toRole: "builder", signature: "github", events: ["workflow_run.completed"] }]);
  assert.equal((await agental.guilds.triggers.list("shop"))[0]?.url, "https://agental.run/gtr_1");
  assert.deepEqual([sent[1]?.method, sent[1]?.path], ["GET", "/v1/guilds/shop/triggers"]);
  assert.equal((await agental.guilds.triggers.update("shop", "ci", { events: null })).events, null);
  assert.deepEqual([sent[2]?.method, sent[2]?.path, sent[2]?.body], ["PATCH", "/v1/guilds/shop/triggers/ci", { events: null }]);
  assert.equal((await agental.guilds.triggers.rotate("shop", "ci")).secret, "gts_second");
  assert.deepEqual([sent[3]?.method, sent[3]?.path], ["POST", "/v1/guilds/shop/triggers/ci/rotate"]);
  await agental.guilds.triggers.delete("shop", "ci");
  assert.deepEqual([sent[4]?.method, sent[4]?.path], ["DELETE", "/v1/guilds/shop/triggers/ci"]);
  assert.deepEqual(await agental.guilds.calls("shop"), [refused]);
  assert.deepEqual([sent[5]?.method, sent[5]?.path], ["GET", "/v1/guilds/shop/calls"]);
  await agental.guilds.post("shop", { as: "gmb_1", text: "Wake me when CI on #12 ends.", request: true, waitsFor: { subject: "github:acme/shop#12", event: "workflow_run.completed" } });
  assert.deepEqual(sent[6]?.body, { as: "gmb_1", text: "Wake me when CI on #12 ends.", request: true, waitsFor: { subject: "github:acme/shop#12", event: "workflow_run.completed" } });
});

test("SEC-KEY-2: no object of the SDK prints the API key: not in JSON, util.inspect or console.log, however deep", async () => {
  const key = "ag_secret_key_that_must_not_print";
  const agental = new Agental({
    apiKey: key,
    baseUrl: "https://api.test/",
    retryDelayMs: 0,
    fetch: async (input) => {
      const url = new URL(String(input));
      return url.pathname.startsWith("/v1/templates/") ? json(200, template()) : json(200, sandbox());
    },
  });
  const box = await agental.sandboxes.get("sbx_0123456789abcdef");
  const tpl = await agental.templates.get("tpl_0000000000000002");
  const roots: Record<string, unknown> = { agental, sandbox: box, template: tpl, files: box.files, commands: box.commands, secrets: tpl.secrets };

  // Every object reachable from them by any own property, hidden ones too.
  const seen = new Set<object>();
  const walk = (value: unknown, where: string): void => {
    if (typeof value === "string") {
      assert.ok(!value.includes(key), `the key is held in plain sight at ${where}`);
      return;
    }
    if ((typeof value !== "object" && typeof value !== "function") || value === null || seen.has(value)) {
      return;
    }
    seen.add(value);
    for (const name of Object.getOwnPropertyNames(value)) {
      const property = Object.getOwnPropertyDescriptor(value, name);
      if (property && "value" in property) {
        walk(property.value, `${where}.${name}`);
      }
    }
  };
  for (const [name, root] of Object.entries(roots)) {
    walk(root, name);
    assert.ok(!JSON.stringify(root).includes(key), `JSON.stringify(${name}) prints the key`);
    assert.ok(!inspect(root, { depth: Infinity, showHidden: true, getters: true }).includes(key), `util.inspect(${name}) prints the key`);
    assert.ok(!inspect(root, { depth: Infinity, customInspect: false, showHidden: true }).includes(key), `util.inspect(${name}) without custom inspects prints the key`);
  }
  assert.ok(seen.size > 20, "the walk reached the objects that hold the client");
  assert.match(JSON.stringify(box), /"http":\{"baseUrl":"https:\/\/api\.test"\}/);
});

test("#4159, SEC-KEY-2: a secret given once is read on purpose, and never in JSON, util.inspect, console.log, a spread or a clone", async () => {
  const secret = "ag_synthetic_secret_that_must_not_print";
  const trigger = { id: "trg_1", name: "ci" };
  const { agental } = scripted(
    json(201, { id: "key_1", name: "ci", secret }),
    json(201, { trigger, secret }),
    json(200, { trigger, secret }),
    json(201, { trigger, secret }),
    json(200, { trigger, secret }),
    json(201, { id: "wh_1", url: "https://example.com/hook", deliveries: [], signingSecret: secret }),
    json(200, { id: "wh_1", url: "https://example.com/hook", deliveries: [], signingSecret: secret }),
    json(201, { id: "gld_1", name: "support-desk", triggers: [{ trigger, secret }] }),
    json(201, { id: "box_1", join: { token: secret, expiresAt: "t", installCommand: `(echo AGENTAL_JOIN_TOKEN=${secret}; curl -fsSL https://agental.io/server) | sudo bash` } }),
    json(200, { id: "box_1", join: { token: secret, expiresAt: "t", installCommand: `(echo AGENTAL_JOIN_TOKEN=${secret}; curl -fsSL https://agental.io/server) | sudo bash` } }),
  );
  const key = await agental.apiKeys.create({ name: "ci", preset: "ci" });
  const jobMade = await agental.jobs.triggers.create("report");
  const jobRotated = await agental.jobs.triggers.rotate("report", "trg_1");
  const guildMade = await agental.guilds.triggers.create("shop", { name: "ci", toRole: "triage" });
  const guildRotated = await agental.guilds.triggers.rotate("shop", "ci");
  const hookMade = await agental.createWebhook({ url: "https://example.com/hook" });
  const hookRotated = await agental.rotateWebhookSecret("wh_1");
  const guild = await agental.guilds.createFrom("support-desk", { templateName: "agents" });
  const added = await agental.servers.add("own-1");
  const renewed = await agental.servers.newJoinToken("box_1");

  const read: Array<[string, unknown, string | undefined]> = [
    ["apiKeys.create", key, key.secret],
    ["jobs.triggers.create", jobMade, jobMade.secret],
    ["jobs.triggers.rotate", jobRotated, jobRotated.secret],
    ["guilds.triggers.create", guildMade, guildMade.secret],
    ["guilds.triggers.rotate", guildRotated, guildRotated.secret],
    ["createWebhook", hookMade, hookMade.signingSecret],
    ["rotateWebhookSecret", hookRotated, hookRotated.signingSecret],
    ["guilds.createFrom", guild, guild.triggers?.[0]?.secret],
    ["servers.add", added, added.join.token],
    ["servers.newJoinToken", renewed, renewed.join.token],
  ];
  for (const [where, answer, onPurpose] of read) {
    assert.equal(onPurpose, secret, `${where} gives its secret by name`);
    const shown = {
      "JSON.stringify": JSON.stringify(answer),
      "util.inspect": inspect(answer, { depth: Infinity }),
      "util.inspect with showHidden": inspect(answer, { depth: Infinity, showHidden: true }),
      "util.inspect without custom inspects": inspect(answer, { depth: Infinity, showHidden: true, customInspect: false }),
      "a template string": `${inspect(answer)}`,
      "a spread": JSON.stringify({ ...(answer as object) }),
      structuredClone: inspect(structuredClone(answer), { depth: Infinity, showHidden: true }),
    };
    for (const [how, text] of Object.entries(shown)) {
      assert.ok(!text.includes(secret), `${how} of ${where} shows the secret`);
    }
  }
  assert.ok(added.join.installCommand.includes(secret), "the install command, with its token in it, is read by name");
});

test("the audit log is read a page at a time, every entry by entries(), and exported as a file's text", async () => {
  const entry = { id: "aud_1", createdAt: "2026-12-10T09:00:00.000Z", action: "key.created", actor: { kind: "user" as const, id: "usr_1", label: "ada@example.com" }, ip: null, userAgent: null, target: null, details: {} };
  const { agental, sent } = scripted(
    json(200, { entries: [entry], nextCursor: null }),
    json(200, { entries: [entry], nextCursor: "aud_1" }),
    json(200, { entries: [{ ...entry, id: "aud_0" }], nextCursor: null }),
    new Response("id,createdAt\n", { status: 200, headers: { "content-type": "text/csv" } }),
  );
  assert.deepEqual((await agental.auditLog.list({ action: "key.*", limit: 10 })).entries, [entry]);
  assert.equal(sent[0]?.path, "/v1/audit-log?action=key.*&limit=10");
  const all: string[] = [];
  for await (const each of agental.auditLog.entries({ since: "2026-12-01T00:00:00Z" })) {
    all.push(each.id);
  }
  assert.deepEqual(all, ["aud_1", "aud_0"]);
  assert.equal(sent[2]?.path, "/v1/audit-log?since=2026-12-01T00%3A00%3A00Z&cursor=aud_1&limit=500");
  assert.equal(await agental.auditLog.export("csv"), "id,createdAt\n");
  assert.equal(sent[3]?.path, "/v1/audit-log/export?format=csv");
});

test("capability presets require explicit adoption, omission sends no grants, and revocation uses the current revision", async () => {
  const support = () => json(200, { sandboxCapabilities: true });
  const grants = {
    extendDeadline: { maxExtraSeconds: 30 }, publishEndpoint: { access: "organization" as const },
    emailOwner: { maxMessages: 2 }, stopSelf: true as const, deleteSelf: { requireRecoverySnapshot: true as const }, snapshots: { maxCount: 2, maxStorageGb: 40 },
    forks: { maxConcurrent: 2, maxSpendMicros: 500000 },
  };
  const preset = { size: "small", capabilities: grants, capabilityRevision: 7 };
  const policy = { mode: "managed", revision: 1, capabilities: grants };
  const { agental, sent } = scripted(
    json(200, template()), support(), json(200, preset), json(200, preset),
    json(201, sandbox()), support(), json(201, sandbox()), support(), json(201, sandbox()),
    json(200, policy), json(200, policy), json(200, { ...policy, revision: 2, capabilities: {} }),
    json(200, { mode: "managed", publishEndpoint: { allowed: false, access: null, reason: "not_granted" } }), refusal(409, "stale_revision"),
  );
  const t = await agental.templates.get("tpl_0000000000000002");
  assert.equal((await t.setStart({ size: "small", capabilities: grants })).capabilityRevision, 7);
  await t.setStart({ size: "small" });
  assert.deepEqual(sent[2]?.body, { size: "small", capabilities: grants });
  assert.deepEqual(sent[3]?.body, { size: "small" });
  await agental.sandboxes.create({ template: t, name: "old" });
  await agental.sandboxes.create({ template: t, name: "none", capabilities: {} });
  const box = await agental.sandboxes.create({ template: t, name: "preset", capabilities: { useTemplateRevision: 7 } });
  assert.deepEqual(sent[4]?.body, { name: "old", templateId: t.id });
  assert.deepEqual(sent[6]?.body, { name: "none", templateId: t.id, capabilities: {} });
  assert.deepEqual(sent[8]?.body, { name: "preset", templateId: t.id, capabilities: { useTemplateRevision: 7 } });
  await box.setCapabilityPolicy(0, grants);
  const saved = await box.capabilityPolicy();
  assert.deepEqual((await box.revokeCapabilities(saved.revision)).capabilities, {});
  const revoked = await box.capabilities();
  assert.equal(revoked.mode, "managed");
  assert.deepEqual(revoked.publishEndpoint, { allowed: false, access: null, reason: "not_granted" });
  await assert.rejects(box.revokeCapabilities(1), ApiError);
  assert.deepEqual(sent[9]?.body, { revision: 0, capabilities: grants });
  assert.deepEqual(sent[11]?.body, { revision: 1, capabilities: {} });
  assert.equal(sent[11]?.path, `/v1/sandboxes/${box.id}/capability-policy`);
  assert.equal(sent[12]?.path, `/v1/sandboxes/${box.id}/capabilities`);
});

test("old and disabled APIs receive no capability writes, and keys cannot issue delegation", async () => {
  const { agental, sent } = scripted(json(200, {}), json(200, template()), json(200, { sandboxCapabilities: false }));
  await assert.rejects(agental.sandboxes.create({ capabilities: {} }), /unavailable/);
  const t = await agental.templates.get("tpl_0000000000000002");
  await assert.rejects(t.setStart({ size: "small", capabilities: {} }), /unavailable/);
  await assert.rejects(agental.apiKeys.create({ name: "nested", actions: ["*", "sandbox.delegate"] }), /signed-in/);
  assert.deepEqual(sent.map((s) => s.method), ["GET", "GET", "GET"]);
});

test("SandboxSelf uses only its run token and refuses an unrecognized deadline policy", async () => {
  const env = { ...process.env };
  const token = "ags_sbx_test.1.synthetic";
  const expectedAutoStopAt = "2026-12-01T10:01:00Z";
  const discovery = { mode: "managed", autoStopAt: expectedAutoStopAt, publishEndpoint: { allowed: true, access: "organization", reason: null } };
  const responses = [
    json(200, discovery), json(200, { sandboxCapabilities: true }), json(200, discovery),
    refusal(503, "internal_error"), json(200, { autoStopAt: "2026-12-01T10:01:30Z" }),
    json(201, { url: "https://preview.test", port: 3000, access: "organization" }),
    json(200, { sandboxCapabilities: true }), json(200, { mode: "unknown" }),
    json(200, {}), refusal(403, "denied"), json(200, { autoStopAt: expectedAutoStopAt }),
  ];
  try {
    Object.assign(process.env, { AGENTAL_SANDBOX_ID: "sbx_test", AGENTAL_API_URL: "https://api.test/", AGENTAL_API_KEY: "ag_account", AGENTAL_SANDBOX_TOKEN: "" });
    assert.throws(() => new SandboxSelf(), /AGENTAL_SANDBOX_TOKEN/);
    assert.throws(() => new Agental(), /SandboxSelf/);
    assert.doesNotThrow(() => new Agental({ apiKey: "ag_explicit_external_integration" }));
    process.env.AGENTAL_SANDBOX_TOKEN = "ag_account";
    assert.throws(() => new SandboxSelf(), /AGENTAL_SANDBOX_TOKEN/);
    process.env.AGENTAL_SANDBOX_TOKEN = token;
    const sent: Request[] = [];
    const vm = new SandboxSelf({ maxRetries: 1, retryDelayMs: 0, fetch: async (url, init) => {
      sent.push(new Request(url, init));
      return responses.shift()!;
    } });
    assert.ok(!JSON.stringify(vm).includes(token) && !inspect(vm).includes(token));
    const here = await vm.capabilities();
    assert.equal(here.autoStopAt, expectedAutoStopAt);
    assert.equal(here.publishEndpoint.access, "organization");
    const input = { expectedAutoStopAt, inSeconds: 90, idempotencyKey: "deadline-1" };
    assert.equal((await vm.extendDeadline(input)).autoStopAt, "2026-12-01T10:01:30Z");
    const publication = { port: 3000, idempotencyKey: "preview-1" };
    const override = { ...publication, access: "anyone" };
    await assert.rejects(vm.publishEndpoint(override), /Only the owner/);
    assert.equal((await vm.publishEndpoint(publication)).access, "organization");
    await assert.rejects(vm.extendDeadline(input), /managed policy/);
    await assert.rejects(vm.extendDeadline(input), /unavailable/);
    await assert.rejects(vm.publishEndpoint(publication), ApiError);
    assert.equal((await vm.autoStop()).autoStopAt, expectedAutoStopAt);
    assert.equal(sent.at(-1)?.url, "https://api.test/v1/sandboxes/sbx_test/auto-stop");
    assert.ok(sent.every((r) => r.headers.get("authorization") === `Bearer ${token}` && r.redirect !== "follow"));
    assert.deepEqual(sent.filter((r) => r.method !== "GET").map((r) => r.headers.get("idempotency-key")), ["deadline-1", "deadline-1", "preview-1", "preview-1"]);
    for (const r of sent.slice(3, 5)) {
      assert.equal(r.url, "https://api.test/v1/sandboxes/sbx_test/auto-stop");
      assert.deepEqual(await r.json(), { expectedAutoStopAt, inSeconds: 90 });
    }
    assert.equal(sent[5]?.url, "https://api.test/v1/sandboxes/sbx_test/capabilities/publish-endpoint");
    assert.deepEqual(await sent[5]?.json(), { port: 3000 });
  } finally {
    process.env = env;
  }
});

test("TECH-CREATE-1: a managed create can be replayed after enrollment closes with the same key and omitted name", async () => {
  const disabled = () => json(200, { sandboxCapabilities: false });
  const { agental, sent } = scripted(
    json(200, { sandboxCapabilities: true }), json(201, sandbox()),
    disabled(), json(200, sandbox()), disabled(), refusal(503, "capabilities_disabled"),
    disabled(), json(200, {}),
  );
  const input = { capabilities: { useTemplateRevision: 7 }, template: "build", idempotencyKey: "create-01" };
  const made = await agental.sandboxes.create(input);
  assert.equal((await agental.sandboxes.create(input)).id, made.id);
  await assert.rejects(agental.sandboxes.create({ ...input, idempotencyKey: "create-02" }),
    (error: unknown) => error instanceof ApiError && error.code === "capabilities_disabled");
  await assert.rejects(agental.sandboxes.create({ capabilities: {} }), /unavailable/);
  await assert.rejects(agental.sandboxes.create(input), /unavailable/);
  const creates = sent.filter((request) => request.method === "POST");
  assert.deepEqual(creates.map((request) => request.headers.get("Idempotency-Key")), ["create-01", "create-01", "create-02"]);
  for (const request of creates) assert.deepEqual(request.body, { templateId: "build", capabilities: { useTemplateRevision: 7 } });
});

test("SandboxSelf addresses only its own grant routes, with stable retries and result keys", async () => {
  const env = { ...process.env };
  const token = "ags_sbx_parent.2.synthetic";
  const childId = "sbx_child";
  const key = "task-1+a&b";
  const result = { exitCode: null, stdout: "partial", stderr: "", truncated: true };
  const discovery = {
    emailOwner: { allowed: true, reason: null, maxMessages: 2, usedMessages: 1 },
    stopSelf: { granted: true, allowed: true, reason: null },
    snapshots: { allowed: true, reason: null, maxCount: 2, usedCount: 1, maxStorageGb: 40, usedStorageGb: 10 },
    forks: { allowed: true, reason: null, maxConcurrent: 2, maxSpendMicros: 500000, active: 0, reservedMicros: 0 },
  };
  const responses = [
    json(200, discovery), json(200, { sent: true }), json(200, { snapshotId: "snap_one" }),
    refusal(503, "internal_error"), json(200, { childId }), json(200, { children: [{ childId, status: "running" }] }),
    json(200, result), json(200, result), refusal(403, "denied"), json(200, { deleted: true }), json(200, { stopped: true }),
  ];
  try {
    Object.assign(process.env, { AGENTAL_SANDBOX_ID: "sbx_parent", AGENTAL_API_URL: "https://api.test/", AGENTAL_API_KEY: "ag_account", AGENTAL_SANDBOX_TOKEN: token });
    const sent: Request[] = [];
    const vm = new SandboxSelf({ maxRetries: 1, retryDelayMs: 0, fetch: async (url, init) => {
      sent.push(new Request(url, init));
      return responses.shift()!;
    } });
    const grants = await vm.capabilities();
    assert.equal(grants.forks.maxSpendMicros, 500000);
    assert.equal(grants.emailOwner.usedMessages, 1);
    assert.equal(grants.snapshots.usedStorageGb, 10);
    assert.equal(grants.stopSelf.granted, true);
    const mail = { subject: "Done", text: "Ready", idempotencyKey: "notify-1" };
    const custom = { ...mail, to: "other@example.test" };
    await assert.rejects(vm.emailOwner(custom), /creator/);
    await assert.rejects(vm.forkResult({ childId: "..", key }), /childId/);
    await assert.rejects(vm.stop({ idempotencyKey: "" }), /idempotencyKey/);
    assert.equal(sent.length, 1);
    assert.equal((await vm.emailOwner(mail)).sent, true);
    assert.equal((await vm.snapshot({ name: "checkpoint", idempotencyKey: "snapshot-1" })).snapshotId, "snap_one");
    assert.equal((await vm.fork({ name: "test", ttlSeconds: 600, idempotencyKey: "create-1" })).childId, childId);
    assert.equal((await vm.forks()).children[0]?.childId, childId);
    const command = ["printf", "%s", "--help"];
    assert.deepEqual(await vm.forkExec({ childId, command, timeoutMs: 1000, idempotencyKey: key }), result);
    assert.deepEqual(await vm.forkResult({ childId, key }), result);
    await assert.rejects(vm.forkResult({ childId: "sbx_other", key }), ApiError);
    assert.equal((await vm.forkDelete({ childId, idempotencyKey: "delete-1" })).deleted, true);
    assert.equal((await vm.stop({ idempotencyKey: "stop-001" })).stopped, true);
    const base = "https://api.test/v1/sandboxes/sbx_parent/capabilities";
    assert.ok(sent.every((r) => r.headers.get("authorization") === `Bearer ${token}` && r.redirect !== "follow"));
    assert.deepEqual(sent.filter((r) => r.method === "GET").map((r) => r.url), [
      base, `${base}/forks`, `${base}/forks/sbx_child/result?key=task-1%2Ba%26b`, `${base}/forks/sbx_other/result?key=task-1%2Ba%26b`,
    ]);
    assert.deepEqual(await Promise.all(sent.filter((r) => r.method === "POST").map(async (r) =>
      [r.url, r.headers.get("idempotency-key"), await r.json()])), [
      [`${base}/email-owner`, "notify-1", { subject: "Done", text: "Ready" }],
      [`${base}/snapshots`, "snapshot-1", { name: "checkpoint" }],
      [`${base}/forks`, "create-1", { name: "test", ttlSeconds: 600 }],
      [`${base}/forks`, "create-1", { name: "test", ttlSeconds: 600 }],
      [`${base}/forks/sbx_child/exec`, key, { command, timeoutMs: 1000 }],
      [`${base}/forks/sbx_child/delete`, "delete-1", {}], [`${base}/stop`, "stop-001", {}],
    ]);
  } finally {
    process.env = env;
  }
});

test("SEC-TOKEN-1: deleting this VM requires an exact ID, its own grant and the same key on retry", async () => {
  const env = { ...process.env };
  const token = "ags_sbx_parent.2.synthetic";
  const id = "sbx_parent";
  const stopSelf = { granted: true, allowed: true, reason: null };
  const deleteSelf = { granted: false, allowed: false, reason: "not_granted", requireRecoverySnapshot: false };
  const responses = [
    json(200, { stopSelf, deleteSelf }), refusal(403, "not_granted"),
    json(200, { deleteSelf: { granted: true, allowed: false, reason: "in_use_by_jobs", requireRecoverySnapshot: true } }), refusal(409, "in_use_by_jobs"),
    refusal(503, "internal_error"), json(200, { deleted: true }),
  ];
  try {
    Object.assign(process.env, { AGENTAL_SANDBOX_ID: id, AGENTAL_API_URL: "https://api.test/", AGENTAL_API_KEY: "ag_account", AGENTAL_SANDBOX_TOKEN: token });
    const sent: Request[] = [];
    const vm = new SandboxSelf({ maxRetries: 1, retryDelayMs: 0, fetch: async (url, init) => {
      sent.push(new Request(url, init));
      return responses.shift()!;
    } });
    const input = { confirmId: id, idempotencyKey: "delete-001" };
    for (const confirmId of ["", "parent", "sbx_other", id + " "]) {
      await assert.rejects(vm.deleteSelf({ ...input, confirmId }), /exact ID/);
    }
    await assert.rejects(vm.deleteSelf({ ...input, idempotencyKey: "" }), /idempotencyKey/);
    const pause = { ...input, pauseJobs: true };
    await assert.rejects(vm.deleteSelf(pause), /cannot pause jobs/);
    const waive = { ...input, requireRecoverySnapshot: false };
    await assert.rejects(vm.deleteSelf(waive), /override recovery/);
    assert.equal(sent.length, 0);
    const discovery = await vm.capabilities();
    assert.equal(discovery.stopSelf.allowed, true);
    assert.deepEqual(discovery.deleteSelf, deleteSelf);
    await assert.rejects(vm.deleteSelf({ ...input, idempotencyKey: "no-grant" }), (error: unknown) => error instanceof ApiError && error.code === "not_granted");
    const blocked = (await vm.capabilities()).deleteSelf;
    assert.equal(blocked.reason, "in_use_by_jobs");
    assert.equal(blocked.requireRecoverySnapshot, true);
    await assert.rejects(vm.deleteSelf({ ...input, idempotencyKey: "job-blocked" }), (error: unknown) => error instanceof ApiError && error.code === "in_use_by_jobs");
    assert.equal((await vm.deleteSelf(input)).deleted, true);
    assert.ok(sent.every((r) => r.headers.get("authorization") === `Bearer ${token}` && r.redirect !== "follow"));
    const writes = sent.filter((r) => r.method !== "GET");
    assert.deepEqual(writes.map((r) => r.headers.get("idempotency-key")), ["no-grant", "job-blocked", "delete-001", "delete-001"]);
    for (const r of writes) {
      assert.equal(r.method, "POST");
      assert.equal(r.url, `https://api.test/v1/sandboxes/${id}/capabilities/delete`);
      assert.deepEqual(await r.json(), { confirmId: id });
    }
  } finally {
    process.env = env;
  }
});

test("owner creates preserve the exact deletion safeguard without granting general snapshots", async () => {
  const support = () => json(200, { sandboxCapabilities: true });
  const { agental, sent } = scripted(support(), json(201, sandbox()), support(), json(201, sandbox()));
  const guarded = { deleteSelf: { requireRecoverySnapshot: true as const } };
  await agental.sandboxes.create({ name: "guarded", capabilities: guarded });
  await agental.sandboxes.create({ name: "plain", capabilities: { deleteSelf: true } });
  assert.deepEqual(sent[1]?.body, { name: "guarded", capabilities: guarded });
  assert.deepEqual(sent[3]?.body, { name: "plain", capabilities: { deleteSelf: true } });
});
