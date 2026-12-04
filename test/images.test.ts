import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { Agental, AgentalError, ApiError, type ImageBuildInfo, type ImageBuildLog, type SandboxInfo } from "../src/index.js";
import { parseDockerfile } from "../src/dockerfile.js";
import { copyHash, listContext, packContext, parseDockerignore, walkContext, type ContextEntry, type PackedContext } from "../src/image-context.js";

/**
 * Images from the SDK (docs/images.md): the Dockerfile read as the API reads it, the folder packed and hashed as the
 * agental command packs and hashes it (held to the same vectors, test/dockerignore-vectors.json and
 * test/copy-hash-vectors.json, as the command and the Python SDK; a test in the API's repository holds the bytes to the
 * command's), the upload in parts with their ETags, and a build followed to its end, against scripted answers.
 */

// --- The context and the copy hash, by the shared vectors -------------------------------------------------------------

interface DockerignoreVectors {
  cases: Array<{ why: string; dockerignore: string; files: string[]; included?: Record<string, boolean>; refused?: true }>;
}

interface CopyHashVectors {
  rootMode: string;
  entries: Array<{ path: string; type: "file"; mode: string; content: string } | { path: string; type: "folder"; mode: string } | { path: string; type: "link"; target: string }>;
  hashes: Array<{ sources: string[]; hash: string }>;
  notHashed: Array<{ sources: string[]; why: string }>;
}

const dockerignoreVectors = JSON.parse(readFileSync(new URL("./dockerignore-vectors.json", import.meta.url), "utf8")) as DockerignoreVectors;
const copyHashVectors = JSON.parse(readFileSync(new URL("./copy-hash-vectors.json", import.meta.url), "utf8")) as CopyHashVectors;

function newFolder(): string {
  const folder = path.join(mkdtempSync(path.join(tmpdir(), "sdk-images-")), "context");
  mkdirSync(folder);
  chmodSync(folder, 0o755);
  return folder;
}

function write(folder: string, relative: string, content: string): void {
  mkdirSync(path.dirname(path.join(folder, relative)), { recursive: true });
  writeFileSync(path.join(folder, relative), content);
}

test("a folder walked under each .dockerignore packs what BuildKit sends, and Docker's refusals are refused", async () => {
  for (const c of dockerignoreVectors.cases) {
    if (c.refused) {
      assert.throws(() => parseDockerignore(c.dockerignore), AgentalError, c.why);
      continue;
    }
    const folder = newFolder();
    for (const file of c.files) {
      if (file.endsWith("/")) {
        mkdirSync(path.join(folder, file), { recursive: true });
      } else {
        write(folder, file, "x");
      }
    }
    const packed = (await walkContext(folder, parseDockerignore(c.dockerignore), [])).map((entry) => entry.path);
    const sent = Object.entries(c.included!).filter(([, included]) => included).map(([relative]) => relative);
    assert.deepEqual(new Set(packed), new Set(sent), c.why);
  }
});

/** The vectors' folder, made on disk with its modes, and its list as a packed context (links out of it included). */
function copyHashFolder(): { folder: string; context: PackedContext } {
  const folder = newFolder();
  for (const entry of copyHashVectors.entries) {
    const at = path.join(folder, entry.path);
    if (entry.type === "folder") mkdirSync(at);
    else if (entry.type === "file") writeFileSync(at, entry.content);
    else symlinkSync(entry.target, at);
  }
  for (const entry of [...copyHashVectors.entries].reverse()) {
    if (entry.type !== "link") chmodSync(path.join(folder, entry.path), Number.parseInt(entry.mode, 8));
  }
  chmodSync(folder, Number.parseInt(copyHashVectors.rootMode, 8));
  const entries: ContextEntry[] = copyHashVectors.entries.map((entry) =>
    entry.type === "file"
      ? { path: entry.path, type: "file", mode: Number.parseInt(entry.mode, 8), size: Buffer.byteLength(entry.content) }
      : entry.type === "folder"
        ? { path: entry.path, type: "folder", mode: Number.parseInt(entry.mode, 8), size: 0 }
        : { path: entry.path, type: "link", mode: 0o777, size: 0, target: entry.target },
  );
  entries.sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  return { folder, context: { folder, dockerfile: "Dockerfile", rootMode: Number.parseInt(copyHashVectors.rootMode, 8), entries } };
}

test("each list of sources hashes to the vectors' hash, and what the guest would read otherwise is not hashed", async () => {
  const { context } = copyHashFolder();
  for (const c of copyHashVectors.hashes) {
    assert.equal(await copyHash(context, c.sources), c.hash, JSON.stringify(c.sources));
  }
  for (const c of copyHashVectors.notHashed) {
    assert.equal(await copyHash(context, c.sources), null, c.why);
  }
});

test("a context leaves out .dockerignore's matches and .git, packs to the same bytes every time, and its hash is of the bytes handed out", async () => {
  const folder = newFolder();
  write(folder, "Dockerfile", "FROM agental:full\nCOPY app /app\n");
  write(folder, "app/main.py", "print('hi')\n");
  write(folder, "secret.env", "TOKEN=x\n");
  write(folder, ".dockerignore", "secret.env\n");
  write(folder, ".git/HEAD", "ref: refs/heads/main\n");
  write(folder, `${"long-name-".repeat(12)}.txt`, "a path over 100 bytes takes a PAX header\n");
  const context = await listContext(folder, "Dockerfile");
  assert.deepEqual(
    context.entries.map((entry) => entry.path),
    [".dockerignore", "Dockerfile", "app", "app/main.py", `${"long-name-".repeat(12)}.txt`],
  );
  const chunks: Uint8Array[] = [];
  const packed = await packContext(context, (chunk) => {
    chunks.push(chunk);
  });
  const bytes = Buffer.concat(chunks);
  assert.equal(packed.bytes, bytes.length);
  assert.equal(packed.bytes % 512, 0);
  assert.equal(packed.sha256, createHash("sha256").update(bytes).digest("hex"));
  assert.deepEqual(await packContext(await listContext(folder, "Dockerfile")), packed, "the same folder, the same tar");
  // The first header is the folder itself, as ./, owned by 0:0, at 2000-01-01, ustar.
  assert.equal(bytes.subarray(0, 2).toString(), "./");
  assert.equal(bytes.subarray(136, 147).toString(), (946_684_800).toString(8).padStart(11, "0"));
  assert.equal(bytes.subarray(257, 262).toString(), "ustar");
});

test("a link that leads out of the folder is refused, as the build would read something else there", async () => {
  const folder = newFolder();
  write(folder, "Dockerfile", "FROM agental:full\n");
  symlinkSync("../outside", path.join(folder, "out"));
  await assert.rejects(listContext(folder, "Dockerfile"), (error: Error) => error instanceof AgentalError && /leads out of the folder/.test(error.message));
});

// --- The Dockerfile, as the API reads it ------------------------------------------------------------------------------

test("a COPY's and ADD's sources are normalised and their variables expanded, from ARGs given, their defaults, ENV and the base's PATH", () => {
  const steps = parseDockerfile(
    [
      "# syntax=docker/dockerfile:1",
      "FROM agental",
      "LABEL org.example=skipped",
      "ARG APP=web",
      "ARG MODE",
      "ENV CONF=conf",
      "COPY ./src/$APP/ /srv/",
      "COPY --chown=app:app [\"${MODE:-dev}.txt\", \"$CONF/a.ini\", \"/etc/\"]",
      "ADD a/../b \\",
      "    c/./d /x/",
      "RUN echo $PATH",
    ].join("\n"),
    { MODE: "prod" },
  );
  assert.deepEqual(
    steps.filter((step) => step.sources !== undefined).map((step) => [step.instruction, step.line, step.sources]),
    [
      ["COPY", 7, ["src/web/"]],
      ["COPY", 8, ["prod.txt", "conf/a.ini"]],
      ["ADD", 9, ["b", "c/d"]],
    ],
  );
});

test("what the API would refuse is refused before anything is sent, as ApiError dockerfile_unsupported with its line", () => {
  for (const [dockerfile, line, instruction] of [
    ["FROM python:3.12\n", 1, "FROM"],
    ["FROM agental:full\nRUN true\nVOLUME /data\n", 3, "VOLUME"],
    ["FROM agental:full\nCOPY --from=build /a /b\n", 2, "COPY"],
    ["FROM agental:full\nADD app.tar.gz /srv/\n", 2, "ADD"],
    ["FROM agental:full\nCOPY ../up /x\n", 2, "COPY"],
    ["FROM agental:full\nARG WHERE\nWORKDIR /x/${WHERE}\nRUN true\n", 3, "WORKDIR"],
  ] as const) {
    assert.throws(
      () => parseDockerfile(dockerfile),
      (error: unknown) => error instanceof ApiError && error.status === 422 && error.code === "dockerfile_unsupported" && error.line === line && error.instruction === instruction,
      dockerfile,
    );
  }
});

test("a refusal names a word as the Dockerfile writes it, never with an ARG's value in it", () => {
  for (const [body, message] of [
    ["EXPOSE $SECRET", "line 3: EXPOSE $SECRET is not supported; list each port as a number, with /tcp or /udp"],
    ["COPY $SECRET/../../x /y", "line 3: COPY $SECRET/../../x: a source cannot leave the build's folder"],
    ['ENV "$SECRET"=x', 'line 3: ENV "$SECRET" is not a name a variable can have: letters, digits and _, not starting with a digit'],
  ] as const) {
    assert.throws(
      () => parseDockerfile(`FROM agental\nARG SECRET\n${body}\n`, { SECRET: "s3cret-marker" }),
      (error: unknown) => error instanceof ApiError && error.message === message,
      body,
    );
  }
});

test("a variable that doubles itself is refused once a word passes 65,536 characters, as the API refuses it", () => {
  assert.throws(
    () => parseDockerfile(`FROM agental\nENV A=xxxxxxxx\n${"ENV A=$A$A\n".repeat(14)}`),
    // The word is A=$A$A: line 15's is "A=" and 65,536 characters.
    (error: unknown) =>
      error instanceof ApiError && error.line === 15 && error.instruction === "ENV" && error.message === "line 15: a word expands to more than 65536 characters; no step of a build takes one so long",
  );
  // A word of 65,536 characters is taken.
  assert.doesNotThrow(() => parseDockerfile(`FROM agental\nENV A=xxxxxxxx\n${"ENV A=$A$A\n".repeat(12)}COPY $A$A /y/\n`));
});

// --- The calls, against scripted answers ------------------------------------------------------------------------------

interface Asked {
  method: string;
  url: URL;
  headers: Headers;
  body: unknown;
  bytes?: Uint8Array;
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function refusal(status: number, code: string, more: Record<string, unknown> = {}): Response {
  return json(status, { error: { code, message: `${code} it is`, ...more } });
}

/** A client whose every request is answered by answer, and kept to be looked at. */
function stand(answer: (asked: Asked) => Response | Promise<Response>): { agental: Agental; asked: Asked[] } {
  const asked: Asked[] = [];
  const agental = new Agental({
    apiKey: "key_test",
    baseUrl: "https://api.test/",
    retryDelayMs: 0,
    pollIntervalMs: 0,
    fetch: async (input, init) => {
      const body = init?.body;
      const one: Asked = {
        method: init?.method ?? "GET",
        url: new URL(String(input)),
        headers: new Headers(init?.headers),
        body: typeof body === "string" ? JSON.parse(body) : undefined,
        ...(body instanceof Uint8Array ? { bytes: new Uint8Array(body) } : {}),
      };
      asked.push(one);
      return await answer(one);
    },
  });
  return { agental, asked };
}

function buildInfo(changes: Partial<ImageBuildInfo> = {}): ImageBuildInfo {
  return {
    id: "imb_0123456789abcdef",
    image: "my-app",
    number: 1,
    home: "hosted",
    state: "building",
    baseLine: "full",
    baseVersion: "ubuntu-2404-2026.12.01",
    dockerfileHash: "0".repeat(64),
    contextHash: "0".repeat(64),
    steps: [],
    workdir: null,
    user: null,
    ports: [],
    envNames: [],
    storedBytes: null,
    askedBy: "account",
    createdAt: "2026-12-03T00:00:00.000Z",
    endedAt: null,
    failure: null,
    ...changes,
  };
}

function log(output: string, from: number, state: ImageBuildLog["state"]): ImageBuildLog {
  return { output, from, next: from + output.length, dropped: 0, state };
}

const BUCKET = "https://bucket.test/upload/imc_1?X-Amz-Signature=secret-signature";
const ARG_VALUE = "an-arg-value-never-said";

function buildFolder(): string {
  const folder = newFolder();
  write(folder, "Dockerfile", "FROM agental:full\nARG TOKEN\nCOPY app /app\nRUN echo built\nCOPY [\"conf\", \"/etc/app/\"]\n");
  write(folder, "app/server.js", `console.log(${JSON.stringify("x".repeat(3000))})\n`);
  write(folder, "conf/app.ini", "port=8080\n");
  write(folder, "secret.env", "TOKEN=kept-out\n");
  write(folder, ".dockerignore", "secret.env\n");
  return folder;
}

/**
 * The API and the bucket for one build: the image not there, a context answered in parts of partBytes, each part's PUT
 * answered with its ETag (or what failPart says for its first try), and the build's log in pieces, then ready.
 */
function buildStand(options: { partBytes: number; failPart?: (number: number, tries: number) => Response | null; image?: Response; started?: Response } = { partBytes: 4096 }) {
  const parts = new Map<number, Uint8Array>();
  const tries = new Map<number, number>();
  const logs = [log("--> step 1 of 3: ARG, line 2\n", 0, "building"), log("built\n", 29, "building"), log("done\n", 35, "ready"), log("", 40, "ready")];
  let declared = 0;
  const stood = stand((asked) => {
    const route = `${asked.method} ${asked.url.pathname}`;
    if (asked.url.host === "bucket.test") {
      const number = Number(asked.url.searchParams.get("partNumber"));
      tries.set(number, (tries.get(number) ?? 0) + 1);
      const failed = options.failPart?.(number, tries.get(number)!);
      if (failed) return failed;
      parts.set(number, asked.bytes!);
      return new Response(null, { status: 200, headers: { etag: `"etag-${number}"` } });
    }
    switch (route) {
      case "GET /v1/images/my-app":
        return options.image ?? refusal(404, "image_not_found");
      case "POST /v1/images":
        return json(201, { name: "my-app", createdAt: "2026-12-03T00:00:00.000Z", current: { hosted: null, own: null }, building: null, storedBytes: 0 });
      case "POST /v1/images/my-app/contexts": {
        declared = (asked.body as { bytes: number }).bytes;
        const count = Math.ceil(declared / options.partBytes);
        const answered = Array.from({ length: count }, (_, at) => ({ number: at + 1, bytes: Math.min(options.partBytes, declared - at * options.partBytes), url: `${BUCKET}&partNumber=${at + 1}` }));
        return json(201, { context: { id: "imc_1", image: "my-app", bytes: declared, state: "uploading", createdAt: "", expiresAt: "" }, parts: answered });
      }
      case "POST /v1/images/my-app/contexts/imc_1/complete":
        return json(200, { id: "imc_1", image: "my-app", bytes: declared, state: "waiting", createdAt: "", expiresAt: "" });
      case "POST /v1/images/my-app/builds":
        return options.started ?? json(202, buildInfo());
      case "DELETE /v1/images/my-app/contexts/imc_1":
        return json(200, { id: "imc_1", image: "my-app", bytes: declared, state: "dropped", createdAt: "", expiresAt: "" });
      case "GET /v1/images/my-app/builds/1/log":
        return json(200, logs.shift() ?? log("", 40, "ready"));
      case "GET /v1/images/my-app/builds/1":
        return json(200, { number: 1, builds: [buildInfo({ state: "ready", storedBytes: 123, endedAt: "2026-12-03T00:05:00.000Z" })] });
      default:
        throw new Error(`nothing stands for ${route}`);
    }
  });
  return { ...stood, parts, tries };
}

test("build makes the image, uploads the packed folder in its parts with their ETags, and starts the build with a copy hash per COPY", async () => {
  const dir = buildFolder();
  const { agental, asked, parts } = buildStand({ partBytes: 4096 });
  const build = await agental.images.build({ name: "my-app", dir, args: { TOKEN: ARG_VALUE } });
  assert.equal(build.number, 1);
  assert.equal(build.state, "building");

  const api = asked.filter((one) => one.url.host === "api.test").map((one) => `${one.method} ${one.url.pathname}`);
  assert.deepEqual(api, ["GET /v1/images/my-app", "POST /v1/images", "POST /v1/images/my-app/contexts", "POST /v1/images/my-app/contexts/imc_1/complete", "POST /v1/images/my-app/builds"]);
  // Each part went to its own address at its exact size, with nothing of the key.
  const puts = asked.filter((one) => one.url.host === "bucket.test");
  assert.ok(puts.length >= 3, "a context of more than one part");
  for (const put of puts) {
    assert.equal(put.method, "PUT");
    assert.equal(put.headers.get("authorization"), null);
  }
  const uploaded = Buffer.concat([...parts.keys()].sort((a, b) => a - b).map((number) => parts.get(number)!));
  const context = await listContext(dir, "Dockerfile");
  const packed = await packContext(context);
  assert.equal(uploaded.length, packed.bytes);
  const call = (route: string) => asked.find((one) => `${one.method} ${one.url.pathname}` === route)!;
  assert.equal((call("POST /v1/images/my-app/contexts").body as { bytes: number }).bytes, packed.bytes);
  assert.deepEqual(call("POST /v1/images/my-app/contexts/imc_1/complete").body, { etags: puts.map((_, at) => `"etag-${at + 1}"`) });

  const started = call("POST /v1/images/my-app/builds").body as Record<string, unknown>;
  assert.equal(started["contextId"], "imc_1");
  assert.equal(started["contextHash"], createHash("sha256").update(uploaded).digest("hex"));
  assert.equal(started["dockerfile"], readFileSync(path.join(dir, "Dockerfile"), "utf8"));
  assert.equal(started["dockerfilePath"], undefined);
  assert.deepEqual(started["args"], { TOKEN: ARG_VALUE });
  assert.deepEqual(started["copyHashes"], [await copyHash(context, ["app"]), await copyHash(context, ["conf"])]);
  assert.match(String((started["copyHashes"] as unknown[])[0]), /^[0-9a-f]{64}$/);
});

test("a Dockerfile that starts with a byte order mark is sent with it, as the file in the context holds it", async () => {
  const dir = buildFolder();
  write(dir, "Dockerfile", "\uFEFFFROM agental:full\nRUN echo built\n");
  const { agental, asked } = buildStand({ partBytes: 4096 });
  await agental.images.build({ name: "my-app", dir });
  const started = asked.find((one) => `${one.method} ${one.url.pathname}` === "POST /v1/images/my-app/builds")!.body as Record<string, unknown>;
  assert.equal(started["dockerfile"], readFileSync(path.join(dir, "Dockerfile"), "utf8"));
  assert.ok(String(started["dockerfile"]).startsWith("\uFEFF"));
});

test("a part the bucket fails with a 5xx is sent again; one it refuses fails the build without saying its address", async () => {
  const dir = buildFolder();
  const flaky = buildStand({ partBytes: 4096, failPart: (number, tries) => (number === 2 && tries === 1 ? new Response("busy", { status: 503 }) : null) });
  await flaky.agental.images.build({ name: "my-app", dir });
  assert.equal(flaky.tries.get(2), 2);

  const refused = buildStand({ partBytes: 4096, failPart: (number) => (number === 1 ? new Response("no", { status: 403 }) : null) });
  await assert.rejects(refused.agental.images.build({ name: "my-app", dir, args: { TOKEN: ARG_VALUE } }), (error: Error) => {
    assert.ok(error instanceof AgentalError);
    assert.match(error.message, /refused part 1 of \d+ of the context with HTTP 403/);
    for (const secret of ["secret-signature", "bucket.test", ARG_VALUE]) {
      assert.equal(error.message.includes(secret), false, secret);
    }
    return true;
  });
  assert.equal(
    refused.asked.some((one) => one.url.pathname.endsWith("/builds")),
    false,
    "no build was started",
  );
  assert.ok(
    refused.asked.some((one) => `${one.method} ${one.url.pathname}` === "DELETE /v1/images/my-app/contexts/imc_1"),
    "the context is dropped, so that it no longer counts towards what may wait",
  );
});

test("a build refused after its context was uploaded drops the context, and the refusal is what is thrown", async () => {
  const dir = buildFolder();
  const { agental, asked } = buildStand({ partBytes: 4096, started: refusal(402, "billing_required") });
  await assert.rejects(agental.images.build({ name: "my-app", dir }), (error: unknown) => error instanceof ApiError && error.code === "billing_required");
  const api = asked.filter((one) => one.url.host === "api.test").map((one) => `${one.method} ${one.url.pathname}`);
  assert.deepEqual(api.slice(-2), ["POST /v1/images/my-app/builds", "DELETE /v1/images/my-app/contexts/imc_1"]);
});

test("a build that succeeds drops nothing", async () => {
  const { agental, asked } = buildStand({ partBytes: 4096 });
  await agental.images.build({ name: "my-app", dir: buildFolder() });
  assert.equal(asked.some((one) => one.method === "DELETE"), false);
});

test("a build under way, or a Dockerfile the API would refuse, is refused before anything is uploaded", async () => {
  const dir = buildFolder();
  const busy = buildStand({ partBytes: 4096, image: json(200, { name: "my-app", createdAt: "", current: { hosted: null, own: null }, building: 3, storedBytes: 0, builds: [], usedBy: {} }) });
  await assert.rejects(busy.agental.images.build({ name: "my-app", dir }), (error: unknown) => error instanceof ApiError && error.code === "build_under_way" && /Build 3 of my-app/.test(error.message));
  assert.deepEqual(
    busy.asked.map((one) => `${one.method} ${one.url.pathname}`),
    ["GET /v1/images/my-app"],
  );

  write(dir, "Dockerfile", "FROM agental:full\nHEALTHCHECK CMD true\n");
  const refused = buildStand({ partBytes: 4096 });
  await assert.rejects(refused.agental.images.build({ name: "my-app", dir }), (error: unknown) => error instanceof ApiError && error.code === "dockerfile_unsupported" && error.line === 2);
  assert.deepEqual(refused.asked, []);
});

test("follow hands out the log as it is printed until the build ends, reads once more after it ends, and then reads the build", async () => {
  const dir = buildFolder();
  const { agental, asked } = buildStand({ partBytes: 1 << 20 });
  const build = await agental.images.build({ name: "my-app", dir });
  const pieces: string[] = [];
  for await (const text of build.follow()) {
    pieces.push(text);
  }
  assert.deepEqual(pieces, ["--> step 1 of 3: ARG, line 2\n", "built\n", "done\n"]);
  assert.equal(build.state, "ready");
  assert.equal(build.info.storedBytes, 123);
  const reads = asked.filter((one) => one.url.pathname.endsWith("/log")).map((one) => one.url.search);
  assert.deepEqual(reads, ["?home=hosted&from=0", "?home=hosted&from=29", "?home=hosted&from=35", "?home=hosted&from=40"]);
});

test("wait answers the build as it ended, a failed one too, and stops waiting alone on its signal", async () => {
  // A build that never ends, for the signal to stop the waiting.
  const { agental } = stand(() => json(200, { number: 2, builds: [buildInfo({ number: 2 })] }));
  let reads = 0;
  const { agental: ending } = stand(() => {
    reads += 1;
    const state = reads < 3 ? "building" : "failed";
    return json(200, { number: 2, builds: [buildInfo({ number: 2, state, failure: state === "failed" ? { code: "step_failed", message: "A step failed.", line: 4 } : null })] });
  });
  const build = await ending.images.getBuild("my-app", 2);
  assert.equal((await build.wait()).state, "failed");
  assert.equal(build.info.failure?.code, "step_failed");
  assert.equal(reads, 3);

  const stopped = new AbortController();
  const never = await agental.images.getBuild("my-app", 2);
  stopped.abort(new Error("stopped waiting"));
  await assert.rejects(never.wait({ signal: stopped.signal }), /stopped waiting/);
});

test("cancel and delete send the build's home, and answer it as it is after; a refusal is the API's", async () => {
  const { agental, asked } = stand((asked) => {
    const route = `${asked.method} ${asked.url.pathname}${asked.url.search}`;
    switch (route) {
      case "GET /v1/images/my-app/builds/4":
        return json(200, { number: 4, builds: [buildInfo({ number: 4 })] });
      case "POST /v1/images/my-app/builds/4/cancel?home=hosted":
        return json(200, buildInfo({ number: 4, state: "failed", failure: { code: "cancelled", message: "The build was cancelled.", line: null } }));
      case "DELETE /v1/images/my-app/builds/4?home=hosted":
        return refusal(409, "image_in_use", { usedBy: { templates: [{ id: "tpl_1", name: "web" }], sandboxes: [], snapshots: [], snapshotCopies: [], archives: [] } });
      default:
        throw new Error(`nothing stands for ${route}`);
    }
  });
  const build = await agental.images.getBuild("my-app", 4);
  await build.cancel();
  assert.equal(build.state, "failed");
  assert.equal(build.info.failure?.code, "cancelled");
  await assert.rejects(build.delete(), (error: unknown) => error instanceof ApiError && error.code === "image_in_use" && error.usedBy?.templates[0]?.name === "web");
  assert.equal(asked.length, 3);
});

test("images are listed, read, made and deleted by name", async () => {
  const image = { name: "my app", createdAt: "", current: { hosted: null, own: null }, building: null, storedBytes: 0 };
  const { agental, asked } = stand((asked) => {
    const route = `${asked.method} ${asked.url.pathname}`;
    if (route === "GET /v1/images") return json(200, { images: [image] });
    if (route === "GET /v1/images/my%20app") return json(200, { ...image, builds: [], usedBy: { templates: [], sandboxes: [], snapshots: [], snapshotCopies: [], archives: [] } });
    if (route === "POST /v1/images") return json(201, image);
    if (route === "DELETE /v1/images/my%20app") return new Response(null, { status: 204 });
    throw new Error(`nothing stands for ${route}`);
  });
  assert.equal((await agental.images.list())[0]?.name, "my app");
  assert.deepEqual((await agental.images.get("my app")).builds, []);
  await agental.images.create("my app");
  await agental.images.delete("my app");
  assert.deepEqual(asked[2]!.body, { name: "my app" });
  assert.deepEqual(
    asked.map((one) => one.method),
    ["GET", "GET", "POST", "DELETE"],
  );
});

test("a sandbox and a template's start name an image as the API takes it", async () => {
  const sandbox = { id: "sbx_0123456789abcdef", name: "agent-1", status: "running" } as SandboxInfo;
  const start = { size: "small", snapshotId: null, image: "my-app@3", ttlSeconds: null, region: null, spot: null };
  const { agental, asked } = stand((asked) => {
    const route = `${asked.method} ${asked.url.pathname}`;
    if (route === "POST /v1/sandboxes") return json(201, sandbox);
    if (route === "GET /v1/templates/tpl_1") return json(200, { id: "tpl_1", name: "web", default: false, start });
    if (route === "PUT /v1/templates/tpl_1/start") return json(200, start);
    throw new Error(`nothing stands for ${route}`);
  });
  await agental.sandboxes.create({ image: "my-app" });
  await agental.sandboxes.create({ image: null });
  const template = await agental.templates.get("tpl_1");
  assert.equal((await template.setStart({ size: "small", image: "my-app@3" })).image, "my-app@3");
  assert.equal((asked[0]!.body as { image?: string }).image, "my-app");
  assert.equal((asked[1]!.body as { image?: string | null }).image, null);
  assert.deepEqual(asked[3]!.body, { size: "small", image: "my-app@3" });
});
