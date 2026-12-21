import assert from "node:assert/strict";
import { generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { createServer as createTlsServer, type TLSSocket } from "node:tls";
import test from "node:test";

import { Agental } from "../src/client.js";
import {
  DataPlaneSession,
  E2E_GUEST_SUBPROTOCOL,
  GUEST_FRAME_ERROR,
  GUEST_FRAME_EXIT,
  GUEST_FRAME_HEARTBEAT,
  GUEST_FRAME_STDERR,
  GUEST_FRAME_STDOUT,
  GuestFrameDecoder,
  decodeGuestFrames,
  verifyDataPlaneAttestation,
} from "../src/data-plane.js";
import { ConnectionError } from "../src/errors.js";
import {
  admittingKeyId,
  admittingKeyMessage,
  certificateMessage,
  type AdmittingKey,
  type BoxCertificate,
} from "../src/org-sealing.js";
import { ROOT_PUBLIC_KEYS, SealingError } from "../src/sealed.js";
import type { DataPlaneAttestation, SandboxE2ETunnel } from "../src/types.js";
import type { WebSocketLike } from "../src/terminal.js";

function encodeFrame(type: number, payload: Buffer | string): Buffer {
  const body = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  const header = Buffer.alloc(5);
  header[0] = type;
  header.writeUInt32BE(body.length, 1);
  return Buffer.concat([header, body]);
}

function ed25519Pair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ type: "spki", format: "der" });
  const raw = der.subarray(der.length - 32);
  return {
    publicKey,
    privateKey,
    raw,
    b64u: raw.toString("base64url"),
    signText: (text: string) => sign(null, Buffer.from(text, "utf8"), privateKey).toString("base64url"),
  };
}

function selfSignedEd25519Cert(cn: string): { keyPem: string; certPem: string; signPubB64u: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "agental-dp-cert-"));
  try {
    const keyPath = path.join(dir, "key.pem");
    const certPath = path.join(dir, "cert.pem");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "ed25519",
        "-nodes",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-subj",
        `/CN=${cn}`,
      ],
      { stdio: "pipe" },
    );
    const keyPem = readFileSync(keyPath, "utf8");
    const certPem = readFileSync(certPath, "utf8");
    const x509 = new X509Certificate(certPem);
    const spki = x509.publicKey.export({ type: "spki", format: "der" });
    return { keyPem, certPem, signPubB64u: spki.subarray(spki.length - 32).toString("base64url") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function makeAttestation(
  boxId: string,
  orgId: string,
  signPub: string,
  orgRoot: ReturnType<typeof ed25519Pair>,
  now = new Date("2026-12-20T12:00:00Z"),
): Promise<{ att: DataPlaneAttestation; admittingKey: AdmittingKey; cert: BoxCertificate }> {
  const adm = ed25519Pair();
  const seal = generateKeyPairSync("x25519").publicKey.export({ type: "spki", format: "der" });
  const sealB64u = seal.subarray(seal.length - 32).toString("base64url");
  const admittingKey: AdmittingKey = {
    kid: await admittingKeyId(adm.raw),
    owner: orgId,
    publicKey: adm.b64u,
    signature: "",
  };
  admittingKey.signature = orgRoot.signText(admittingKeyMessage(admittingKey));
  const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const cert: BoxCertificate = {
    box: boxId,
    identity: { sign: signPub, seal: sealB64u },
    fleet: orgId,
    admittedAt: iso(now.getTime() - 3600_000),
    issuedAt: iso(now.getTime() - 60_000),
    notAfter: iso(now.getTime() + 86_400_000),
    admittingKid: admittingKey.kid,
    signature: "",
  };
  cert.signature = adm.signText(certificateMessage(cert));
  return {
    att: { boxId, orgId, identitySignPub: signPub, certificate: cert, admittingKey },
    admittingKey,
    cert,
  };
}

test("GuestFrameDecoder handles split chunks, multiple frames, and rejects oversized/truncated frames", () => {
  const combined = Buffer.concat([
    encodeFrame(GUEST_FRAME_STDOUT, "hello "),
    encodeFrame(GUEST_FRAME_HEARTBEAT, ""),
    encodeFrame(GUEST_FRAME_STDERR, "warn"),
    encodeFrame(GUEST_FRAME_EXIT, JSON.stringify({ code: 0, timedOut: false, truncated: false })),
  ]);
  const dec = new GuestFrameDecoder();
  const out = [];
  for (let i = 0; i < combined.length; i += 3) {
    out.push(...dec.push(combined.subarray(i, i + 3)));
  }
  dec.finish();
  assert.equal(out.length, 4);
  assert.equal(new TextDecoder().decode(out[0]!.payload), "hello ");
  assert.equal(out[1]!.type, GUEST_FRAME_HEARTBEAT);
  assert.equal(new TextDecoder().decode(out[2]!.payload), "warn");
  assert.equal(out[3]!.type, GUEST_FRAME_EXIT);

  assert.throws(() => decodeGuestFrames(Buffer.from([1, 0, 2, 0, 0])), /too large/);
  assert.throws(() => decodeGuestFrames(Buffer.from([1, 0, 0, 0, 5, 65])), /Truncated/);
});

test("verifyDataPlaneAttestation enforces full orgRoot -> admittingKey -> cert -> TLS leaf chain", async () => {
  const now = new Date("2026-12-20T12:00:00Z");
  const orgRoot = ed25519Pair();
  const leaf = ed25519Pair();
  const boxId = "box_0123456789abcdef";
  const orgId = "org_acme";
  const { att } = await makeAttestation(boxId, orgId, leaf.b64u, orgRoot, now);

  await verifyDataPlaneAttestation(att, { boxId, orgId, tlsPeerSignPub: leaf.b64u }, { roots: [orgRoot.b64u], now });

  await assert.rejects(
    verifyDataPlaneAttestation(att, { boxId: "box_fedcba9876543210", orgId, tlsPeerSignPub: leaf.b64u }, { roots: [orgRoot.b64u], now }),
    SealingError,
  );
  await assert.rejects(
    verifyDataPlaneAttestation(att, { boxId, orgId: "org_other", tlsPeerSignPub: leaf.b64u }, { roots: [orgRoot.b64u], now }),
    SealingError,
  );
  await assert.rejects(
    verifyDataPlaneAttestation(att, { boxId, orgId, tlsPeerSignPub: ed25519Pair().b64u }, { roots: [orgRoot.b64u], now }),
    SealingError,
  );
  await assert.rejects(
    verifyDataPlaneAttestation(att, { boxId, orgId, tlsPeerSignPub: leaf.b64u }, { roots: [ed25519Pair().b64u], now }),
    SealingError,
  );
  // Agental root must never be accepted for org groups (SEC-SEAL-3).
  if (ROOT_PUBLIC_KEYS.length > 0) {
    await assert.rejects(
      verifyDataPlaneAttestation(att, { boxId, orgId, tlsPeerSignPub: leaf.b64u }, { roots: [...ROOT_PUBLIC_KEYS], now }),
      /agental's root key/,
    );
  }
  // Expired certificate fails closed.
  await assert.rejects(
    verifyDataPlaneAttestation(att, { boxId, orgId, tlsPeerSignPub: leaf.b64u }, { roots: [orgRoot.b64u], now: new Date("2026-12-25T00:00:00Z") }),
    SealingError,
  );
});

function startMockDataPlaneTls(
  cert: { keyPem: string; certPem: string },
  getAtt: () => unknown,
  expectedToken: string,
  observedAuth: string[],
) {
  const files = new Map<string, Buffer>();
  const server = createTlsServer(
    { key: cert.keyPem, cert: cert.certPem, minVersion: "TLSv1.3", maxVersion: "TLSv1.3" },
    (sock: TLSSocket) => {
      let buf = Buffer.alloc(0);
      const handle = () => {
        while (true) {
          const idx = buf.indexOf("\r\n\r\n");
          if (idx === -1) return;
          const head = buf.subarray(0, idx).toString("utf8");
          const lines = head.split("\r\n");
          const [method, rawTarget] = (lines[0] ?? "").split(" ");
          const headers: Record<string, string> = {};
          for (let i = 1; i < lines.length; i++) {
            const c = lines[i]!.indexOf(":");
            if (c > 0) headers[lines[i]!.slice(0, c).trim().toLowerCase()] = lines[i]!.slice(c + 1).trim();
          }
          const cl = Number(headers["content-length"] ?? "0");
          if (buf.length < idx + 4 + cl) return;
          const body = buf.subarray(idx + 4, idx + 4 + cl);
          buf = buf.subarray(idx + 4 + cl);

          if (headers["authorization"]) observedAuth.push(headers["authorization"]);

          const writeResp = (status: number, reason: string, respHeaders: Record<string, string>, payload: Buffer | string = "") => {
            const b = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
            let s = `HTTP/1.1 ${status} ${reason}\r\nContent-Length: ${b.length}\r\nConnection: keep-alive\r\n`;
            for (const [k, v] of Object.entries(respHeaders)) s += `${k}: ${v}\r\n`;
            sock.write(Buffer.concat([Buffer.from(s + "\r\n", "utf8"), b]));
          };

          if (method === "GET" && rawTarget === "/v1/data-plane/attestation") {
            writeResp(200, "OK", { "Content-Type": "application/json" }, JSON.stringify(getAtt()));
            continue;
          }
          if (headers["authorization"] !== `Bearer ${expectedToken}`) {
            writeResp(401, "Unauthorized", { "Content-Type": "application/json" }, JSON.stringify({ error: { code: "unauthorized", message: "bad token" } }));
            continue;
          }
          const url = new URL(`http://box${rawTarget}`);
          if (method === "POST" && url.pathname.endsWith("/guest/v1/exec")) {
            const parsed = JSON.parse(body.toString("utf8")) as { command: string[] };
            if (parsed.command.includes("boom")) {
              writeResp(200, "OK", { "Content-Type": "application/vnd.agental.frames" }, encodeFrame(GUEST_FRAME_ERROR, JSON.stringify({ code: "guest_fail", message: "boom" })));
            } else if (parsed.command[0] === "frames") {
              // Ends cleanly after exactly the frames the test names, as a box does when the sandbox stops mid-command.
              const frames = (JSON.parse(parsed.command[1]!) as Array<[number, string]>).map(([type, payload]) => encodeFrame(type, payload));
              writeResp(200, "OK", { "Content-Type": "application/vnd.agental.frames" }, Buffer.concat(frames));
            } else {
              const frames = Buffer.concat([
                encodeFrame(GUEST_FRAME_STDOUT, `ran:${parsed.command.join(" ")}`),
                encodeFrame(GUEST_FRAME_STDERR, "ok-err"),
                encodeFrame(GUEST_FRAME_EXIT, JSON.stringify({ code: 0, timedOut: false, truncated: false })),
              ]);
              writeResp(200, "OK", { "Content-Type": "application/vnd.agental.frames" }, frames);
            }
            continue;
          }
          if (method === "PUT" && url.pathname.endsWith("/guest/v1/files")) {
            files.set(url.searchParams.get("path") ?? "", Buffer.from(body));
            writeResp(204, "No Content", {});
            continue;
          }
          if (method === "GET" && url.pathname.endsWith("/guest/v1/files")) {
            const found = files.get(url.searchParams.get("path") ?? "");
            if (!found) writeResp(404, "Not Found", { "Content-Type": "application/json" }, JSON.stringify({ error: { code: "not_found", message: "missing" } }));
            else writeResp(200, "OK", { "Content-Type": "application/octet-stream" }, found);
            continue;
          }
          if (method === "DELETE" && url.pathname.endsWith("/guest/v1/files")) {
            files.delete(url.searchParams.get("path") ?? "");
            writeResp(204, "No Content", {});
            continue;
          }
          if (method === "GET" && url.pathname.endsWith("/guest/v1/folder")) {
            writeResp(200, "OK", { "Content-Type": "application/json" }, JSON.stringify({ entries: [...files.keys()].map((name) => ({ name, type: "file" })) }));
            continue;
          }
          if (url.pathname.includes("/sites/")) {
            writeResp(200, "OK", { "Content-Type": "text/plain" }, `site:${headers["authorization"]}:${headers["x-sandbox-authorization"] ?? ""}`);
            continue;
          }
          writeResp(404, "Not Found", {});
        }
      };
      sock.on("data", (c) => {
        buf = Buffer.concat([buf, c]);
        handle();
      });
    },
  );
  return server;
}

test("DataPlaneSession direct TLS 1.3 verifies attestation before sending token and supports exec/files/sites", async () => {
  const now = new Date("2026-12-20T12:00:00Z");
  const orgRoot = ed25519Pair();
  const boxId = "box_0123456789abcdef";
  const orgId = "org_acme";
  const sandboxId = "sbx_0123456789abcdef";
  const token = "agcap1.test-secret-token";
  const cert = selfSignedEd25519Cert(`${boxId}.box.agental.internal`);
  const { att } = await makeAttestation(boxId, orgId, cert.signPubB64u, orgRoot, now);
  const observedAuth: string[] = [];

  const server = startMockDataPlaneTls(cert, () => att, token, observedAuth);
  await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
  const port = (server.address() as AddressInfo).port;
  try {
    const session = await DataPlaneSession.connectDirect({
      endpoint: `https://127.0.0.1:${port}`,
      boxId,
      orgId,
      sandboxId,
      token,
      orgRoots: [orgRoot.b64u],
      now,
    });
    try {
      const res = await session.exec(["echo", "direct"]);
      assert.deepEqual(res, { exitCode: 0, stdout: "ran:echo direct", stderr: "ok-err", truncated: false });

      const events = [];
      for await (const ev of session.execStream(["echo", "stream"])) events.push(ev);
      assert.deepEqual(events, [
        { type: "stdout", data: "ran:echo stream" },
        { type: "stderr", data: "ok-err" },
        { type: "exit", exitCode: 0 },
      ]);

      const framed = (...frames: Array<[number, string]>) => ["frames", JSON.stringify(frames)];
      const drain = async (command: string[]) => {
        const seen = [];
        for await (const ev of session.execStream(command)) seen.push(ev);
        return seen;
      };

      // A command cut off before its exit is never a success, with output before the cut or none.
      for (const cut of [framed([GUEST_FRAME_STDOUT, "half"]), framed()]) {
        await assert.rejects(() => session.exec(cut), (err) => err instanceof ConnectionError && /before the command said what it exited with/.test(err.message));
        await assert.rejects(() => drain(cut), (err) => err instanceof ConnectionError && /before the command said what it exited with/.test(err.message));
      }
      // Nor is an exit frame with no exit code in it.
      for (const payload of ["{}", '{"code":null}', '{"code":"0"}', "null"]) {
        await assert.rejects(() => session.exec(framed([GUEST_FRAME_EXIT, payload])), /no valid exit code/);
        await assert.rejects(() => drain(framed([GUEST_FRAME_EXIT, payload])), /no valid exit code/);
      }
      // A guest error frame is an error, before an exit frame too.
      const failed = framed([GUEST_FRAME_ERROR, '{"code":"spawn_failed","message":"no such file"}'], [GUEST_FRAME_EXIT, '{"code":127}']);
      await assert.rejects(() => session.exec(failed), /no such file/);
      await assert.rejects(() => drain(failed), /no such file/);
      // A signal and a timeout keep the exit codes the guest gives them.
      const killed = framed([GUEST_FRAME_EXIT, '{"code":137,"signal":9}']);
      assert.equal((await session.exec(killed)).exitCode, 137);
      assert.deepEqual(await drain(killed), [{ type: "exit", exitCode: 137 }]);
      const late = framed([GUEST_FRAME_EXIT, '{"code":124,"timedOut":true}']);
      assert.deepEqual(await session.exec(late), { exitCode: 124, stdout: "", stderr: "command timed out\n", truncated: false });
      assert.deepEqual(await drain(late), [{ type: "stderr", data: "command timed out\n" }, { type: "exit", exitCode: 124 }]);

      await session.writeFile("hello.txt", "secret-bytes");
      assert.equal(await session.readText("hello.txt"), "secret-bytes");
      assert.deepEqual(await session.listFolder("."), { entries: [{ name: "hello.txt", type: "file" }] });
      await session.deleteFile("hello.txt");
      await assert.rejects(() => session.readFile("hello.txt"), /missing/);

      const site = await session.fetchSite(8080, "/app", { sandboxAuthorization: "Bearer app-tok" });
      assert.equal(site.status, 200);
      assert.equal(new TextDecoder().decode(site.body), `site:Bearer ${token}:Bearer app-tok`);
    } finally {
      session.close();
    }

    // Rogue root key fails closed and NEVER transmits Authorization!
    const rogueAuth: string[] = [];
    const rogueServer = startMockDataPlaneTls(cert, () => att, token, rogueAuth);
    await new Promise<void>((res) => rogueServer.listen(0, "127.0.0.1", res));
    const roguePort = (rogueServer.address() as AddressInfo).port;
    try {
      await assert.rejects(
        () =>
          DataPlaneSession.connectDirect({
            endpoint: `https://127.0.0.1:${roguePort}`,
            boxId,
            orgId,
            sandboxId,
            token,
            orgRoots: [ed25519Pair().b64u],
            now,
          }),
        SealingError,
      );
      assert.deepEqual(rogueAuth, []);
    } finally {
      rogueServer.close();
    }
  } finally {
    server.close();
  }
});

test("DataPlaneSession connectViaHub tunnels TLS 1.3 over WS binary frames and verifies attestation", async () => {
  const now = new Date("2026-12-20T12:00:00Z");
  const orgRoot = ed25519Pair();
  const boxId = "box_0123456789abcdef";
  const orgId = "org_acme";
  const sandboxId = "sbx_0123456789abcdef";
  const token = "agcap1.hub-e2e-token";
  const cert = selfSignedEd25519Cert(`${boxId}.box.agental.internal`);
  const { att } = await makeAttestation(boxId, orgId, cert.signPubB64u, orgRoot, now);
  const observedAuth: string[] = [];

  const tlsServer = startMockDataPlaneTls(cert, () => att, token, observedAuth);
  await new Promise<void>((res) => tlsServer.listen(0, "127.0.0.1", res));
  const tlsPort = (tlsServer.address() as AddressInfo).port;

  // In-memory WebSocket bridge behaving exactly like deploy/hub/e2e_guest.go.
  let seenAuthFrame = "";
  const net = await import("node:net");
  class MockHubWebSocket implements WebSocketLike {
    readonly protocol = E2E_GUEST_SUBPROTOCOL;
    readyState = 1;
    binaryType = "arraybuffer";
    private listeners = new Map<string, Array<(ev: any) => void>>();
    private backend?: import("node:net").Socket;
    private ready = false;
    constructor(url: string, protocols: string[]) {
      assert.equal(url, "ws://127.0.0.1:9999/e2e-guest");
      assert.deepEqual(protocols, [E2E_GUEST_SUBPROTOCOL]);
      queueMicrotask(() => this.emit("open", {}));
    }
    addEventListener(type: "open" | "message" | "close" | "error", listener: (event: any) => void): void {
      const list = this.listeners.get(type) ?? [];
      list.push(listener);
      this.listeners.set(type, list);
    }
    private emit(type: string, ev: any): void {
      for (const l of this.listeners.get(type) ?? []) l(ev);
    }
    send(data: string | Uint8Array | ArrayBuffer): void {
      if (!this.ready && typeof data === "string") {
        seenAuthFrame = data;
        const msg = JSON.parse(data) as { type: string; ticket: string };
        assert.equal(msg.type, "auth");
        assert.equal(msg.ticket, "age2e1.mock-ticket");
        this.backend = net.connect(tlsPort, "127.0.0.1", () => {
          this.ready = true;
          this.emit("message", { data: JSON.stringify({ type: "ready" }) });
        });
        this.backend.on("data", (chunk: Buffer) => {
          this.emit("message", { data: chunk.buffer.slice(chunk.byteOffset, chunk.byteOffset + chunk.byteLength) });
        });
        this.backend.on("close", () => this.emit("close", { code: 1000, reason: "" }));
        return;
      }
      if (this.backend && typeof data !== "string") {
        this.backend.write(data instanceof ArrayBuffer ? new Uint8Array(data) : data);
      }
    }
    close(): void {
      this.readyState = 3;
      this.backend?.destroy();
    }
  }

  try {
    const session = await DataPlaneSession.connectViaHub({
      relay: { url: "ws://127.0.0.1:9999/e2e-guest", subprotocol: E2E_GUEST_SUBPROTOCOL, ticket: "age2e1.mock-ticket", expiresAt: "2026-12-20T12:01:00Z" },
      boxId,
      orgId,
      sandboxId,
      token,
      orgRoots: [orgRoot.b64u],
      WebSocket: MockHubWebSocket as unknown as new (url: string, protocols: string[]) => WebSocketLike,
      now,
    });
    try {
      assert.equal(JSON.parse(seenAuthFrame).type, "auth");
      const res = await session.exec(["echo", "e2e-ok"]);
      assert.equal(res.stdout, "ran:echo e2e-ok");
    } finally {
      session.close();
    }
  } finally {
    tlsServer.close();
  }
});

test("sandbox.e2eTunnel() and sandbox.dataPlane() wire to POST /v1/sandboxes/{id}/e2e-tunnel", async () => {
  const now = new Date("2026-12-20T12:00:00Z");
  const orgRoot = ed25519Pair();
  const boxId = "box_0123456789abcdef";
  const orgId = "org_acme";
  const sandboxId = "sbx_0123456789abcdef";
  const cert = selfSignedEd25519Cert(`${boxId}.box.agental.internal`);
  const { att } = await makeAttestation(boxId, orgId, cert.signPubB64u, orgRoot, now);
  const tlsServer = startMockDataPlaneTls(cert, () => att, "agcap1.tok", []);
  await new Promise<void>((res) => tlsServer.listen(0, "127.0.0.1", res));
  const tlsPort = (tlsServer.address() as AddressInfo).port;

  const apiServer = createHttpServer((req, res) => {
    if (req.method === "GET" && req.url === `/v1/sandboxes/${sandboxId}`) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: sandboxId, name: "dp-test", status: "running" }));
      return;
    }
    if (req.method === "POST" && req.url === `/v1/sandboxes/${sandboxId}/e2e-tunnel`) {
      const payload: SandboxE2ETunnel = {
        sandboxId,
        boxId,
        orgId,
        mode: "direct",
        directEndpoint: `https://127.0.0.1:${tlsPort}`,
        allowDirectSites: true,
        authMethods: ["org-capability"],
        identity: { sign: cert.signPubB64u, seal: cert.signPubB64u },
        relay: null,
      };
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(JSON.stringify(payload));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((res) => apiServer.listen(0, "127.0.0.1", res));
  const apiPort = (apiServer.address() as AddressInfo).port;
  try {
    const client = new Agental({ apiKey: "agk_test", baseUrl: `http://127.0.0.1:${apiPort}` });
    const sbx = await client.sandboxes.get(sandboxId);
    const tunnel = await sbx.e2eTunnel();
    assert.equal(tunnel.mode, "direct");
    assert.equal(tunnel.relay, null);
    const session = await sbx.dataPlane({ token: "agcap1.tok", orgRoots: [orgRoot.b64u], now });
    try {
      const r = await session.exec(["echo", "wired"]);
      assert.equal(r.stdout, "ran:echo wired");
    } finally {
      session.close();
    }
  } finally {
    apiServer.close();
    tlsServer.close();
  }
});

test("connectDirect rejects paths and connectViaHub rejects bare-@ userinfo in relay URL", async () => {
  await assert.rejects(
    () =>
      DataPlaneSession.connectDirect({
        endpoint: "https://127.0.0.1:8443/subpath",
        boxId: "box_0123456789abcdef",
        orgId: "org_acme",
        sandboxId: "sbx_0123456789abcdef",
        token: "agcap1.tok",
        orgRoots: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
      }),
    /must not contain a path/,
  );

  await assert.rejects(
    () =>
      DataPlaneSession.connectViaHub({
        relay: {
          url: "wss://@evil.example/e2e-guest",
          subprotocol: E2E_GUEST_SUBPROTOCOL,
          ticket: "age2e1.mock",
          expiresAt: "2026-12-20T12:01:00Z",
        },
        boxId: "box_0123456789abcdef",
        orgId: "org_acme",
        sandboxId: "sbx_0123456789abcdef",
        token: "agcap1.tok",
        orgRoots: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
      }),
    /must not contain userinfo/,
  );

  await assert.rejects(
    () =>
      DataPlaneSession.connectViaHub({
        relay: {
          url: "  wss://@evil.example/e2e-guest",
          subprotocol: E2E_GUEST_SUBPROTOCOL,
          ticket: "age2e1.mock",
          expiresAt: "2026-12-20T12:01:00Z",
        },
        boxId: "box_0123456789abcdef",
        orgId: "org_acme",
        sandboxId: "sbx_0123456789abcdef",
        token: "agcap1.tok",
        orgRoots: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
      }),
    /must not contain userinfo/,
  );

  const orgRoot = ed25519Pair();
  const leaf = ed25519Pair();
  const { att } = await makeAttestation("box_0123456789abcdef", "agental", leaf.b64u, orgRoot);
  await assert.rejects(
    () =>
      verifyDataPlaneAttestation(
        att,
        { boxId: "box_0123456789abcdef", orgId: "agental", tlsPeerSignPub: leaf.b64u },
        { roots: [orgRoot.b64u] },
      ),
    /non-org group/,
  );
});
