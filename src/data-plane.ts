/**
 * Direct and E2E-encrypted Enterprise data-plane client (#4107).
 *
 * Uses pure WebCrypto for `orgRoot -> admittingKey -> certificate -> TLS 1.3 leaf Ed25519`
 * attestation verification and accesses Node networking/TLS exclusively via
 * `process.getBuiltinModule` so this module remains 100% browser-bundler safe.
 *
 * Security invariant: ALWAYS verifies GET /v1/data-plane/attestation over the exact TLS 1.3
 * connection with NO Authorization header before sending any bearer token on that socket.
 */

import { AgentalError, ApiError, ConnectionError } from "./errors.js";
import { verifyBoxCertificateChain } from "./org-sealing.js";
import { SealingError } from "./sealed.js";
import type { WebSocketConstructor, WebSocketLike } from "./terminal.js";
import type { DataPlaneAttestation, ExecResult, SandboxE2ERelay } from "./types.js";

export const E2E_GUEST_SUBPROTOCOL = "agental-e2e-guest.1";
const ED25519_SPKI_PREFIX = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
const FRAME_HEADER_BYTES = 5;
const MAX_FRAME_PAYLOAD = 64 << 10;
const MAX_HEADER_BYTES = 64 * 1024;

export const GUEST_FRAME_STDOUT = 1;
export const GUEST_FRAME_STDERR = 2;
export const GUEST_FRAME_STARTED = 3;
export const GUEST_FRAME_EXIT = 4;
export const GUEST_FRAME_ERROR = 5;
export const GUEST_FRAME_HEARTBEAT = 6;
export const GUEST_FRAME_LEAVING = 7;
export const GUEST_FRAME_SKIP = 8;

export interface GuestFrame {
  type: number;
  payload: Uint8Array;
}

export type DataPlaneExecEvent = { type: "stdout" | "stderr"; data: string } | { type: "exit"; exitCode: number };

export interface DataPlaneExecOptions {
  env?: Readonly<Record<string, string>>;
  timeoutMs?: number;
}

export interface DataPlaneSiteOptions {
  method?: string;
  headers?: Readonly<Record<string, string>>;
  body?: string | Uint8Array;
  sandboxAuthorization?: string;
}

export interface DataPlaneSiteResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
}

interface NodeTlsSocket {
  readonly destroyed: boolean;
  getPeerX509Certificate(): { publicKey: { export(opts: { type: "spki"; format: "der" }): Uint8Array } } | undefined;
  write(chunk: Uint8Array | string, cb?: (err?: Error | null) => void): boolean;
  destroy(err?: Error): void;
  end(): void;
  on(event: string, listener: (...args: any[]) => void): NodeTlsSocket;
  once(event: string, listener: (...args: any[]) => void): NodeTlsSocket;
  off(event: string, listener: (...args: any[]) => void): NodeTlsSocket;
}

interface NodeBuiltins {
  tls: {
    connect(options: Record<string, unknown>, listener?: () => void): NodeTlsSocket;
  };
  stream: {
    Duplex: new (opts?: Record<string, unknown>) => {
      push(chunk: Uint8Array | null): boolean;
      destroy(err?: Error): void;
      on(event: string, listener: (...args: any[]) => void): unknown;
    };
  };
}

function getNodeBuiltins(): NodeBuiltins {
  const proc = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process;
  const tls = proc?.getBuiltinModule?.("node:tls") as NodeBuiltins["tls"] | undefined;
  const stream = proc?.getBuiltinModule?.("node:stream") as NodeBuiltins["stream"] | undefined;
  if (!tls || !stream) {
    throw new AgentalError("Direct and E2E data-plane connections require Node.js 20+ (node:tls and node:stream).");
  }
  return { tls, stream };
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function extractEd25519PeerSignPub(tlsSocket: NodeTlsSocket): string {
  const cert = tlsSocket.getPeerX509Certificate();
  if (!cert) {
    throw new SealingError("data plane: server presented no TLS certificate");
  }
  const der = new Uint8Array(cert.publicKey.export({ type: "spki", format: "der" }));
  if (der.length !== 44) {
    throw new SealingError(`data plane: expected 44-byte Ed25519 SPKI leaf key, got ${der.length} bytes`);
  }
  for (let i = 0; i < ED25519_SPKI_PREFIX.length; i++) {
    if (der[i] !== ED25519_SPKI_PREFIX[i]) {
      throw new SealingError("data plane: TLS leaf certificate is not an Ed25519 key");
    }
  }
  return toBase64Url(der.subarray(12, 44));
}

/** Verifies GET /v1/data-plane/attestation against pinned org roots and the TLS 1.3 leaf key. */
export async function verifyDataPlaneAttestation(
  att: DataPlaneAttestation,
  expected: { boxId: string; orgId: string; tlsPeerSignPub: string },
  options: { roots: readonly string[]; lostMarks?: Readonly<Record<string, string>>; now?: Date },
): Promise<void> {
  if (!att || typeof att !== "object") {
    throw new SealingError("data plane: missing attestation payload");
  }
  if (!expected.orgId || expected.orgId === "agental" || expected.orgId === "test") {
    throw new SealingError(`data plane: invalid organization id ${String(expected.orgId)} (refusing non-org group)`);
  }
  if (att.boxId !== expected.boxId) {
    throw new SealingError(`data plane: attestation boxId ${String(att.boxId)} does not match expected ${expected.boxId}`);
  }
  if (att.orgId !== expected.orgId) {
    throw new SealingError(`data plane: attestation orgId ${String(att.orgId)} does not match expected ${expected.orgId}`);
  }
  if (att.identitySignPub !== expected.tlsPeerSignPub) {
    throw new SealingError("data plane: attestation identitySignPub does not match TLS leaf key");
  }
  await verifyBoxCertificateChain(
    att.certificate,
    att.admittingKey,
    { box: expected.boxId, group: expected.orgId, signPub: expected.tlsPeerSignPub },
    options,
  );
}

/** Incremental decoder for guest agent binary frames (`type:u8 | len:u32be | payload <= 64 KiB`). */
export class GuestFrameDecoder {
  private buf: Uint8Array = new Uint8Array(0);

  push(chunk: Uint8Array): GuestFrame[] {
    if (chunk.length > 0) {
      this.buf = this.buf.length === 0 ? new Uint8Array(chunk) : concatBytes([this.buf, chunk]);
    }
    const frames: GuestFrame[] = [];
    let off = 0;
    while (this.buf.length - off >= FRAME_HEADER_BYTES) {
      const type = this.buf[off]!;
      const len =
        ((this.buf[off + 1]! << 24) >>> 0) +
        (this.buf[off + 2]! << 16) +
        (this.buf[off + 3]! << 8) +
        this.buf[off + 4]!;
      if (len > MAX_FRAME_PAYLOAD) {
        throw new AgentalError(`Guest frame payload too large: ${len} bytes`);
      }
      if (this.buf.length - off < FRAME_HEADER_BYTES + len) break;
      frames.push({ type, payload: this.buf.slice(off + FRAME_HEADER_BYTES, off + FRAME_HEADER_BYTES + len) });
      off += FRAME_HEADER_BYTES + len;
    }
    if (off > 0) {
      this.buf = this.buf.slice(off);
    }
    return frames;
  }

  finish(): void {
    if (this.buf.length > 0) {
      throw new AgentalError(`Truncated guest frame (${this.buf.length} trailing byte(s))`);
    }
  }
}

export function decodeGuestFrames(data: Uint8Array): GuestFrame[] {
  const decoder = new GuestFrameDecoder();
  const frames = decoder.push(data);
  decoder.finish();
  return frames;
}

function validateDirectEndpoint(raw: string): URL {
  const trimmed = raw.trim();
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new AgentalError(`Invalid direct endpoint URL: ${raw}`);
  }
  if (url.protocol !== "https:" || url.hostname.length === 0) {
    throw new AgentalError("Direct endpoint must use https://");
  }
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
    throw new AgentalError("Direct endpoint must not contain userinfo, query parameters, or fragment");
  }
  if (url.pathname !== "" && url.pathname !== "/") {
    throw new AgentalError("Direct endpoint must not contain a path");
  }
  const afterScheme = trimmed.slice("https://".length);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const authority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (authority.includes("@")) {
    throw new AgentalError("Direct endpoint must not contain userinfo");
  }
  return url;
}

function validateRelayUrl(raw: string): URL {
  const trimmed = raw.trim();
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new AgentalError(`Invalid E2E relay URL: ${raw}`);
  }
  const isLoopback = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  const schemeLen = url.protocol === "wss:" ? "wss://".length : url.protocol === "ws:" ? "ws://".length : 0;
  if (schemeLen === 0 || (url.protocol === "ws:" && !isLoopback)) {
    throw new AgentalError("E2E relay URL must use wss://");
  }
  const afterScheme = trimmed.slice(schemeLen);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const authority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (authority.includes("@")) {
    throw new AgentalError("E2E relay URL must not contain userinfo");
  }
  if (url.pathname !== "/e2e-guest" || url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
    throw new AgentalError("E2E relay URL must end in /e2e-guest with no credentials, query, or fragment");
  }
  return url;
}

function isChunkedTransferEncoding(value: string | undefined): boolean {
  if (!value) return false;
  return value
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .includes("chunked");
}

const RESERVED_SITE_HEADERS = new Set([
  "authorization",
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "proxy-authorization",
]);

interface HttpRawResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
}

function findHeaderEnd(buf: Uint8Array): number {
  for (let i = 0; i <= buf.length - 4; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) return i;
  }
  return -1;
}

function findCRLF(buf: Uint8Array, start: number): number {
  for (let i = start; i <= buf.length - 2; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10) return i;
  }
  return -1;
}

function parseHttpHead(headBytes: Uint8Array): { status: number; headers: Record<string, string> } {
  const text = new TextDecoder().decode(headBytes);
  const lines = text.split("\r\n");
  const statusLine = lines[0] ?? "";
  const match = /^HTTP\/1\.[01] (\d{3})(?: .*)?$/.exec(statusLine);
  if (!match) {
    throw new AgentalError(`Malformed HTTP response status line: ${statusLine}`);
  }
  const headers: Record<string, string> = {};
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    headers[key] = headers[key] !== undefined ? `${headers[key]}, ${value}` : value;
  }
  return { status: Number(match[1]), headers };
}

class TlsHttpConnection {
  private buf: Uint8Array = new Uint8Array(0);
  private waiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];
  private ended = false;
  private failure: Error | null = null;
  private queue: Promise<void> = Promise.resolve();

  constructor(
    private readonly socket: NodeTlsSocket,
    private readonly hostHeader: string,
    private readonly closeTransport: () => void,
  ) {
    socket.on("data", (chunk: Uint8Array) => {
      const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      this.buf = this.buf.length === 0 ? new Uint8Array(bytes) : concatBytes([this.buf, bytes]);
      this.wake();
    });
    socket.on("end", () => {
      this.ended = true;
      this.wake();
    });
    socket.on("error", (err: Error) => {
      this.failure = err;
      this.ended = true;
      this.wake(err);
    });
    socket.on("close", () => {
      this.ended = true;
      this.wake();
    });
  }

  private wake(err?: Error): void {
    const ws = this.waiters;
    this.waiters = [];
    for (const w of ws) {
      if (err) w.reject(err);
      else w.resolve();
    }
  }

  private waitMore(deadline?: number): Promise<void> {
    if (this.failure) return Promise.reject(this.failure);
    if (this.ended) return Promise.resolve();
    if (deadline !== undefined && Date.now() >= deadline) {
      return Promise.reject(new AgentalError("Data-plane response timed out"));
    }
    return new Promise((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const entry = {
        resolve: () => {
          if (timer !== undefined) clearTimeout(timer);
          resolve();
        },
        reject: (err: Error) => {
          if (timer !== undefined) clearTimeout(timer);
          reject(err);
        },
      };
      if (deadline !== undefined) {
        const remaining = Math.max(0, deadline - Date.now());
        timer = setTimeout(() => {
          const idx = this.waiters.indexOf(entry);
          if (idx !== -1) this.waiters.splice(idx, 1);
          reject(new AgentalError("Data-plane response timed out"));
        }, remaining);
      }
      this.waiters.push(entry);
    });
  }

  private async readHead(deadline: number): Promise<{ status: number; headers: Record<string, string> }> {
    while (true) {
      const idx = findHeaderEnd(this.buf);
      if (idx !== -1) {
        if (idx > MAX_HEADER_BYTES) {
          throw new AgentalError(`Data-plane response headers exceed ${MAX_HEADER_BYTES} bytes`);
        }
        const head = parseHttpHead(this.buf.subarray(0, idx));
        this.buf = this.buf.slice(idx + 4);
        return head;
      }
      if (this.buf.length > MAX_HEADER_BYTES) {
        throw new AgentalError(`Data-plane response headers exceed ${MAX_HEADER_BYTES} bytes`);
      }
      if (this.ended) {
        throw this.failure ?? new AgentalError("Data-plane TLS connection closed before response headers");
      }
      await this.waitMore(deadline);
    }
  }

  private async readExact(n: number, deadline: number): Promise<Uint8Array> {
    while (this.buf.length < n) {
      if (this.ended) {
        throw this.failure ?? new AgentalError("Data-plane TLS connection closed mid-response");
      }
      await this.waitMore(deadline);
    }
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }

  private async readChunkSizeLine(deadline: number): Promise<number> {
    let crlf = findCRLF(this.buf, 0);
    while (crlf === -1) {
      if (this.buf.length > MAX_HEADER_BYTES) {
        throw new AgentalError(`Data-plane chunk-size line exceeds ${MAX_HEADER_BYTES} bytes`);
      }
      if (this.ended) throw this.failure ?? new AgentalError("Data-plane chunked body truncated");
      await this.waitMore(deadline);
      crlf = findCRLF(this.buf, 0);
    }
    if (crlf > MAX_HEADER_BYTES) {
      throw new AgentalError(`Data-plane chunk-size line exceeds ${MAX_HEADER_BYTES} bytes`);
    }
    const sizeLine = new TextDecoder().decode(this.buf.subarray(0, crlf)).split(";")[0]!.trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeLine)) {
      throw new AgentalError(`Invalid chunk size in data-plane response: ${sizeLine}`);
    }
    const size = Number.parseInt(sizeLine, 16);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new AgentalError(`Invalid chunk size in data-plane response: ${sizeLine}`);
    }
    this.buf = this.buf.slice(crlf + 2);
    return size;
  }

  private async readChunkTrailers(deadline: number): Promise<void> {
    let totalBytes = 0;
    while (true) {
      let crlf = findCRLF(this.buf, 0);
      while (crlf === -1) {
        if (this.ended) throw this.failure ?? new AgentalError("Data-plane chunked trailer truncated");
        if (this.buf.length + totalBytes > MAX_HEADER_BYTES) {
          throw new AgentalError(`Data-plane chunked trailers exceed ${MAX_HEADER_BYTES} bytes`);
        }
        await this.waitMore(deadline);
        crlf = findCRLF(this.buf, 0);
      }
      totalBytes += crlf + 2;
      if (totalBytes > MAX_HEADER_BYTES) {
        throw new AgentalError(`Data-plane chunked trailers exceed ${MAX_HEADER_BYTES} bytes`);
      }
      this.buf = this.buf.slice(crlf + 2);
      if (crlf === 0) return;
    }
  }

  private async readChunked(onChunk: (chunk: Uint8Array) => void, deadline: number): Promise<void> {
    while (true) {
      const size = await this.readChunkSizeLine(deadline);
      if (size === 0) {
        await this.readChunkTrailers(deadline);
        return;
      }
      const payload = await this.readExact(size, deadline);
      const sep = await this.readExact(2, deadline);
      if (sep[0] !== 13 || sep[1] !== 10) {
        throw new AgentalError("Malformed chunk separator CRLF");
      }
      onChunk(payload);
    }
  }

  private writeRequest(method: string, path: string, headers: Record<string, string>, body?: Uint8Array): Promise<void> {
    if (!/^[A-Z]+$/.test(method)) {
      throw new AgentalError(`Invalid HTTP method: ${method}`);
    }
    if (!path.startsWith("/") || /[\r\n\0 ]/.test(path)) {
      throw new AgentalError(`Invalid HTTP request path: ${path}`);
    }
    const reqHeaders: Record<string, string> = {
      Host: this.hostHeader,
      Connection: "keep-alive",
      ...headers,
    };
    if (body && body.length > 0) {
      reqHeaders["Content-Length"] = String(body.length);
    } else if (method !== "GET" && method !== "HEAD" && method !== "DELETE") {
      reqHeaders["Content-Length"] = "0";
    }
    let raw = `${method} ${path} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(reqHeaders)) {
      if (/[\r\n\0]/.test(k) || /[\r\n\0]/.test(v)) {
        throw new AgentalError(`Invalid header character in ${k}`);
      }
      raw += `${k}: ${v}\r\n`;
    }
    raw += "\r\n";
    const head = new TextEncoder().encode(raw);
    const full = body && body.length > 0 ? concatBytes([head, body]) : head;
    return new Promise((resolve, reject) => {
      this.socket.write(full, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  private runSerialized<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.queue.then(fn, fn);
    this.queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  request(method: string, path: string, headers: Record<string, string>, body?: Uint8Array, timeoutMs = 60_000): Promise<HttpRawResponse> {
    return this.runSerialized(async () => {
      const deadline = Date.now() + timeoutMs;
      await this.writeRequest(method, path, headers, body);
      const { status, headers: respHeaders } = await this.readHead(deadline);
      if (status === 204 || status === 304 || method === "HEAD") {
        return { status, headers: respHeaders, body: new Uint8Array(0) };
      }
      if (isChunkedTransferEncoding(respHeaders["transfer-encoding"])) {
        const parts: Uint8Array[] = [];
        await this.readChunked((c) => parts.push(c), deadline);
        return { status, headers: respHeaders, body: concatBytes(parts) };
      }
      const cl = respHeaders["content-length"];
      if (cl !== undefined) {
        if (!/^\d+$/.test(cl.trim())) throw new AgentalError(`Invalid Content-Length: ${cl}`);
        const len = Number.parseInt(cl, 10);
        if (!Number.isSafeInteger(len) || len < 0) throw new AgentalError(`Invalid Content-Length: ${cl}`);
        return { status, headers: respHeaders, body: len === 0 ? new Uint8Array(0) : await this.readExact(len, deadline) };
      }
      while (!this.ended) await this.waitMore(deadline);
      const rest = this.buf;
      this.buf = new Uint8Array(0);
      return { status, headers: respHeaders, body: rest };
    });
  }

  async *requestStream(
    method: string,
    path: string,
    headers: Record<string, string>,
    body?: Uint8Array,
    timeoutMs = 120_000,
  ): AsyncGenerator<{ status: number; headers: Record<string, string>; chunk: Uint8Array }> {
    let release!: () => void;
    const prev = this.queue;
    this.queue = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    let completed = false;
    try {
      const deadline = Date.now() + timeoutMs;
      await this.writeRequest(method, path, headers, body);
      const { status, headers: respHeaders } = await this.readHead(deadline);
      if (status === 204 || status === 304) {
        completed = true;
        yield { status, headers: respHeaders, chunk: new Uint8Array(0) };
        return;
      }
      if (isChunkedTransferEncoding(respHeaders["transfer-encoding"])) {
        while (true) {
          const size = await this.readChunkSizeLine(deadline);
          if (size === 0) {
            await this.readChunkTrailers(deadline);
            completed = true;
            return;
          }
          const payload = await this.readExact(size, deadline);
          const sep = await this.readExact(2, deadline);
          if (sep[0] !== 13 || sep[1] !== 10) {
            throw new AgentalError("Malformed chunk separator CRLF");
          }
          yield { status, headers: respHeaders, chunk: payload };
        }
      }
      const cl = respHeaders["content-length"];
      if (cl !== undefined) {
        if (!/^\d+$/.test(cl.trim())) throw new AgentalError(`Invalid Content-Length: ${cl}`);
        const len = Number.parseInt(cl, 10);
        if (!Number.isSafeInteger(len) || len < 0) throw new AgentalError(`Invalid Content-Length: ${cl}`);
        const bodyBytes = len > 0 ? await this.readExact(len, deadline) : new Uint8Array(0);
        completed = true;
        yield { status, headers: respHeaders, chunk: bodyBytes };
        return;
      }
      while (!this.ended) {
        if (this.buf.length > 0) {
          const out = this.buf;
          this.buf = new Uint8Array(0);
          yield { status, headers: respHeaders, chunk: out };
        }
        await this.waitMore(deadline);
      }
      completed = true;
      if (this.buf.length > 0) {
        const out = this.buf;
        this.buf = new Uint8Array(0);
        yield { status, headers: respHeaders, chunk: out };
      }
    } finally {
      if (!completed) {
        this.close();
      }
      release();
    }
  }

  close(): void {
    this.socket.destroy();
    this.closeTransport();
  }
}

function throwForStatus(status: number, body: Uint8Array): never {
  let code = "data_plane_error";
  let message = `Data plane returned HTTP ${status}`;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(body)) as { error?: { code?: unknown; message?: unknown } };
    if (typeof parsed?.error?.code === "string") code = parsed.error.code;
    if (typeof parsed?.error?.message === "string") message = parsed.error.message;
  } catch {
    const text = new TextDecoder().decode(body).trim();
    if (text) message = `${message}: ${text.slice(0, 200)}`;
  }
  throw new ApiError(status, code, message);
}

interface GuestExit {
  code: number;
  timedOut: boolean;
  truncated: boolean;
}

/** An exit frame's payload. One with no exit code in it is refused: read as 0, it would call a broken command a success. */
function parseGuestExit(payload: Uint8Array): GuestExit {
  const text = new TextDecoder().decode(payload);
  const exit = JSON.parse(text) as { code?: unknown; timedOut?: unknown; truncated?: unknown } | null;
  const code = exit?.code;
  if (typeof code !== "number" || !Number.isInteger(code) || code < 0 || code > 255) {
    throw new AgentalError(`Guest exit frame has no valid exit code: ${text.slice(0, 200)}`);
  }
  return { code, timedOut: exit?.timedOut === true, truncated: exit?.truncated === true };
}

/** The box ends its answer cleanly even when the sandbox stopped mid-command: only an exit frame says the command ended. */
function endedWithoutExit(): ConnectionError {
  return new ConnectionError("The stream ended before the command said what it exited with. It may still be running.");
}

/** Verified TLS 1.3 data-plane session bound to an organization's root key. */
export class DataPlaneSession {
  readonly boxId: string;
  readonly orgId: string;
  readonly sandboxId: string;
  readonly transport: "direct" | "e2e";
  readonly #token: string;

  private constructor(
    private readonly http: TlsHttpConnection,
    token: string,
    info: { boxId: string; orgId: string; sandboxId: string; transport: "direct" | "e2e" },
  ) {
    this.boxId = info.boxId;
    this.orgId = info.orgId;
    this.sandboxId = info.sandboxId;
    this.transport = info.transport;
    this.#token = token;
  }

  private authHeaders(extra?: Record<string, string>): Record<string, string> {
    const out: Record<string, string> = {};
    if (extra) {
      for (const [k, v] of Object.entries(extra)) {
        if (RESERVED_SITE_HEADERS.has(k.toLowerCase())) {
          throw new AgentalError(`Header ${k} cannot be overridden on a data-plane request`);
        }
        out[k] = v;
      }
    }
    out["Authorization"] = `Bearer ${this.#token}`;
    return out;
  }

  private static async handshakeAndVerify(
    socket: NodeTlsSocket,
    hostHeader: string,
    closeTransport: () => void,
    params: {
      boxId: string;
      orgId: string;
      sandboxId: string;
      token: string;
      orgRoots: readonly string[];
      lostMarks?: Readonly<Record<string, string>>;
      transport: "direct" | "e2e";
      timeoutMs: number;
      now?: Date;
    },
  ): Promise<DataPlaneSession> {
    const conn = new TlsHttpConnection(socket, hostHeader, closeTransport);
    try {
      const tlsPeerSignPub = extractEd25519PeerSignPub(socket);
      // Pre-auth attestation fetch: NEVER attach Authorization before verification passes.
      const attRes = await conn.request("GET", "/v1/data-plane/attestation", {}, undefined, params.timeoutMs);
      if (attRes.status !== 200) {
        throw new SealingError(`data plane: attestation endpoint returned HTTP ${attRes.status}`);
      }
      const att = JSON.parse(new TextDecoder().decode(attRes.body)) as DataPlaneAttestation;
      await verifyDataPlaneAttestation(
        att,
        { boxId: params.boxId, orgId: params.orgId, tlsPeerSignPub },
        {
          roots: params.orgRoots,
          ...(params.lostMarks ? { lostMarks: params.lostMarks } : {}),
          ...(params.now ? { now: params.now } : {}),
        },
      );
      return new DataPlaneSession(conn, params.token, {
        boxId: params.boxId,
        orgId: params.orgId,
        sandboxId: params.sandboxId,
        transport: params.transport,
      });
    } catch (err) {
      conn.close();
      throw err;
    }
  }

  static async connectDirect(opts: {
    endpoint: string;
    boxId: string;
    orgId: string;
    sandboxId: string;
    token: string;
    orgRoots: readonly string[];
    lostMarks?: Readonly<Record<string, string>>;
    timeoutMs?: number;
    now?: Date;
  }): Promise<DataPlaneSession> {
    const url = validateDirectEndpoint(opts.endpoint);
    const timeoutMs = opts.timeoutMs ?? 15_000;
    const { tls } = getNodeBuiltins();
    const port = url.port ? Number(url.port) : 443;
    const socket = await new Promise<NodeTlsSocket>((resolve, reject) => {
      let settled = false;
      const s = tls.connect(
        {
          host: url.hostname,
          port,
          minVersion: "TLSv1.3",
          servername: `${opts.boxId}.box.agental.internal`,
          rejectUnauthorized: false,
          checkServerIdentity: () => undefined,
        },
        () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(s);
        },
      );
      const timer = setTimeout(() => {
        s.destroy(new AgentalError("Direct data-plane TLS 1.3 handshake timed out"));
      }, timeoutMs);
      s.once("error", (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      });
      s.once("close", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(new AgentalError("Direct data-plane TLS 1.3 connection closed during handshake"));
      });
    });
    return DataPlaneSession.handshakeAndVerify(socket, url.host, () => socket.destroy(), {
      boxId: opts.boxId,
      orgId: opts.orgId,
      sandboxId: opts.sandboxId,
      token: opts.token,
      orgRoots: opts.orgRoots,
      ...(opts.lostMarks ? { lostMarks: opts.lostMarks } : {}),
      transport: "direct",
      timeoutMs,
      ...(opts.now ? { now: opts.now } : {}),
    });
  }

  static async connectViaHub(opts: {
    relay: SandboxE2ERelay;
    boxId: string;
    orgId: string;
    sandboxId: string;
    token: string;
    orgRoots: readonly string[];
    lostMarks?: Readonly<Record<string, string>>;
    WebSocket?: WebSocketConstructor;
    timeoutMs?: number;
    now?: Date;
  }): Promise<DataPlaneSession> {
    const url = validateRelayUrl(opts.relay.url);
    if (opts.relay.subprotocol && opts.relay.subprotocol !== E2E_GUEST_SUBPROTOCOL) {
      throw new AgentalError(`Unexpected E2E relay subprotocol: ${opts.relay.subprotocol}`);
    }
    const timeoutMs = opts.timeoutMs ?? 15_000;
    const WS = opts.WebSocket ?? (globalThis as { WebSocket?: WebSocketConstructor }).WebSocket;
    if (!WS) {
      throw new AgentalError("No WebSocket implementation found. Pass WebSocket or use Node.js 22+.");
    }
    const { tls, stream } = getNodeBuiltins();
    const ws: WebSocketLike = new WS(url.toString(), [E2E_GUEST_SUBPROTOCOL]);
    ws.binaryType = "arraybuffer";

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const removable = ws as WebSocketLike & {
        removeEventListener?: (type: "open" | "message" | "close" | "error", listener: (event: any) => void) => void;
      };
      const done = (err?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (typeof removable.removeEventListener === "function") {
          removable.removeEventListener("open", onOpen);
          removable.removeEventListener("message", onMessage);
          removable.removeEventListener("error", onError);
          removable.removeEventListener("close", onClose);
        }
        if (err) reject(err);
        else resolve();
      };
      const timer = setTimeout(() => {
        ws.close(1000, "timeout");
        done(new AgentalError("E2E relay WebSocket handshake timed out"));
      }, timeoutMs);
      const onOpen = () => {
        if (settled) return;
        if (ws.protocol !== E2E_GUEST_SUBPROTOCOL) {
          ws.close(1002, "bad subprotocol");
          done(new AgentalError(`E2E relay negotiated unexpected subprotocol: ${ws.protocol || "(none)"}`));
          return;
        }
        ws.send(JSON.stringify({ type: "auth", ticket: opts.relay.ticket }));
      };
      const onMessage = (event: { data: unknown }) => {
        if (settled) return;
        if (typeof event.data !== "string") {
          ws.close(1002, "unexpected binary frame");
          done(new AgentalError("E2E relay sent binary data before ready frame"));
          return;
        }
        try {
          const msg = JSON.parse(event.data) as { type?: unknown };
          if (msg.type === "ready") {
            done();
            return;
          }
        } catch {
          // Fall through to reject.
        }
        ws.close(1002, "unexpected frame");
        done(new AgentalError("E2E relay refused handshake"));
      };
      const onError = () => done(new AgentalError("E2E relay WebSocket connection failed"));
      const onClose = (event: { code?: number; reason?: string }) =>
        done(new AgentalError(`E2E relay closed during handshake (${event?.code ?? 0}: ${event?.reason ?? ""})`));
      ws.addEventListener("open", onOpen);
      ws.addEventListener("message", onMessage);
      ws.addEventListener("error", onError);
      ws.addEventListener("close", onClose);
    });

    const duplex = new stream.Duplex({
      read() {},
      write(chunk: Uint8Array, _enc: string, cb: (err?: Error | null) => void) {
        try {
          ws.send(chunk);
          cb(null);
        } catch (err) {
          cb(err instanceof Error ? err : new Error(String(err)));
        }
      },
      destroy(err: Error | null, cb: (err?: Error | null) => void) {
        try {
          ws.close(1000, "closed");
        } catch {
          // ignore
        }
        cb(err);
      },
    });
    ws.addEventListener("message", (event: { data: unknown }) => {
      if (event.data instanceof ArrayBuffer) {
        duplex.push(new Uint8Array(event.data));
      } else if (ArrayBuffer.isView(event.data)) {
        const view = event.data as ArrayBufferView;
        duplex.push(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
      } else if (typeof event.data === "string") {
        duplex.destroy(new AgentalError("Unexpected text frame on encrypted E2E stream"));
      }
    });
    ws.addEventListener("close", () => duplex.push(null));
    ws.addEventListener("error", () => duplex.destroy(new AgentalError("E2E relay WebSocket error")));

    let socket: NodeTlsSocket;
    try {
      socket = await new Promise<NodeTlsSocket>((resolve, reject) => {
        let settled = false;
        const s = tls.connect(
          {
            socket: duplex,
            minVersion: "TLSv1.3",
            servername: `${opts.boxId}.box.agental.internal`,
            rejectUnauthorized: false,
            checkServerIdentity: () => undefined,
          },
          () => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve(s);
          },
        );
        const timer = setTimeout(() => {
          s.destroy(new AgentalError("E2E data-plane TLS 1.3 handshake timed out"));
        }, timeoutMs);
        s.once("error", (err: Error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        });
        s.once("close", () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(new AgentalError("E2E data-plane TLS 1.3 connection closed during handshake"));
        });
      });
    } catch (err) {
      ws.close(1000, "tls failed");
      throw err;
    }

    return DataPlaneSession.handshakeAndVerify(socket, `${opts.boxId}.box.agental.internal`, () => ws.close(1000, "closed"), {
      boxId: opts.boxId,
      orgId: opts.orgId,
      sandboxId: opts.sandboxId,
      token: opts.token,
      orgRoots: opts.orgRoots,
      ...(opts.lostMarks ? { lostMarks: opts.lostMarks } : {}),
      transport: "e2e",
      timeoutMs,
      ...(opts.now ? { now: opts.now } : {}),
    });
  }

  async exec(command: string | readonly string[], options: DataPlaneExecOptions = {}): Promise<ExecResult> {
    const argv = typeof command === "string" ? ["sh", "-c", command] : [...command];
    const timeoutMs = options.timeoutMs ?? 60_000;
    const body = new TextEncoder().encode(
      JSON.stringify({
        command: argv,
        ...(options.env ? { env: options.env } : {}),
        timeoutMs,
      }),
    );
    const res = await this.http.request(
      "POST",
      `/dp/v1/sandboxes/${encodeURIComponent(this.sandboxId)}/guest/v1/exec`,
      this.authHeaders({ "Content-Type": "application/json" }),
      body,
      timeoutMs + 15_000,
    );
    if (res.status !== 200) throwForStatus(res.status, res.body);
    const frames = decodeGuestFrames(res.body);
    const dec = new TextDecoder();
    let stdout = "";
    let stderr = "";
    let exit: GuestExit | undefined;
    for (const f of frames) {
      if (f.type === GUEST_FRAME_STDOUT) stdout += dec.decode(f.payload, { stream: true });
      else if (f.type === GUEST_FRAME_STDERR) stderr += dec.decode(f.payload, { stream: true });
      else if (f.type === GUEST_FRAME_EXIT) {
        exit = parseGuestExit(f.payload);
      } else if (f.type === GUEST_FRAME_ERROR) {
        const err = JSON.parse(dec.decode(f.payload)) as { code?: string; message?: string };
        throw new ApiError(500, err.code ?? "guest_error", err.message ?? "guest execution error");
      }
    }
    if (!exit) throw endedWithoutExit();
    stdout += dec.decode();
    stderr += dec.decode();
    if (exit.timedOut) stderr += "command timed out\n";
    return { exitCode: exit.code, stdout, stderr, truncated: exit.truncated };
  }

  async *execStream(command: string | readonly string[], options: DataPlaneExecOptions = {}): AsyncGenerator<DataPlaneExecEvent> {
    const argv = typeof command === "string" ? ["sh", "-c", command] : [...command];
    const timeoutMs = options.timeoutMs ?? 60_000;
    const body = new TextEncoder().encode(
      JSON.stringify({
        command: argv,
        ...(options.env ? { env: options.env } : {}),
        timeoutMs,
      }),
    );
    const decoder = new GuestFrameDecoder();
    const outDec = new TextDecoder();
    const errDec = new TextDecoder();
    let checkedStatus = false;
    let exited = false;
    const errorChunks: Uint8Array[] = [];
    let failedStatus = 0;
    for await (const { status, chunk } of this.http.requestStream(
      "POST",
      `/dp/v1/sandboxes/${encodeURIComponent(this.sandboxId)}/guest/v1/exec`,
      this.authHeaders({ "Content-Type": "application/json" }),
      body,
      timeoutMs + 15_000,
    )) {
      if (!checkedStatus) {
        checkedStatus = true;
        if (status !== 200) failedStatus = status;
      }
      if (failedStatus !== 0) {
        errorChunks.push(chunk);
        continue;
      }
      for (const f of decoder.push(chunk)) {
        if (f.type === GUEST_FRAME_STDOUT) {
          const text = outDec.decode(f.payload, { stream: true });
          if (text) yield { type: "stdout", data: text };
        } else if (f.type === GUEST_FRAME_STDERR) {
          const text = errDec.decode(f.payload, { stream: true });
          if (text) yield { type: "stderr", data: text };
        } else if (f.type === GUEST_FRAME_EXIT) {
          const tailOut = outDec.decode();
          if (tailOut) yield { type: "stdout", data: tailOut };
          const tailErr = errDec.decode();
          if (tailErr) yield { type: "stderr", data: tailErr };
          const exit = parseGuestExit(f.payload);
          exited = true;
          if (exit.timedOut) yield { type: "stderr", data: "command timed out\n" };
          yield { type: "exit", exitCode: exit.code };
        } else if (f.type === GUEST_FRAME_ERROR) {
          const err = JSON.parse(new TextDecoder().decode(f.payload)) as { code?: string; message?: string };
          throw new ApiError(500, err.code ?? "guest_error", err.message ?? "guest execution error");
        }
      }
    }
    if (failedStatus !== 0) throwForStatus(failedStatus, concatBytes(errorChunks));
    decoder.finish();
    if (!exited) throw endedWithoutExit();
  }

  async readFile(filePath: string): Promise<Uint8Array> {
    const res = await this.http.request(
      "GET",
      `/dp/v1/sandboxes/${encodeURIComponent(this.sandboxId)}/guest/v1/files?path=${encodeURIComponent(filePath)}`,
      this.authHeaders(),
    );
    if (res.status !== 200) throwForStatus(res.status, res.body);
    return res.body;
  }

  async readText(filePath: string): Promise<string> {
    return new TextDecoder().decode(await this.readFile(filePath));
  }

  async writeFile(filePath: string, content: string | Uint8Array): Promise<void> {
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
    const res = await this.http.request(
      "PUT",
      `/dp/v1/sandboxes/${encodeURIComponent(this.sandboxId)}/guest/v1/files?path=${encodeURIComponent(filePath)}`,
      this.authHeaders({ "Content-Type": "application/octet-stream" }),
      bytes,
    );
    if (res.status !== 204 && res.status !== 200) throwForStatus(res.status, res.body);
  }

  async deleteFile(filePath: string): Promise<void> {
    const res = await this.http.request(
      "DELETE",
      `/dp/v1/sandboxes/${encodeURIComponent(this.sandboxId)}/guest/v1/files?path=${encodeURIComponent(filePath)}`,
      this.authHeaders(),
    );
    if (res.status !== 204 && res.status !== 200) throwForStatus(res.status, res.body);
  }

  async listFolder(folderPath: string): Promise<unknown> {
    const res = await this.http.request(
      "GET",
      `/dp/v1/sandboxes/${encodeURIComponent(this.sandboxId)}/guest/v1/folder?path=${encodeURIComponent(folderPath)}`,
      this.authHeaders(),
    );
    if (res.status !== 200) throwForStatus(res.status, res.body);
    return JSON.parse(new TextDecoder().decode(res.body));
  }

  async fetchSite(port: number, subPath = "", options: DataPlaneSiteOptions = {}): Promise<DataPlaneSiteResponse> {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new AgentalError(`Invalid site port: ${port}`);
    }
    const cleanSub = subPath.replace(/^\/+/, "");
    if (/[\r\n\0 ]/.test(cleanSub)) {
      throw new AgentalError("Invalid characters in site subPath");
    }
    const targetPath = `/dp/v1/sandboxes/${encodeURIComponent(this.sandboxId)}/sites/${port}${cleanSub ? `/${cleanSub}` : ""}`;
    const extra: Record<string, string> = { ...(options.headers ?? {}) };
    if (options.sandboxAuthorization) {
      extra["X-Sandbox-Authorization"] = options.sandboxAuthorization;
    }
    const body =
      options.body === undefined
        ? undefined
        : typeof options.body === "string"
          ? new TextEncoder().encode(options.body)
          : options.body;
    const res = await this.http.request(options.method ?? "GET", targetPath, this.authHeaders(extra), body);
    return res;
  }

  close(): void {
    this.http.close();
  }
}
