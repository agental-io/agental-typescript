// A build's context as images.build() packs it, and the copy hash of each COPY's and ADD's sources in it: ported from
// the agental command's src/image-context.ts and src/copy-hash.ts, so that a folder packs to the same bytes, and its
// sources hash to the same answers, from either. docs/images.md ("How a build works", 1, and "The copy hash") defines
// both; a test in the API's repository holds this port to the command's, and test/dockerignore-vectors.json and
// test/copy-hash-vectors.json here are the same files as there.
//
// - What is left out is what BuildKit leaves out: the Dockerfile's own ignore file (<Dockerfile>.dockerignore) or else
//   .dockerignore, read by moby/patternmatcher's rules, the folder walked as tonistiigi/fsutil walks it. A pattern Go's
//   regular expressions read otherwise than .gitignore does is refused. .git at the top is always left out; the
//   Dockerfile and its ignore file, and the folders they are in, always packed.
// - Entries by their path's bytes, a folder before what is in it; files, folders and links (as links), each with its
//   mode's lowest 12 bits; owner 0:0, one fixed time. A device, a fifo, a socket, a name that is not UTF-8 and a link to
//   an absolute path or out of the folder are refused.
// - A ustar archive, with a PAX header for a path or link over 100 bytes or a file of 8 GiB or more, ended by two
//   empty blocks.
//
// This module alone reads files. It reaches Node's modules through process.getBuiltinModule when it is called, never
// by an import, so the SDK still loads in a browser, where only images.build() is refused.

import { normalizePosix } from "./dockerfile.js";
import { AgentalError } from "./errors.js";

/** One path the context packs. */
export interface ContextEntry {
  /** Relative to the folder, by /. */
  path: string;
  type: "file" | "folder" | "link";
  /** The mode's lowest 12 bits. 0o777 for a link. */
  mode: number;
  /** A file's bytes; 0 for a folder or a link. */
  size: number;
  /** A link's target, as it is written. */
  target?: string;
}

/** What a folder packs to: its entries by their path's bytes. The folder itself is the tar's "./", with rootMode. */
export interface PackedContext {
  /** The folder, absolute. */
  folder: string;
  /** The Dockerfile's path in it, by /, normalised: the one the build is given. */
  dockerfile: string;
  rootMode: number;
  entries: readonly ContextEntry[];
}

/** A folder that cannot be packed as it is: the message says what, and where. */
export class ContextRefused extends AgentalError {}

/** Every file's time in the tar, 2000-01-01, as the agental command packs it. */
const CONTEXT_MTIME = 946_684_800;

/** Links followed in a row before a path is taken for a loop, as Linux's ELOOP. */
const MAX_LINKS = 40;

// --- Node's modules, reached when called -----------------------------------------------------------------------------

interface NodeStats {
  mode: number;
  size: number;
  isDirectory(): boolean;
  isFile(): boolean;
  isSymbolicLink(): boolean;
}

interface NodeFileHandle {
  stat(): Promise<NodeStats>;
  createReadStream(options: { autoClose: boolean }): AsyncIterable<Uint8Array>;
  close(): Promise<void>;
}

interface NodeModules {
  fs: {
    constants: { O_RDONLY: number; O_NOFOLLOW: number };
    createReadStream(file: string): AsyncIterable<Uint8Array>;
    promises: {
      lstat(file: string): Promise<NodeStats>;
      stat(file: string): Promise<NodeStats>;
      readdir(folder: string, options: { encoding: "buffer" }): Promise<Uint8Array[]>;
      readFile(file: string): Promise<Uint8Array>;
      readlink(file: string, options: { encoding: "buffer" }): Promise<Uint8Array>;
      open(file: string, flags: number): Promise<NodeFileHandle>;
    };
  };
  path: {
    resolve(...parts: string[]): string;
    join(...parts: string[]): string;
    relative(from: string, to: string): string;
    sep: string;
  };
  crypto: { createHash(algorithm: "sha256"): { update(data: Uint8Array): unknown; digest(encoding: "hex"): string } };
}

/** Node's fs, path and crypto, or an AgentalError where the runtime has none, as a browser. */
export function nodeModules(): NodeModules {
  const process = (globalThis as { process?: { getBuiltinModule?: (name: string) => unknown } }).process;
  const fs = process?.getBuiltinModule?.("node:fs") as NodeModules["fs"] | undefined;
  const path = process?.getBuiltinModule?.("node:path") as NodeModules["path"] | undefined;
  const crypto = process?.getBuiltinModule?.("node:crypto") as NodeModules["crypto"] | undefined;
  if (!fs || !path || !crypto) {
    throw new AgentalError("images.build() reads a folder, which needs Node 20.16 or later. In a browser, build with the agental command or from a server.");
  }
  return { fs, path, crypto };
}

function errorCode(error: unknown): unknown {
  return (error as { code?: unknown } | null)?.code;
}

// --- Bytes ------------------------------------------------------------------------------------------------------------

const encoder = new TextEncoder();
/** Fatal, and keeping a byte order mark, so that only a name that is UTF-8 as it is decodes. */
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function utf8(text: string): Uint8Array {
  return encoder.encode(text);
}

/** The text of bytes that are UTF-8, or null for bytes that are not. */
function decodedUtf8(bytes: Uint8Array): string | null {
  try {
    return strictUtf8.decode(bytes);
  } catch {
    return null;
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const length = Math.min(a.length, b.length);
  for (let at = 0; at < length; at++) {
    if (a[at] !== b[at]) {
      return a[at]! - b[at]!;
    }
  }
  return a.length - b.length;
}

function byBytes(a: string, b: string): number {
  return compareBytes(utf8(a), utf8(b));
}

function concat(chunks: readonly Uint8Array[]): Uint8Array {
  const all = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
  let at = 0;
  for (const chunk of chunks) {
    all.set(chunk, at);
    at += chunk.length;
  }
  return all;
}

// --- Listing and packing ----------------------------------------------------------------------------------------------

/**
 * Lists what the folder packs, with dockerfile (a path relative to the folder) in it. The ignore file is the
 * Dockerfile's own (<dockerfile>.dockerignore) where there is one, and .dockerignore otherwise. Throws ContextRefused for
 * an ignore file Docker would refuse, a Dockerfile that is not a file in the folder, or an entry that cannot be packed.
 */
export async function listContext(folder: string, dockerfile: string): Promise<PackedContext> {
  const { fs, path } = nodeModules();
  const root = path.resolve(folder);
  const dockerfilePath = normalizePosix(dockerfile.split(path.sep).join("/"));
  if (dockerfilePath.startsWith("/") || dockerfilePath === "." || dockerfilePath === ".." || dockerfilePath.startsWith("../")) {
    throw new ContextRefused(`the Dockerfile ${dockerfile} is not in the folder ${root}`);
  }
  const rootInfo = await fs.promises.stat(root);
  if (!rootInfo.isDirectory()) {
    throw new ContextRefused(`${root} is not a folder`);
  }
  const ownIgnore = `${dockerfilePath}.dockerignore`;
  const ownText = await readIgnoreFile(root, ownIgnore);
  const ignoreFile = ownText === null ? ".dockerignore" : ownIgnore;
  const ignore = parseDockerignore((ownText ?? (await readIgnoreFile(root, ".dockerignore"))) ?? "", ignoreFile);
  const entries = await walkContext(root, ignore, [dockerfilePath, ignoreFile]);
  const context: PackedContext = { folder: root, dockerfile: dockerfilePath, rootMode: rootInfo.mode & 0o7777, entries };

  const index = indexContext(context);
  for (const entry of entries) {
    if (entry.type === "link" && !linkStaysIn(index, entry)) {
      throw new ContextRefused(`the link ${entry.path} to ${entry.target} leads out of the folder, or round in a loop: a build would read something else there`);
    }
  }
  const dockerfileAt = resolveInContext(index, dockerfilePath);
  if (dockerfileAt === null || dockerfileAt === "missing" || index.entries.get(dockerfileAt)?.type !== "file") {
    throw new ContextRefused(`the Dockerfile ${dockerfilePath} is not a file in ${root}, or what it links to is left out`);
  }
  return context;
}

/**
 * The entries of the folder that are packed, by their path's bytes, walked as BuildKit walks a context to send it.
 * .git at the top is left out; always (paths relative to the folder) are packed whatever the patterns say, with the
 * folders on their way. A folder left out is packed, with its own mode, when something below it is.
 */
export async function walkContext(root: string, ignore: Dockerignore, always: readonly string[]): Promise<ContextEntry[]> {
  const { fs, path } = nodeModules();
  const entries: ContextEntry[] = [];
  const walk = async (relative: string, parent: MatchInfo | null): Promise<boolean> => {
    let packedBelow = false;
    for (const raw of await fs.promises.readdir(relative === "" ? root : path.join(root, relative), { encoding: "buffer" })) {
      const name = decodedUtf8(raw);
      if (name === null) {
        throw new ContextRefused(`${path.join(root, relative)} holds a name that is not UTF-8, which a build cannot copy as it is`);
      }
      const one = relative === "" ? name : `${relative}/${name}`;
      const forced = always.includes(one);
      const holdsForced = always.some((each) => each.startsWith(`${one}/`));
      const isGit = one === ".git";
      const { ignored, info: matched } = ignore.match(one, parent);
      const packed = forced || (!isGit && !ignored);
      const info = await fs.promises.lstat(path.join(root, one));
      if (info.isDirectory()) {
        const walked = packed || holdsForced || (!isGit && ignore.walksLeftOut(one));
        if (walked && ((await walk(one, matched)) || packed)) {
          entries.push({ path: one, type: "folder", mode: info.mode & 0o7777, size: 0 });
          packedBelow = true;
        }
        continue;
      }
      if (!packed) {
        continue;
      }
      if (info.isFile()) {
        entries.push({ path: one, type: "file", mode: info.mode & 0o7777, size: info.size });
      } else if (info.isSymbolicLink()) {
        const target = decodedUtf8(await fs.promises.readlink(path.join(root, one), { encoding: "buffer" }));
        if (target === null) {
          throw new ContextRefused(`the link ${one} has a target that is not UTF-8`);
        }
        entries.push({ path: one, type: "link", mode: 0o777, size: 0, target });
      } else {
        throw new ContextRefused(`${one} is neither a file, a folder nor a link (a device, a fifo or a socket), which a build cannot copy`);
      }
      packedBelow = true;
    }
    return packedBelow;
  };
  await walk("", null);
  return entries.sort((a, b) => byBytes(a.path, b.path));
}

/**
 * Packs the context as a tar, handing each chunk to onChunk in order (awaited, so that a slow upload holds the packing
 * back) and answering the tar's SHA-256 in lower-case hex and its length. Throws ContextRefused when a file changed from
 * what listContext found: another size, or no longer a file.
 */
export async function packContext(context: PackedContext, onChunk: (chunk: Uint8Array) => void | Promise<void> = () => {}): Promise<{ sha256: string; bytes: number }> {
  const hash = nodeModules().crypto.createHash("sha256");
  let bytes = 0;
  const emit = async (chunk: Uint8Array): Promise<void> => {
    hash.update(chunk);
    bytes += chunk.length;
    await onChunk(chunk);
  };
  await emit(tarHeaders({ path: ".", type: "folder", mode: context.rootMode, size: 0 }));
  for (const entry of context.entries) {
    await emit(tarHeaders(entry));
    if (entry.type === "file") {
      await packFile(context, entry, emit);
    }
  }
  await emit(new Uint8Array(1024));
  return { sha256: hash.digest("hex"), bytes };
}

/** A file's bytes, as listed, then the zeros to its block's end. O_NOFOLLOW, so that a file swapped for a link is not followed. */
async function packFile(context: PackedContext, entry: ContextEntry, emit: (chunk: Uint8Array) => Promise<void>): Promise<void> {
  const { fs, path } = nodeModules();
  const changed = new ContextRefused(`${entry.path} changed while its folder was packed: pack it again`);
  let handle: NodeFileHandle;
  try {
    handle = await fs.promises.open(path.join(context.folder, entry.path), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  } catch (error) {
    const code = errorCode(error);
    if (code === "ENOENT" || code === "ELOOP") {
      throw changed;
    }
    throw error;
  }
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size !== entry.size) {
      throw changed;
    }
    let read = 0;
    for await (const chunk of handle.createReadStream({ autoClose: false })) {
      read += chunk.length;
      if (read > entry.size) {
        throw changed;
      }
      await emit(chunk);
    }
    if (read !== entry.size) {
      throw changed;
    }
  } finally {
    await handle.close();
  }
  const pad = (512 - (entry.size % 512)) % 512;
  if (pad > 0) {
    await emit(new Uint8Array(pad));
  }
}

/** An entry's header, with a PAX header before it when its path, its link or its size does not fit ustar's. */
function tarHeaders(entry: ContextEntry): Uint8Array {
  const name = entry.path === "." ? "./" : entry.type === "folder" ? `${entry.path}/` : entry.path;
  const target = entry.target ?? "";
  const pax: Array<[string, string]> = [];
  if (utf8(name).length > 100) {
    pax.push(["path", name]);
  }
  if (utf8(target).length > 100) {
    pax.push(["linkpath", target]);
  }
  if (entry.size > 0o77777777777) {
    pax.push(["size", String(entry.size)]);
  }
  const type = entry.type === "file" ? "0" : entry.type === "folder" ? "5" : "2";
  const header = ustarHeader(name, type, entry.mode, entry.size > 0o77777777777 ? 0 : entry.size, target);
  if (pax.length === 0) {
    return header;
  }
  const records = concat(pax.map(([key, value]) => paxRecord(key, value)));
  const pad = (512 - (records.length % 512)) % 512;
  return concat([ustarHeader("PaxHeader", "x", 0o644, records.length, ""), records, new Uint8Array(pad), header]);
}

/** "<length> key=value\n", where the length counts itself. */
function paxRecord(key: string, value: string): Uint8Array {
  const body = utf8(` ${key}=${value}\n`).length;
  let length = body;
  while (String(length).length + body !== length) {
    length = String(length).length + body;
  }
  return utf8(`${length} ${key}=${value}\n`);
}

/** A ustar header block. A name or link over 100 bytes is cut there: the PAX header before it holds it whole. */
function ustarHeader(name: string, type: string, mode: number, size: number, target: string): Uint8Array {
  const block = new Uint8Array(512);
  const put = (text: string, at: number): void => {
    for (let index = 0; index < text.length; index++) {
      block[at + index] = text.charCodeAt(index);
    }
  };
  block.set(utf8(name).subarray(0, 100), 0);
  put(octal(mode, 7), 100);
  put(octal(0, 7), 108);
  put(octal(0, 7), 116);
  put(octal(size, 11), 124);
  put(octal(CONTEXT_MTIME, 11), 136);
  put(type, 156);
  block.set(utf8(target).subarray(0, 100), 157);
  put("ustar\u000000", 257);
  put(octal(0, 7), 329);
  put(octal(0, 7), 337);
  block.fill(0x20, 148, 156);
  let sum = 0;
  for (const byte of block) {
    sum += byte;
  }
  put(`${octal(sum, 6)} `, 148);
  return block;
}

/** A number as digits octal digits, zero-padded, then a NUL. */
function octal(value: number, digits: number): string {
  return `${value.toString(8).padStart(digits, "0")}\u0000`;
}

/** An ignore file's text, or null where there is none. Refused where it is not a file of UTF-8 text. */
async function readIgnoreFile(root: string, relative: string): Promise<string | null> {
  const { fs, path } = nodeModules();
  let bytes: Uint8Array;
  try {
    bytes = await fs.promises.readFile(path.join(root, relative));
  } catch (error) {
    const code = errorCode(error);
    if (code === "ENOENT" || code === "ENOTDIR") {
      return null;
    }
    if (code === "EISDIR") {
      throw new ContextRefused(`${relative} is a folder, not a file of patterns`);
    }
    throw error;
  }
  const text = decodedUtf8(bytes);
  if (text === null) {
    throw new ContextRefused(`${relative} is not UTF-8 text`);
  }
  return text;
}

// --- .dockerignore, by Docker's rules ---------------------------------------------------------------------------------

/** Which of a .dockerignore's patterns matched a folder, one by one: what its entries are matched with (fsutil's MatchInfo). */
export type MatchInfo = readonly boolean[];

/** A .dockerignore's patterns, read. */
export interface Dockerignore {
  /** Whether a path (relative, by /) is left out, and what its patterns matched, for the paths in it if it is a folder. */
  match(relative: string, parent: MatchInfo | null): { ignored: boolean; info: MatchInfo };
  /** Whether a folder that is left out is walked all the same, as fsutil walks it. */
  walksLeftOut(folder: string): boolean;
}

interface Pattern {
  exclusion: boolean;
  text: string;
  matches(relative: string): boolean;
}

/**
 * Reads a .dockerignore as Docker does (moby/patternmatcher's ignorefile.ReadAll, then New). Throws ContextRefused,
 * naming the file and line, for a pattern Docker refuses or reads as Go's regexp does and .gitignore does not.
 */
export function parseDockerignore(text: string, file = ".dockerignore"): Dockerignore {
  const patterns: Pattern[] = [];
  for (const [index, rawLine] of text.replace(BYTE_ORDER_MARK, "").split("\n").entries()) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line.startsWith("#")) {
      continue;
    }
    let pattern = trimSpace(line);
    if (pattern === "") {
      continue;
    }
    const exclusion = pattern.startsWith("!");
    if (exclusion) {
      pattern = trimSpace(pattern.slice(1));
    }
    if (pattern !== "") {
      pattern = cleanPath(pattern);
      if (pattern.length > 1 && pattern.startsWith("/")) {
        pattern = pattern.slice(1);
      }
    }
    // patternmatcher.New takes what ReadAll answers, its ! and all, trims and cleans it once more, and only then takes the ! off.
    let cleaned = trimSpace(exclusion ? `!${pattern}` : pattern);
    if (cleaned === "") {
      continue;
    }
    cleaned = cleanPath(cleaned);
    const isException = cleaned.startsWith("!");
    if (isException) {
      if (cleaned === "!") {
        throw new ContextRefused(`${file} line ${index + 1}: ! alone is not a pattern`);
      }
      cleaned = cleaned.slice(1);
    }
    const matches = compilePattern(cleaned);
    if (typeof matches === "string") {
      throw new ContextRefused(`${file} line ${index + 1}: ${cleaned}: ${matches}`);
    }
    patterns.push({ exclusion: isException, text: cleaned, matches });
  }
  const withoutTrailingGlob = (text: string): string => {
    const once = text.endsWith("/**") ? text.slice(0, -3) : text;
    return once.endsWith("/*") ? once.slice(0, -2) : once;
  };
  const onlyPlainExceptions = patterns.every((pattern) => !pattern.exclusion || !/[*[\]?^\\]/.test(withoutTrailingGlob(pattern.text)));
  return {
    match(relative, parent) {
      const known = parent !== null && parent.length > 0;
      let matched = false;
      const info: boolean[] = [];
      for (const [at, pattern] of patterns.entries()) {
        let match = known ? parent[at]! : false;
        if (!match) {
          if (pattern.exclusion !== matched) {
            info.push(false);
            continue;
          }
          match = pattern.matches(relative) || (!known && parentFolders(relative).some((folder) => pattern.matches(folder)));
        }
        info.push(match);
        if (match) {
          matched = !pattern.exclusion;
        }
      }
      return { ignored: matched, info };
    },
    walksLeftOut(folder) {
      return !onlyPlainExceptions || patterns.some((pattern) => pattern.exclusion && `${withoutTrailingGlob(pattern.text)}/`.startsWith(`${folder}/`));
    },
  };
}

/** "a/b/c" → ["a", "a/b"], as Docker checks a path's folders against each pattern. */
function parentFolders(relative: string): string[] {
  const parts = relative.split("/");
  return parts.slice(0, -1).map((_, index) => parts.slice(0, index + 1).join("/"));
}

const BYTE_ORDER_MARK_CHAR = String.fromCodePoint(0xfeff);
const BYTE_ORDER_MARK = new RegExp(`^${BYTE_ORDER_MARK_CHAR}`, "u");

/** Go's unicode.IsSpace, which strings.TrimSpace trims: not JavaScript's trim, which takes U+FEFF and leaves U+0085. */
const GO_SPACE = [0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000]
  .map((code) => `\\u{${code.toString(16)}}`)
  .join("");
const AROUND_SPACE = new RegExp(`^[${GO_SPACE}]+|[${GO_SPACE}]+$`, "gu");

function trimSpace(text: string): string {
  return text.replace(AROUND_SPACE, "");
}

/** Go's filepath.Clean on a /-separated path. */
function cleanPath(text: string): string {
  const rooted = text.startsWith("/");
  const parts: string[] = [];
  for (const part of text.split("/")) {
    if (part === "" || part === ".") {
      continue;
    }
    if (part === ".." && parts.length > 0 && parts[parts.length - 1] !== "..") {
      parts.pop();
    } else if (part !== ".." || !rooted) {
      parts.push(part);
    }
  }
  const joined = parts.join("/");
  return rooted ? `/${joined}` : joined === "" ? "." : joined;
}

/** A cleaned pattern as Docker matches it (patternmatcher's compile and match), or the reason it is refused. */
function compilePattern(pattern: string): ((relative: string) => boolean) | string {
  const chars = [...pattern];
  let regex = "^";
  let kind: "exact" | "prefix" | "suffix" | "regexp" = "exact";
  for (let at = chars[0] === BYTE_ORDER_MARK_CHAR ? 1 : 0, step = 0; at < chars.length; step++) {
    const char = chars[at++]!;
    if (char === "*" && chars[at] === "*") {
      at++;
      if (chars[at] === "/") {
        at++;
      }
      if (at >= chars.length) {
        if (kind === "exact") {
          kind = "prefix";
        } else {
          regex += "[^\\n]*";
          kind = "regexp";
        }
      } else {
        regex += "(?:[^\\n]*/)?";
        kind = "regexp";
      }
      if (step === 0) {
        kind = "suffix";
      }
    } else if (char === "*") {
      regex += "[^/]*";
      kind = "regexp";
    } else if (char === "?") {
      regex += "[^/]";
      kind = "regexp";
    } else if (char === "\\") {
      const escaped = chars[at++];
      if (escaped === undefined) {
        return "a \\ at the end escapes nothing";
      }
      if (!isPlainEscape(escaped)) {
        return `Docker reads \\${escaped} as Go's regular expressions do, not as the character itself: write it without the \\`;
      }
      regex += literal(escaped);
      kind = "regexp";
    } else if (char === "[") {
      const parsed = parseClass(chars, at);
      if (typeof parsed === "string") {
        return parsed;
      }
      regex += parsed.regex;
      at = parsed.end;
      kind = "regexp";
    } else if (char === "]") {
      regex += literal(char);
      kind = "regexp";
    } else if (char === "^") {
      regex += "^";
    } else {
      regex += literal(char);
    }
  }
  if (kind === "exact") {
    return (relative) => relative === pattern;
  }
  if (kind === "prefix") {
    const prefix = pattern.slice(0, -2);
    return (relative) => relative.startsWith(prefix);
  }
  if (kind === "suffix") {
    const suffix = pattern.slice(2);
    return (relative) => relative.endsWith(suffix) || (suffix.startsWith("/") && relative === suffix.slice(1));
  }
  const compiled = new RegExp(`${regex}$`, "u");
  return (relative) => compiled.test(relative);
}

function isPlainEscape(char: string): boolean {
  return char.codePointAt(0)! < 0x80 && !/[A-Za-z0-9]/.test(char);
}

/** A class at chars[at], after its [, by Go's filepath.Match, or the reason it is refused. */
function parseClass(chars: string[], at: number): { regex: string; end: number } | string {
  const malformed = "a class that is not closed, is empty, or has a - or ] where a character is due";
  let regex = "[";
  if (chars[at] === "^") {
    regex += "^";
    at++;
  }
  const one = (): string | null => {
    let char = chars[at];
    if (char === undefined || char === "-" || char === "]") {
      return null;
    }
    if (char === "\\") {
      char = chars[++at];
      if (char === undefined || !isPlainEscape(char)) {
        return null;
      }
    } else if (char === "*" || char === "?" || char === "[") {
      return null;
    }
    at++;
    return at < chars.length ? char : null;
  };
  let ranges = 0;
  for (;;) {
    if (chars[at] === "]" && ranges > 0) {
      return { regex: `${regex}]`, end: at + 1 };
    }
    const low = one();
    if (low === null) {
      return /[*?[]/.test(chars[at] ?? "") || chars[at - 1] === "\\" ? "Docker reads this class otherwise than a .gitignore does: write it with no *, ? or [ in it, and no \\ before a letter or digit" : malformed;
    }
    let high = low;
    if (chars[at] === "-") {
      at++;
      const end = one();
      if (end === null) {
        return malformed;
      }
      high = end;
    }
    if (high.codePointAt(0)! < low.codePointAt(0)!) {
      return "a range out of order, which Docker refuses";
    }
    regex += low === high ? literal(low) : `${literal(low)}-${literal(high)}`;
    ranges++;
  }
}

function literal(char: string): string {
  return `\\u{${char.codePointAt(0)!.toString(16)}}`;
}

// --- Paths in a packed context ----------------------------------------------------------------------------------------

interface ContextIndex {
  context: PackedContext;
  /** By path; the folder itself is "". */
  entries: Map<string, ContextEntry>;
  /** A folder's path ("" for the folder itself) to the names in it. */
  names: Map<string, string[]>;
}

function indexContext(context: PackedContext): ContextIndex {
  const entries = new Map<string, ContextEntry>([["", { path: "", type: "folder", mode: context.rootMode, size: 0 }]]);
  const names = new Map<string, string[]>([["", []]]);
  for (const entry of context.entries) {
    entries.set(entry.path, entry);
    const slash = entry.path.lastIndexOf("/");
    const parent = slash < 0 ? "" : entry.path.slice(0, slash);
    const list = names.get(parent) ?? [];
    list.push(entry.path.slice(slash + 1));
    names.set(parent, list);
  }
  return { context, entries, names };
}

/**
 * Where a path in the packed context leads, every link on the way followed as the guest would follow it: the path of
 * what is there (never a link), "missing" when nothing is, or null when a link leads to an absolute path, out of the
 * folder, or round more than MAX_LINKS times. A / or a . after a file is "missing", as the kernel answers ENOTDIR.
 */
function resolveInContext(index: ContextIndex, relative: string): string | "missing" | null {
  let parts = relative.split("/");
  let current = "";
  let links = 0;
  while (parts.length > 0) {
    const part = parts.shift()!;
    if (part === "" || part === ".") {
      continue;
    }
    if (part === "..") {
      if (current === "") {
        return null;
      }
      const slash = current.lastIndexOf("/");
      current = slash < 0 ? "" : current.slice(0, slash);
      continue;
    }
    const next = current === "" ? part : `${current}/${part}`;
    const entry = index.entries.get(next);
    if (entry === undefined) {
      return "missing";
    }
    if (entry.type === "link") {
      links++;
      if (links > MAX_LINKS || entry.target!.startsWith("/")) {
        return null;
      }
      parts = [...entry.target!.split("/"), ...parts];
      continue;
    }
    if (parts.length > 0 && entry.type !== "folder") {
      return "missing";
    }
    current = next;
  }
  return current;
}

/** Whether a link stays in the folder: not absolute, not climbing out as written, and not leading out once followed. */
function linkStaysIn(index: ContextIndex, link: ContextEntry): boolean {
  const target = link.target!;
  if (target.startsWith("/")) {
    return false;
  }
  const slash = link.path.lastIndexOf("/");
  const written = normalizePosix(slash < 0 ? target : `${link.path.slice(0, slash)}/${target}`);
  if (written === ".." || written.startsWith("../")) {
    return false;
  }
  return resolveInContext(index, link.path) !== null;
}

// --- The copy hash ----------------------------------------------------------------------------------------------------

/**
 * The copy hash of a COPY's or ADD's sources, as the Dockerfile's reader gives them, in the packed context
 * (docs/images.md, "The copy hash"); null when they cannot be hashed as the build's guest hashes them.
 */
export async function copyHash(context: PackedContext, sources: readonly string[]): Promise<string | null> {
  const index = indexContext(context);
  const hash = nodeModules().crypto.createHash("sha256");
  for (const source of sources) {
    const matches = expand(index, source);
    if (matches === null) {
      return null;
    }
    hash.update(record("P", source));
    for (const match of matches.sort(byBytes)) {
      const real = resolveInContext(index, match);
      if (real === null || real === "missing") {
        return null;
      }
      const entry = index.entries.get(real)!;
      if (entry.type === "folder") {
        hash.update(record("D", match, perm(entry.mode)));
        const prefix = real === "" ? "" : `${real}/`;
        const below = context.entries.filter((each) => each.path.startsWith(prefix)).map((each) => ({ entry: each, rel: each.path.slice(prefix.length) }));
        for (const { entry: one, rel } of below.sort((a, b) => byBytes(a.rel, b.rel))) {
          if (one.type === "file") {
            hash.update(record("f", rel, perm(one.mode), await fileSha256(context, one.path)));
          } else if (one.type === "folder") {
            hash.update(record("d", rel, perm(one.mode)));
          } else {
            hash.update(record("l", rel, one.target!));
          }
        }
      } else {
        hash.update(record("F", match, perm(entry.mode), await fileSha256(context, real)));
      }
    }
  }
  return hash.digest("hex");
}

/** The paths a source matches in the packed folder, as /bin/sh expands an unquoted word; null when it cannot be hashed. */
function expand(index: ContextIndex, source: string): string[] | null {
  if (/[[\\]/.test(source)) {
    return null;
  }
  if (!/[*?]/.test(source)) {
    const real = resolveInContext(index, source);
    return real === null ? null : real === "missing" ? [] : [source];
  }
  const parts = source.split("/");
  if (parts.some((part) => part === "" || (part.startsWith(".") && /[*?]/.test(part)))) {
    return null;
  }
  let found = [""];
  for (const [at, part] of parts.entries()) {
    const next: string[] = [];
    for (const prefix of found) {
      if (!/[*?]/.test(part)) {
        next.push(prefix === "" ? part : `${prefix}/${part}`);
        continue;
      }
      const folder = prefix === "" ? "" : resolveInContext(index, prefix);
      if (folder === null) {
        return null;
      }
      if (folder === "missing" || index.entries.get(folder)!.type !== "folder") {
        continue;
      }
      const pattern = partPattern(part);
      for (const name of index.names.get(folder) ?? []) {
        if (!name.startsWith(".") && pattern.test(latin1(name))) {
          next.push(prefix === "" ? name : `${prefix}/${name}`);
        }
      }
    }
    found = next;
    if (at < parts.length - 1 && found.length === 0) {
      break;
    }
  }
  const existing: string[] = [];
  for (const match of found) {
    const real = resolveInContext(index, match);
    if (real === null) {
      return null;
    }
    if (real !== "missing") {
      existing.push(match);
    }
  }
  if (existing.length > 0) {
    return existing;
  }
  // As /bin/sh leaves a word that matches nothing as it is, and COPY then takes it if a file is named so.
  const named = resolveInContext(index, source);
  return named === null ? null : named === "missing" ? [] : [source];
}

/** A string's UTF-8 bytes, one character each, as /bin/sh matches a name byte by byte. */
function latin1(text: string): string {
  return String.fromCharCode(...utf8(text));
}

/** A part with * and ? as a pattern over a name's bytes, as /bin/sh matches it. */
function partPattern(part: string): RegExp {
  let source = "";
  for (const char of latin1(part)) {
    source += char === "*" ? "[\\s\\S]*" : char === "?" ? "[\\s\\S]" : char.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&");
  }
  return new RegExp(`^${source}$`);
}

/** A packed file's bytes' SHA-256, read from the folder now, as the tar reads them. */
async function fileSha256(context: PackedContext, relative: string): Promise<string> {
  const { fs, path, crypto } = nodeModules();
  const hash = crypto.createHash("sha256");
  for await (const chunk of fs.createReadStream(path.join(context.folder, relative))) {
    hash.update(chunk);
  }
  return hash.digest("hex");
}

function perm(mode: number): string {
  return (mode & 0o7777).toString(8);
}

/** A record's type and fields, each ended by a NUL. */
function record(type: string, ...fields: string[]): Uint8Array {
  return concat([type, ...fields].flatMap((one) => [utf8(one), new Uint8Array([0])]));
}
