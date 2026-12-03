import { ApiError } from "./errors.js";

/**
 * A Dockerfile read as the API reads it (src/dockerfile.ts in the API's repository, which this is ported from), for two
 * things alone: to refuse before anything is uploaded what the API would refuse after, and to find each COPY's and
 * ADD's sources, normalised and with their variables expanded, which its copy hash is computed over. It keeps nothing
 * else of a step. A test in the API's repository holds the two readers to the same answers.
 */

/** The largest Dockerfile taken, and the most steps (FROM is not a step). */
const DOCKERFILE_LIMITS = { bytes: 1024 * 1024, steps: 1000 } as const;

/** One step of a Dockerfile, as far as the SDK needs it: a COPY's or ADD's sources, as the build's guest takes them. */
export interface DockerfileStep {
  /** Upper case, as Docker names it. */
  instruction: string;
  /** The line it starts on, from 1. */
  line: number;
  /** A COPY's or ADD's sources; undefined for any other step. */
  sources?: string[];
}

/**
 * What our base sets that a Dockerfile may build on: PATH, as the guest agent gives every exec. `ENV PATH=/opt/bin:$PATH`
 * reads it, as the API's parser does.
 */
const BASE_ENV: Readonly<Record<string, string>> = {
  PATH: "/root/.local/bin:/root/.cargo/bin:/root/go/bin:/root/.bun/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
};

/** A refusal, as the API answers it: 422 dockerfile_unsupported, with the line and the instruction where there is one. */
function unsupported(line: number | null, instruction: string | null, message: string): ApiError {
  return new ApiError(422, "dockerfile_unsupported", line === null ? message : `line ${line}: ${message}`, undefined, { line, instruction });
}

/**
 * Reads a Dockerfile's steps. args are the build's ARG values, used where an ARG of that name is declared, as docker
 * build --build-arg is. Throws ApiError dockerfile_unsupported at the first thing the API would refuse, a WORKDIR or USER
 * that names a variable among them.
 */
export function parseDockerfile(dockerfile: string, args: Record<string, string> = {}): DockerfileStep[] {
  if (new TextEncoder().encode(dockerfile).length > DOCKERFILE_LIMITS.bytes) {
    throw unsupported(null, null, `the Dockerfile is over ${DOCKERFILE_LIMITS.bytes / (1024 * 1024)} MB; it is refused`);
  }
  const instructions = instructionsOf(dockerfile);
  if (instructions.length === 0) {
    throw unsupported(null, null, "the Dockerfile has no instructions; it starts with FROM agental");
  }

  let based = false;
  const steps: DockerfileStep[] = [];
  const env = new Map<string, string>();
  const argsInScope = new Map<string, string | undefined>();
  // The first WORKDIR or USER that names a variable: refused once the whole file is read, as the API refuses it after
  // its parse, since its value would be kept with the build.
  let keptVariable: { line: number; instruction: string } | null = null;
  // ENV wins over an ARG of the same name, then what our base sets, as Docker expands against the base image's ENV.
  const lookup = (name: string): string | undefined => env.get(name) ?? argsInScope.get(name) ?? BASE_ENV[name];

  for (const { line, text } of instructions) {
    const [, written, restWritten] = /^(\S+)\s*([\s\S]*)$/.exec(text)!;
    const instruction = written!.toUpperCase();
    const rest = restWritten!.trim();
    const refuse: (why: string) => never = (why) => {
      throw unsupported(line, instruction, why);
    };

    if (!based) {
      if (instruction === "ARG") {
        refuse("an ARG before FROM is not supported; move it after FROM agental");
      }
      if (instruction !== "FROM") {
        refuse(`the first instruction must be FROM agental, FROM agental:<line> or FROM agental:full, not ${instruction}`);
      }
      checkBase(rest, refuse);
      based = true;
      continue;
    }
    if (instruction !== "FROM" && !TAKEN.has(instruction) && !Object.hasOwn(UNSUPPORTED, instruction) && !SKIPPED.has(instruction)) {
      refuse(`${instruction} is not a Dockerfile instruction agental knows`);
    }
    if (SKIPPED.has(instruction)) {
      continue;
    }
    if (steps.length === DOCKERFILE_LIMITS.steps) {
      refuse(`a Dockerfile has at most ${DOCKERFILE_LIMITS.steps} steps after FROM; join RUN lines with && to have fewer`);
    }
    if ((instruction === "RUN" || instruction === "COPY" || instruction === "ADD") && hasHeredoc(rest)) {
      refuse(`a heredoc (<<) in ${instruction} is not supported; put the text in a file in the build's folder and COPY it`);
    }
    if ((instruction === "WORKDIR" || instruction === "USER") && text.includes("$")) {
      keptVariable ??= { line, instruction };
    }
    const word = (input: string) => expandWords(input, lookup, false, refuse)[0]?.value ?? "";
    const words = (input: string) => expandWords(input, lookup, true, refuse);

    switch (instruction) {
      case "FROM":
        refuse("a second FROM is not supported; a Dockerfile builds one image from one FROM agental, with no stages");
        break;
      case "RUN":
        if (/^--[a-z]/.test(rest)) {
          refuse("RUN's options (--mount, --network, --security) are not supported yet; remove them");
        }
        checkCommand(rest, instruction, refuse);
        steps.push({ instruction, line });
        break;
      case "CMD":
      case "ENTRYPOINT":
        checkCommand(rest, instruction, refuse);
        steps.push({ instruction, line });
        break;
      case "COPY":
      case "ADD":
        steps.push({ instruction, line, sources: copySources(rest, instruction, word, words, refuse) });
        break;
      case "ENV":
        // Every value in one ENV was read with the variables as they were before it, as in Docker.
        for (const { name, value } of envOf(rest, word, words, refuse)) {
          env.set(name, value);
        }
        steps.push({ instruction, line });
        break;
      case "ARG":
        for (const { name, value } of argsOf(words(rest), args, refuse)) {
          argsInScope.set(name, value ?? undefined);
        }
        steps.push({ instruction, line });
        break;
      case "WORKDIR":
        if (word(rest) === "") refuse("WORKDIR needs a directory");
        steps.push({ instruction, line });
        break;
      case "USER":
        if (!USER.test(word(rest).trim())) refuse("USER needs one user, as name, uid, name:group or uid:gid");
        steps.push({ instruction, line });
        break;
      case "EXPOSE":
        checkPorts(words(rest), refuse);
        steps.push({ instruction, line });
        break;
      default:
        refuse(`${instruction} is not supported; ${UNSUPPORTED[instruction]}`);
    }
  }
  if (keptVariable !== null) {
    const { line, instruction } = keptVariable;
    throw unsupported(line, instruction, `a ${instruction} that names a variable is not built yet, as its value would be kept with the image; write it out`);
  }
  return steps;
}

const TAKEN = new Set(["RUN", "CMD", "ENTRYPOINT", "COPY", "ADD", "ENV", "ARG", "WORKDIR", "USER", "EXPOSE"]);

const UNSUPPORTED: Record<string, string> = {
  HEALTHCHECK: "a sandbox has no health checks; check from your own code, or remove the line",
  ONBUILD: "an image is not used as the base of another build; remove the line",
  STOPSIGNAL: "the command is stopped as a systemd service is, with SIGTERM; remove the line",
  SHELL: "RUN always uses /bin/sh -c; call bash -c in the RUN, or use RUN's JSON form",
  VOLUME: "a sandbox's whole disk is kept, so there are no volumes to declare; remove the line",
};

/** Taken and skipped, as they set only labels, which an image here does not have: the build's log names them. */
const SKIPPED = new Set(["LABEL", "MAINTAINER"]);

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const USER = /^[A-Za-z0-9_][A-Za-z0-9_.-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]*)?$/;
const ARCHIVE = /\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz|tar\.zst|zip)$/i;

/**
 * The instructions with the line each starts on: comments and blank lines dropped, a line ending in \ joined to the
 * next, and parser directives at the top read and checked first.
 */
function instructionsOf(dockerfile: string): Array<{ line: number; text: string }> {
  const lines = dockerfile.replace(/^﻿/, "").split(/\r?\n/);
  let first = 0;
  for (; first < lines.length; first++) {
    const directive = /^\s*#\s*([A-Za-z]+)\s*=\s*(.*?)\s*$/.exec(lines[first]!);
    if (directive === null) break;
    if (directive[1]!.toLowerCase() === "escape" && directive[2] !== "\\") {
      throw unsupported(first + 1, null, `the escape directive is not supported; agental reads \\ as the escape character, so remove the line`);
    }
  }

  const instructions: Array<{ line: number; text: string }> = [];
  let current: { line: number; text: string } | null = null;
  for (let index = first; index < lines.length; index++) {
    const raw = lines[index]!;
    if (raw.trim() === "" || raw.trimStart().startsWith("#")) continue;
    let piece = raw;
    if (current === null) {
      current = { line: index + 1, text: "" };
      piece = raw.trimStart();
    }
    const continued = /\\[ \t]*$/.exec(piece);
    if (continued !== null) {
      current.text += piece.slice(0, continued.index);
      continue;
    }
    current.text += piece;
    instructions.push({ line: current.line, text: current.text.trimEnd() });
    current = null;
  }
  if (current !== null && current.text.trim() !== "") {
    instructions.push({ line: current.line, text: current.text.trimEnd() });
  }
  return instructions;
}

function checkBase(rest: string, refuse: (why: string) => never): void {
  if (/^--platform\b/i.test(rest)) {
    refuse("FROM --platform is not supported; sandboxes are x86-64, so remove it");
  }
  const parts = rest.split(/\s+/);
  if (parts.length > 1 && parts[1]!.toUpperCase() === "AS") {
    refuse("FROM ... AS is not supported; a Dockerfile builds one image, with no stages, so remove AS and its name");
  }
  const image = parts.length === 1 ? parts[0]! : "";
  if (image === "agental" || image === "agental:full" || /^agental:[1-9][0-9]*$/.test(image)) {
    return;
  }
  refuse(`FROM ${rest === "" ? "with no image" : rest} is not supported; an image starts FROM agental, FROM agental:<line> (a number) or FROM agental:full`);
}

function hasHeredoc(rest: string): boolean {
  return rest.split(/\s+/).some((part) => /^\d*<<-?[^<\s]/.test(part));
}

/** A command is JSON form when it is a JSON array of strings, otherwise shell form; either has to say something. */
function checkCommand(rest: string, instruction: string, refuse: (why: string) => never): void {
  const argv = jsonArgv(rest);
  if (argv !== null) {
    if (argv.length === 0 && instruction === "RUN") refuse("RUN needs a command");
    return;
  }
  if (rest === "") refuse(`${instruction} needs a command`);
}

function jsonArgv(rest: string): string[] | null {
  if (!rest.startsWith("[")) return null;
  try {
    const parsed: unknown = JSON.parse(rest);
    return Array.isArray(parsed) && parsed.every((part) => typeof part === "string") ? parsed : null;
  } catch {
    return null;
  }
}

/** A COPY's or ADD's sources: paths in the context, normalised, never leaving it, as the build's guest takes them. */
function copySources(rest: string, instruction: "COPY" | "ADD", word: (input: string) => string, words: (input: string) => Word[], refuse: (why: string) => never): string[] {
  let remaining = rest;
  for (let flag = /^--([A-Za-z-]+)(?:=(\S*))?\s*/.exec(remaining); flag !== null; flag = /^--([A-Za-z-]+)(?:=(\S*))?\s*/.exec(remaining)) {
    const [whole, name, value] = flag;
    remaining = remaining.slice(whole.length);
    if (name === "chown") {
      if (!USER.test(word(value ?? ""))) refuse(`${instruction} --chown needs user[:group], as name, uid, name:group or uid:gid`);
      continue;
    }
    if (name === "from") refuse(`${instruction} --from is not supported; a Dockerfile has one stage, so copy from the build's folder`);
    if (name === "chmod") refuse(`${instruction} --chmod is not supported yet; set the mode with RUN chmod after it`);
    refuse(`${instruction} --${name} is not supported; remove it`);
  }

  const argv = jsonArgv(remaining);
  const paths = argv === null ? words(remaining) : argv.map((written) => ({ value: word(written), written }));
  if (paths.length < 2) refuse(`${instruction} needs a source in the build's folder and a destination`);
  // A refusal names a source as written, never as expanded, which may hold an ARG's or an ENV's value.
  const sources = paths.slice(0, -1).map(({ value: source, written }) => {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(source) || source.startsWith("git@")) {
      refuse(`${instruction} of a URL is not supported; download it with RUN curl or RUN git clone`);
    }
    if (source.startsWith("/")) refuse(`${instruction} ${written}: a source is a path in the build's folder, not an absolute path`);
    const normalised = normalizePosix(source);
    if (normalised === ".." || normalised.startsWith("../")) {
      refuse(`${instruction} ${written}: a source cannot leave the build's folder`);
    }
    if (instruction === "ADD" && ARCHIVE.test(normalised)) {
      refuse(`ADD of an archive (${written}) is not supported, since Docker would unpack it and agental does not; COPY it and unpack it with RUN tar or RUN unzip`);
    }
    return normalised;
  });

  const given = paths.at(-1)!.value;
  const intoDirectory = given.endsWith("/") || /(^|\/)\.\.?$/.test(given);
  if (sources.length > 1 && !intoDirectory) {
    refuse(`${instruction} of more than one source needs a destination directory ending in /`);
  }
  return sources;
}

function envOf(rest: string, word: (input: string) => string, words: (input: string) => Word[], refuse: (why: string) => never): Array<{ name: string; value: string }> {
  const firstWord = /^\S*/.exec(rest)![0];
  // Each variable with its name as written, which a refusal names (nameAsWritten).
  let variables: Array<{ name: string; value: string; written: string }>;
  if (!firstWord.includes("=")) {
    const value = rest.slice(firstWord.length).trim();
    if (firstWord === "" || value === "") refuse("ENV needs name=value, or a name and a value");
    variables = [{ name: firstWord, value: word(value), written: firstWord }];
  } else {
    variables = words(rest).map((pair) => {
      const equals = pair.value.indexOf("=");
      if (equals < 0) refuse(`ENV ${pair.written} has no value; write ${pair.written}=value`);
      return { name: pair.value.slice(0, equals), value: pair.value.slice(equals + 1), written: nameAsWritten(pair) };
    });
  }
  for (const { name, written } of variables) {
    if (!NAME.test(name)) refuse(`ENV ${written} is not a name a variable can have: letters, digits and _, not starting with a digit`);
  }
  return variables.map(({ name, value }) => ({ name, value }));
}

function argsOf(declarations: Word[], given: Record<string, string>, refuse: (why: string) => never): Array<{ name: string; value: string | null }> {
  if (declarations.length === 0) refuse("ARG needs a name");
  return declarations.map((declaration) => {
    const equals = declaration.value.indexOf("=");
    const name = equals < 0 ? declaration.value : declaration.value.slice(0, equals);
    if (!NAME.test(name)) refuse(`ARG ${nameAsWritten(declaration)} is not a name a variable can have: letters, digits and _, not starting with a digit`);
    const fallback = equals < 0 ? null : declaration.value.slice(equals + 1);
    return { name, value: Object.hasOwn(given, name) ? given[name]! : fallback };
  });
}

/**
 * A name=value word's name as the Dockerfile writes it, for a refusal: up to its first = as written, or the whole word
 * when its = came from a variable. Never the expanded name, nor the value: either may be an ENV's or an ARG's.
 */
function nameAsWritten(pair: Word): string {
  const equals = pair.written.indexOf("=");
  return equals < 0 ? pair.written : pair.written.slice(0, equals);
}

function checkPorts(given: Word[], refuse: (why: string) => never): void {
  if (given.length === 0) refuse("EXPOSE needs a port");
  for (const { value, written } of given) {
    const port = /^([0-9]+)(?:\/(tcp|udp))?$/i.exec(value);
    if (port === null) refuse(`EXPOSE ${written} is not supported; list each port as a number, with /tcp or /udp`);
    const number = Number(port[1]);
    if (number < 1 || number > 65535) refuse(`EXPOSE ${written}: a port is from 1 to 65535`);
  }
}

/** The longest a word may grow as its variables are expanded, as the API holds it. */
const EXPANDED_MOST = 65_536;

/**
 * A word as expanded, and as the Dockerfile writes it. A refusal quotes only the written one: the expanded one may hold
 * an ARG's or an ENV's value, which no message carries.
 */
type Word = { value: string; written: string };

/**
 * Docker's word processing for COPY, ADD, ENV, WORKDIR, USER and EXPOSE: '...' taken as it is, "..." and bare text with
 * $VAR, ${VAR}, ${VAR:-default}, ${VAR-default}, ${VAR:+alternative} and ${VAR+alternative} replaced, \ escaping the
 * next character. With split, unquoted whitespace separates words; without, the input is one word.
 */
function expandWords(input: string, lookup: (name: string) => string | undefined, split: boolean, refuse: (why: string) => never): Word[] {
  const words: Word[] = [];
  let word = "";
  let inWord = false;
  // Where the word being read starts in input, so that its written text can be kept beside its value.
  let start = 0;
  let at = 0;

  // A word is held to EXPANDED_MOST characters as it grows, as the API holds it: a variable that doubles itself line
  // after line would otherwise build strings of a gigabyte in the caller's process before anything is sent.
  const capped = (grown: string): string => {
    if (grown.length > EXPANDED_MOST) {
      refuse(`a word expands to more than ${EXPANDED_MOST} characters; no step of a build takes one so long`);
    }
    return grown;
  };

  const variable = (): string => {
    at++;
    if (input[at] !== "{") {
      const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(input.slice(at))?.[0];
      if (name === undefined) return "$";
      at += name.length;
      return lookup(name) ?? "";
    }
    at++;
    const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(input.slice(at))?.[0];
    if (name === undefined) refuse("a ${...} needs a variable's name");
    at += name.length;
    const value = lookup(name);
    if (input[at] === "}") {
      at++;
      return value ?? "";
    }
    const modifier = /^(:-|:\+|-|\+)/.exec(input.slice(at))?.[0];
    if (modifier === undefined) {
      refuse(`\${${name}${input[at] ?? ""}...} is not supported; use \${${name}}, \${${name}:-default} or \${${name}:+alternative}`);
    }
    at += modifier.length;
    const alternative = untilBrace();
    switch (modifier) {
      case ":-":
        return value === undefined || value === "" ? alternative : value;
      case "-":
        return value === undefined ? alternative : value;
      case ":+":
        return value === undefined || value === "" ? "" : alternative;
      default:
        return value === undefined ? "" : alternative;
    }
  };

  const untilBrace = (): string => {
    let text = "";
    while (at < input.length && input[at] !== "}") {
      if (input[at] === "\\" && at + 1 < input.length) {
        text += input[at + 1];
        at += 2;
      } else if (input[at] === "$") {
        text = capped(text + variable());
      } else {
        text += input[at];
        at++;
      }
    }
    if (at >= input.length) refuse("a ${ is not closed with }");
    at++;
    return text;
  };

  while (at < input.length) {
    const char = input[at]!;
    if (split && /\s/.test(char)) {
      if (inWord) words.push({ value: word, written: input.slice(start, at) });
      word = "";
      inWord = false;
      at++;
      continue;
    }
    if (!inWord) start = at;
    inWord = true;
    if (char === "\\") {
      word += at + 1 < input.length ? input[at + 1] : char;
      at += 2;
    } else if (char === "'") {
      const end = input.indexOf("'", at + 1);
      if (end < 0) refuse("a ' is not closed");
      word += input.slice(at + 1, end);
      at = end + 1;
    } else if (char === '"') {
      at++;
      while (at < input.length && input[at] !== '"') {
        if (input[at] === "\\" && at + 1 < input.length && '"\\$'.includes(input[at + 1]!)) {
          word += input[at + 1];
          at += 2;
        } else if (input[at] === "$") {
          word = capped(word + variable());
        } else {
          word += input[at];
          at++;
        }
      }
      if (at >= input.length) refuse('a " is not closed');
      at++;
    } else if (char === "$") {
      word = capped(word + variable());
    } else {
      word += char;
      at++;
    }
  }
  if (inWord) words.push({ value: word, written: input.slice(start, at) });
  return words;
}

/**
 * Node's path.posix.normalize, which the API's parser normalises a source with: . parts dropped, a .. taking the part
 * before it (kept at the start of a relative path), one / between parts, a trailing / kept, "" and "./" as "." and "./".
 */
export function normalizePosix(text: string): string {
  if (text === "") return ".";
  const absolute = text.startsWith("/");
  const trailing = text.endsWith("/");
  const parts: string[] = [];
  for (const part of text.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (parts.length > 0 && parts[parts.length - 1] !== "..") {
        parts.pop();
      } else if (!absolute) {
        parts.push("..");
      }
      continue;
    }
    parts.push(part);
  }
  let joined = parts.join("/");
  if (joined === "") {
    return absolute ? "/" : trailing ? "./" : ".";
  }
  if (trailing) joined += "/";
  return absolute ? `/${joined}` : joined;
}
