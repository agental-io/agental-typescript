import { parseDockerfile } from "./dockerfile.js";
import { AgentalError, ApiError } from "./errors.js";
import { sleep, type Http } from "./http.js";
import { copyHash, listContext, nodeModules, packContext, type PackedContext } from "./image-context.js";
import type { Image, ImageBuildInfo, ImageBuildLog, ImageDetail, ImageSecurity, SoftwareUpdates } from "./types.js";

/** How long dropping a given-up build's context may take before it is left to expire. */
const DROP_TIMEOUT_MS = 10_000;

/** How many times a part of a context is sent before the upload is given up, as the agental command sends it. */
const PART_TRIES = 3;
/** How long one part's PUT may take: 64 MiB at about 1 Mbit/s. It is tried again after it. */
const PART_TIMEOUT_MS = 10 * 60_000;

/** What images.build() builds. */
export interface ImageBuildOptions {
  /** The image's name, your organization's own. One that is not there is made. */
  name: string;
  /** The folder the build copies from: its context, packed without what its .dockerignore leaves out and without .git. */
  dir: string;
  /**
   * The Dockerfile, as docker build -f takes it: a path from the current directory, or absolute. It has to be in dir.
   * Left out, the Dockerfile in dir.
   */
  dockerfile?: string;
  /**
   * The ARG values, as docker build --build-arg gives them. Given to the steps and written nowhere of agental's: where a
   * step prints one of 6 or more characters, the build's log shows *** in its place.
   */
  args?: Record<string, string>;
  /** Stops the packing and the upload. A build already started goes on: cancel() cancels it. */
  signal?: AbortSignal;
}

/**
 * One build of an image (docs/images.md, "How a build works"): it is building until it ends ready or failed, and is
 * removed once it is deleted. info is the build as it was last read; refresh() reads it again.
 *
 * ```ts
 * const build = await agental.images.build({ name: "my-app", dir: "." });
 * for await (const text of build.follow()) process.stdout.write(text);
 * if (build.state !== "ready") throw new Error(build.info.failure?.message);
 * ```
 */
export class ImageBuild {
  /** The build as it was last read. */
  info: ImageBuildInfo;

  constructor(
    private readonly http: Http,
    info: ImageBuildInfo,
  ) {
    this.info = info;
  }

  /** The image's name. */
  get image(): string {
    return this.info.image;
  }

  /** Its number, from 1 for its image: a sandbox pins it as my-app@3. */
  get number(): number {
    return this.info.number;
  }

  /** building, ready, failed or removed, as it was last read. */
  get state(): ImageBuildInfo["state"] {
    return this.info.state;
  }

  private get path(): string {
    return `/v1/images/${encodeURIComponent(this.info.image)}/builds/${this.info.number}`;
  }

  private get homeQuery(): Record<string, string> {
    return { home: this.info.home };
  }

  /** Reads it again: its state, and why it failed. */
  async refresh(options: { signal?: AbortSignal } = {}): Promise<this> {
    const signal = options.signal;
    const { body } = await this.http.json<{ builds: ImageBuildInfo[] }>({ method: "GET", path: this.path, replay: true, ...(signal ? { signal } : {}) });
    const found = body.builds.find((build) => build.home === this.info.home);
    if (found === undefined) {
      throw new AgentalError(`The API answered no ${this.info.home} build ${this.info.number} of ${this.info.image}.`);
    }
    this.info = found;
    return this;
  }

  /**
   * What its steps printed, from `from` (characters from the log's start, 0 when left out) on, with agental's own line
   * naming each step. Only the last characters are kept: dropped says how many from the start are not. Read on from next.
   */
  async logs(options: { from?: number; signal?: AbortSignal } = {}): Promise<ImageBuildLog> {
    const query = { ...this.homeQuery, from: String(options.from ?? 0) };
    return (await this.http.json<ImageBuildLog>({ method: "GET", path: `${this.path}/log`, query, replay: true, ...(options.signal ? { signal: options.signal } : {}) })).body;
  }

  /**
   * Its log as it is printed, from `from` (0 when left out), each piece as it comes, until the build has ended; then
   * info is read again, so that state says how it ended. Characters the log dropped before they were read are passed
   * over. The signal, or leaving the loop, stops the following alone: the build goes on.
   */
  async *follow(options: { from?: number; signal?: AbortSignal } = {}): AsyncGenerator<string, void, void> {
    const { signal } = options;
    let next = options.from ?? 0;
    let ended = false;
    for (;;) {
      const log = await this.logs({ from: next, ...(signal ? { signal } : {}) });
      if (log.output !== "") {
        yield log.output;
      }
      next = log.next;
      // Read once more after the build is seen to end, so that what it printed last is not lost to the order of the two.
      if (log.state !== "building") {
        if (ended && log.output === "") {
          break;
        }
        ended = true;
        continue;
      }
      await sleep(this.http.pollIntervalMs, signal);
    }
    await this.refresh({ signal });
  }

  /**
   * Waits until it has ended, and answers it as it ended: ready, failed (info.failure says why) or removed. It does not
   * throw for a failed build. onOutput, where given, is handed its log as it is printed. The signal stops the waiting
   * alone: the build goes on.
   */
  async wait(options: { onOutput?: (text: string) => void; signal?: AbortSignal } = {}): Promise<this> {
    const { onOutput, signal } = options;
    if (onOutput !== undefined) {
      for await (const text of this.follow(signal ? { signal } : {})) {
        onOutput(text);
      }
      return this;
    }
    while ((await this.refresh({ signal })).state === "building") {
      await sleep(this.http.pollIntervalMs, signal);
    }
    return this;
  }

  /**
   * Cancels it while it builds, and answers it as it is after: failed with failure.code cancelled, or as it ended if it
   * ended first. One that has ended is refused with ApiError build_ended.
   */
  async cancel(): Promise<this> {
    this.info = (await this.http.json<ImageBuildInfo>({ method: "POST", path: `${this.path}/cancel`, query: this.homeQuery })).body;
    return this;
  }

  /**
   * Removes it, once it has ended, with its files: it is removed from then on. Refused with ApiError build_under_way while
   * it builds, and image_in_use, whose usedBy says what holds it, while a template, a sandbox or a snapshot does.
   */
  async delete(): Promise<this> {
    this.info = (await this.http.json<ImageBuildInfo>({ method: "DELETE", path: this.path, query: this.homeQuery })).body;
    return this;
  }
}

/**
 * Your organization's images, built from a Dockerfile that starts FROM agental (docs/images.md), for sandboxes and
 * templates to start from: `image: "my-app"` follows its current build, `"my-app@3"` is build 3. A key held to some
 * sandboxes or templates reaches none.
 */
export class Images {
  constructor(private readonly http: Http) {}

  /** The managed default image, its scan and your organization's policy for new sandboxes. */
  async security(): Promise<ImageSecurity> {
    return (await this.http.json<ImageSecurity>({ method: "GET", path: "/v1/image-security", replay: true })).body;
  }

  /** The organization's managed software update policy and current default for new sandboxes. */
  async updates(): Promise<SoftwareUpdates> {
    return (await this.http.json<SoftwareUpdates>({ method: "GET", path: "/v1/software-updates", replay: true })).body;
  }

  /** Every image, by name, each with its current build in each home and the number of one under way. */
  async list(): Promise<Image[]> {
    return (await this.http.json<{ images: Image[] }>({ method: "GET", path: "/v1/images", replay: true })).body.images;
  }

  /** One image, with every build's number and state, newest first, and what holds it. */
  async get(name: string, options: { signal?: AbortSignal } = {}): Promise<ImageDetail> {
    return (await this.http.json<ImageDetail>({ method: "GET", path: imagePath(name), replay: true, ...(options.signal === undefined ? {} : { signal: options.signal }) })).body;
  }

  /** Makes an image with no build yet: build() builds it, and makes it where it is not there. image_name_taken where it is. */
  async create(name: string): Promise<Image> {
    return (await this.http.json<Image>({ method: "POST", path: "/v1/images", body: { name } })).body;
  }

  /**
   * Deletes the image and every build of it, for good. Refused with ApiError image_in_use, whose usedBy says what holds
   * it, and build_under_way while a build runs: cancel it first.
   */
  async delete(name: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: imagePath(name) });
  }

  /** Every build of the image, newest first. */
  async builds(name: string): Promise<ImageBuild[]> {
    const { body } = await this.http.json<{ builds: ImageBuildInfo[] }>({ method: "GET", path: `${imagePath(name)}/builds`, replay: true });
    return body.builds.map((info) => new ImageBuild(this.http, info));
  }

  /** One build of the image, by its number: hosted, on agental's servers, unless home says own. */
  async getBuild(name: string, number: number, options: { home?: ImageBuildInfo["home"] } = {}): Promise<ImageBuild> {
    if (!Number.isInteger(number) || number < 1) {
      throw new AgentalError(`A build's number is a whole number from 1, not ${number}.`);
    }
    const home = options.home ?? "hosted";
    const { body } = await this.http.json<{ builds: ImageBuildInfo[] }>({ method: "GET", path: `${imagePath(name)}/builds/${number}`, replay: true });
    const found = body.builds.find((build) => build.home === home);
    if (found === undefined) {
      throw new ApiError(404, "not_found", `${name} has no ${home} build ${number}.`);
    }
    return new ImageBuild(this.http, found);
  }

  /**
   * Builds the image from a folder and its Dockerfile, and answers the build as it starts, building: follow() or wait()
   * it. It needs Node 20.16 or later: it reads the folder.
   *
   * Before anything is sent, the Dockerfile is read as the API reads it (a line agental does not build is refused, as
   * ApiError dockerfile_unsupported with its line) and the folder is listed as it is packed (one that cannot be packed
   * is an AgentalError). Then the image is made if it is not there, the folder is packed and uploaded in parts straight
   * to agental's bucket, and the build is started with the copy hash of each COPY and ADD, which lets a build start
   * from the steps an earlier one left unchanged. A build of the image already under way is refused, before the upload,
   * as ApiError build_under_way.
   */
  async build(options: ImageBuildOptions): Promise<ImageBuild> {
    const { name, signal } = options;
    if (!name) {
      throw new AgentalError("images.build() needs the image's name.");
    }
    const args = options.args ?? {};
    for (const key of Object.keys(args)) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
        throw new AgentalError(`An ARG's name is letters, digits and _, not starting with a digit, not ${JSON.stringify(key)}.`);
      }
    }
    const { fs, path } = nodeModules();
    const folder = path.resolve(options.dir);
    const dockerfileAt = options.dockerfile === undefined ? path.join(folder, "Dockerfile") : path.resolve(options.dockerfile);
    let dockerfile: string;
    try {
      // Kept whole, a byte order mark with it: the build's guest checks the hash of the file in the context against this text.
      dockerfile = new TextDecoder("utf-8", { ignoreBOM: true }).decode(await fs.promises.readFile(dockerfileAt));
    } catch (error) {
      if ((error as { code?: unknown } | null)?.code === "ENOENT") {
        throw new AgentalError(`There is no Dockerfile at ${dockerfileAt}.`);
      }
      throw error;
    }
    const steps = parseDockerfile(dockerfile, args);
    const context = await listContext(folder, path.relative(folder, dockerfileAt));
    const copyHashes: Array<string | null> = [];
    for (const step of steps) {
      if (step.sources !== undefined) {
        copyHashes.push(await copyHash(context, step.sources));
      }
    }
    const { bytes } = await packContext(context, () => {
      signal?.throwIfAborted();
    });

    await this.madeAndIdle(name, signal);
    const upload = (
      await this.http.json<{ context: { id: string }; parts: ContextPart[] }>({ method: "POST", path: `${imagePath(name)}/contexts`, body: { bytes }, ...(signal ? { signal } : {}) })
    ).body;
    const contextPath = `${imagePath(name)}/contexts/${encodeURIComponent(upload.context.id)}`;
    try {
      const sent = await this.upload(context, upload.parts, bytes, signal);
      await this.http.send({ method: "POST", path: `${contextPath}/complete`, body: { etags: sent.etags }, ...(signal ? { signal } : {}) });
      const started = await this.http.json<ImageBuildInfo>({
        method: "POST",
        path: `${imagePath(name)}/builds`,
        body: {
          contextId: upload.context.id,
          contextHash: sent.sha256,
          dockerfile,
          ...(context.dockerfile === "Dockerfile" ? {} : { dockerfilePath: context.dockerfile }),
          ...(Object.keys(args).length === 0 ? {} : { args }),
          copyHashes,
        },
        ...(signal ? { signal } : {}),
      });
      return new ImageBuild(this.http, started.body);
    } catch (error) {
      await this.dropContext(contextPath);
      throw error;
    }
  }

  /**
   * Lets go of a context no build took, when the build is given up (aborted, a part that failed, a build refused), so that
   * it stops counting towards contexts_waiting now instead of when it expires a day later. Asked without the build's
   * signal, which may be what gave it up. What it answers is left: the error that gave up the build is the one thrown,
   * and a context not dropped is deleted when it expires; one a build took (409 context_in_use) is that build's.
   */
  private async dropContext(contextPath: string): Promise<void> {
    // A few seconds at most: the build is given up already, perhaps for a network that stalled, and the context expires anyway.
    await this.http.send({ method: "DELETE", path: contextPath, signal: AbortSignal.timeout(DROP_TIMEOUT_MS) }).catch(() => undefined);
  }

  /**
   * Makes the image where it is not there (one made meanwhile, as by another run of the same CI job, is taken as it is),
   * and refuses one with a build under way before anything is uploaded, as the build itself would be refused after.
   */
  private async madeAndIdle(name: string, signal: AbortSignal | undefined): Promise<void> {
    let image: ImageDetail;
    try {
      image = await this.get(name, { signal });
    } catch (error) {
      if (!(error instanceof ApiError && error.code === "image_not_found")) {
        throw error;
      }
      try {
        await this.http.send({ method: "POST", path: "/v1/images", body: { name }, ...(signal ? { signal } : {}) });
      } catch (made) {
        if (!(made instanceof ApiError && made.code === "image_name_taken")) {
          throw made;
        }
      }
      return;
    }
    if (image.building !== null) {
      throw new ApiError(409, "build_under_way", `Build ${image.building} of ${name} is under way: follow it with images.getBuild("${name}", ${image.building}), or cancel it.`);
    }
  }

  /**
   * Packs the context a second time, sending it part by part as it is packed, and answers the SHA-256 of what was sent
   * and each part's ETag. The first pack measured it, as the upload is asked for at its size; a folder that changed in
   * between to another size is refused.
   */
  private async upload(context: PackedContext, parts: ContextPart[], bytes: number, signal: AbortSignal | undefined): Promise<{ sha256: string; etags: string[] }> {
    const changed = new AgentalError("The folder changed while it was packed: build again. Nothing was built.");
    const etags: string[] = [];
    let index = 0;
    let filled = 0;
    let buffer = new Uint8Array(parts[0]?.bytes ?? 0);
    const packed = await packContext(context, async (chunk) => {
      signal?.throwIfAborted();
      let offset = 0;
      while (offset < chunk.length) {
        const part = parts[index];
        if (part === undefined) {
          throw changed;
        }
        const take = Math.min(part.bytes - filled, chunk.length - offset);
        buffer.set(chunk.subarray(offset, offset + take), filled);
        filled += take;
        offset += take;
        if (filled === part.bytes) {
          // Awaited, so that the packing waits for the bucket and only one part is held at a time.
          etags.push(await this.sendPart(part, buffer, parts.length, signal));
          index += 1;
          filled = 0;
          const after = parts[index];
          if (after !== undefined && after.bytes !== buffer.length) {
            buffer = new Uint8Array(after.bytes);
          }
        }
      }
    });
    if (packed.bytes !== bytes || index !== parts.length) {
      throw changed;
    }
    return { sha256: packed.sha256, etags };
  }

  /** PUTs one part to its address, and answers its ETag. Tried again on a lost connection or a 5xx. Its address is never said. */
  private async sendPart(part: ContextPart, bytes: Uint8Array, of: number, signal: AbortSignal | undefined): Promise<string> {
    for (let tries = 1; ; tries += 1) {
      const limit = AbortSignal.timeout(PART_TIMEOUT_MS);
      let response: Response;
      try {
        response = await this.http.putOutside(part.url, bytes, signal ? AbortSignal.any([signal, limit]) : limit);
      } catch (error) {
        signal?.throwIfAborted();
        if (tries < PART_TRIES) {
          await sleep(tries * this.http.retryDelayMs * 2, signal);
          continue;
        }
        // The system's code alone, not fetch's message, which could hold the address.
        const code = (error as { cause?: { code?: unknown } } | null)?.cause?.code;
        throw new AgentalError(`Part ${part.number} of ${of} of the context could not be sent (${typeof code === "string" ? code : "no answer"}). Nothing was built.`);
      }
      await response.body?.cancel();
      if (response.ok) {
        const etag = response.headers.get("etag");
        if (etag === null) {
          throw new AgentalError(`The bucket took part ${part.number} of ${of} of the context and answered no ETag. Nothing was built.`);
        }
        return etag;
      }
      if (response.status >= 500 && tries < PART_TRIES) {
        await sleep(tries * this.http.retryDelayMs * 2, signal);
        continue;
      }
      throw new AgentalError(`The bucket refused part ${part.number} of ${of} of the context with HTTP ${response.status}. Nothing was built.`);
    }
  }
}

/** A part of a context's upload: its number, its exact size, and the address to PUT it to, a credential until it expires. */
interface ContextPart {
  number: number;
  bytes: number;
  url: string;
}

const imagePath = (name: string): string => `/v1/images/${encodeURIComponent(name)}`;
