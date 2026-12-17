import type { Http } from "./http.js";
import type { Bucket } from "./types.js";

export type BucketKeyAccess = "read" | "write";

export interface BucketKey {
  id: string;
  accessKeyId: string;
  name: string;
  access: BucketKeyAccess;
  /** null represents the buckets that were ready in the gateway's region at creation. */
  bucketIds: string[] | null;
  createdAt: string;
  rotatedAt: string | null;
}

/** A new S3 credential. The secret is available only through the explicit getter. */
export class CreatedBucketKey {
  readonly #secretAccessKey: string;

  constructor(readonly key: BucketKey, secretAccessKey: string) {
    this.#secretAccessKey = secretAccessKey;
  }

  get secretAccessKey(): string {
    return this.#secretAccessKey;
  }

  [Symbol.for("nodejs.util.inspect.custom")]() {
    return { key: this.key };
  }
}

/**
 * Your organization's buckets: files kept apart from any sandbox, until you delete them. A
 * sandbox reads and writes the buckets its template names (Template.setBuckets), as S3 at
 * s3://name/... with the profile agental. A bucket is in one region for its whole life, and
 * only sandboxes of that region reach it. External S3 clients use their own bucket keys.
 *
 * A key held to some sandboxes or templates reaches no bucket: list() gives it none.
 */
export class Buckets {
  constructor(private readonly http: Http) {}

  /** Every bucket, by name. One being deleted is not listed. */
  async list(): Promise<Bucket[]> {
    return (await this.http.json<{ buckets: Bucket[] }>({ method: "GET", path: "/v1/buckets", replay: true })).body.buckets;
  }

  /** One of your buckets, by its name. One being deleted is bucket_not_found. */
  async get(name: string): Promise<Bucket> {
    return (await this.http.json<Bucket>({ method: "GET", path: bucketPath(name), replay: true })).body;
  }

  /**
   * Makes an empty bucket. Its name is 3 to 63 lower-case letters, digits and hyphens, starting
   * and ending with a letter or digit, and unique in your organization whatever the region
   * (bucket_name_taken). region is where its files are kept for good, as "eu": left out, the
   * default region. A sandbox can start with it a minute or two after it is made; until then its
   * create or start is refused with bucket_unavailable.
   */
  async create(name: string, options: { region?: string } = {}): Promise<Bucket> {
    const body = { name, ...(options.region !== undefined ? { region: options.region } : {}) };
    return (await this.http.json<Bucket>({ method: "POST", path: "/v1/buckets", body })).body;
  }

  /**
   * Deletes a bucket and every file in it, for good: there is no undelete. Its name is free at
   * once, and it is given back as deleting while its files are removed from storage. Refused
   * with ApiError bucket_in_use, whose message says which, while a template names it or a
   * sandbox has it from its template: take it off with Template.setBuckets(), and stop and start
   * the sandboxes that have it.
   */
  async delete(name: string): Promise<Bucket> {
    return (await this.http.json<Bucket>({ method: "DELETE", path: bucketPath(name) })).body;
  }

  /** Lists external S3 keys for this organization. Requires bucket.keys. */
  async listKeys(): Promise<BucketKey[]> {
    const { body } = await this.http.json<{ keys: BucketKey[] }>({ method: "GET", path: "/v1/bucket-keys", replay: true });
    return body.keys;
  }

  /** Creates an external S3 key. Pass null to select the organization's ready buckets in the gateway's region at creation. */
  async createKey(input: { name: string; access: BucketKeyAccess; bucketIds: readonly string[] | null }): Promise<CreatedBucketKey> {
    const { body } = await this.http.json<BucketKey & { secretAccessKey: string }>({
      method: "POST", path: "/v1/bucket-keys", body: input, noRedirect: true,
    });
    return createdBucketKey(body);
  }

  /** Replaces an external S3 key's credentials and immediately invalidates the previous pair. */
  async rotateKey(id: string): Promise<CreatedBucketKey> {
    const { body } = await this.http.json<BucketKey & { secretAccessKey: string }>({
      method: "POST", path: `/v1/bucket-keys/${encodeURIComponent(id)}/rotate`, noRedirect: true,
    });
    return createdBucketKey(body);
  }

  /** Revokes an external S3 key. */
  async revokeKey(id: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/bucket-keys/${encodeURIComponent(id)}`, noRedirect: true });
  }
}

function createdBucketKey(body: BucketKey & { secretAccessKey: string }): CreatedBucketKey {
  const { id, accessKeyId, name, access, bucketIds, createdAt, rotatedAt, secretAccessKey } = body;
  return new CreatedBucketKey({ id, accessKeyId, name, access, bucketIds, createdAt, rotatedAt }, secretAccessKey);
}

function bucketPath(name: string): string {
  return `/v1/buckets/${encodeURIComponent(name)}`;
}
