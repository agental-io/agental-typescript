import type { Http } from "./http.js";
import type { Bucket } from "./types.js";

/**
 * Your organization's buckets: files kept apart from any sandbox, until you delete them. A
 * sandbox reads and writes the buckets its template names (Template.setBuckets), as S3 at
 * s3://name/... with the profile agental. A bucket is in one region for its whole life, and
 * only sandboxes of that region reach it. It cannot be reached from outside a sandbox yet.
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
}

function bucketPath(name: string): string {
  return `/v1/buckets/${encodeURIComponent(name)}`;
}
