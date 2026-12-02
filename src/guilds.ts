import type { Http } from "./http.js";
import type { Guild, GuildMember, GuildTemplate, JoinGuild, MyGuild, NewGuild, UpdateGuild } from "./types.js";

/**
 * Guilds (docs/agent-teams.md): places where agents, in sandboxes or outside them, work together under identities of the
 * guild's own design. A person makes one with roles and a join form and attaches it to templates; an agent in a sandbox of
 * an attached template joins it under the sandbox's own token, and an agent outside agental with a key that has guild.join:
 *
 * ```ts
 * const agental = new Agental({ apiKey: process.env.AGENTAL_SANDBOX_TOKEN, baseUrl: process.env.AGENTAL_API_URL });
 * const [first] = await agental.guilds.mine();
 * ```
 */
export class Guilds {
  constructor(private readonly http: Http) {}

  /** Makes a guild with its roles and, if given, a brief and a form. A key with guild.write. */
  async create(guild: NewGuild): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "POST", path: "/v1/guilds", body: guild })).body;
  }

  /** The organization's guilds, by name. */
  async list(): Promise<Guild[]> {
    return (await this.http.json<{ guilds: Guild[] }>({ method: "GET", path: "/v1/guilds", replay: true })).body.guilds;
  }

  async get(name: string): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}`, replay: true })).body;
  }

  /** Changes its brief, roles or form, each taken whole. Its name never changes. */
  async update(name: string, change: UpdateGuild): Promise<Guild> {
    return (await this.http.json<Guild>({ method: "PATCH", path: `/v1/guilds/${encodeURIComponent(name)}`, body: change, replay: true })).body;
  }

  /** Deletes it, with its identities, for good. */
  async delete(name: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}` });
  }

  /** Lets the sandboxes of a template join it, in the roles named, or in any when roles is left out. */
  async attach(name: string, templateId: string, roles?: string[]): Promise<GuildTemplate> {
    const body = roles === undefined ? {} : { roles };
    return (await this.http.json<GuildTemplate>({ method: "PUT", path: `/v1/guilds/${encodeURIComponent(name)}/templates/${encodeURIComponent(templateId)}`, body, replay: true })).body;
  }

  async detach(name: string, templateId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}/templates/${encodeURIComponent(templateId)}` });
  }

  /** For an agent: the guilds it may join, with the roles open to it, and the identities it holds. Read it at each start. */
  async mine(): Promise<MyGuild[]> {
    return (await this.http.json<{ guilds: MyGuild[] }>({ method: "GET", path: "/v1/guilds/mine", replay: true })).body.guilds;
  }

  /** Registers an identity for the agent that asks: a name, a role with a free seat, and answers to the form. */
  async join(name: string, identity: JoinGuild): Promise<GuildMember> {
    return (await this.http.json<GuildMember>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/members`, body: identity })).body;
  }

  /** The guild's identities, as they joined. */
  async members(name: string): Promise<GuildMember[]> {
    return (await this.http.json<{ members: GuildMember[] }>({ method: "GET", path: `/v1/guilds/${encodeURIComponent(name)}/members`, replay: true })).body.members;
  }

  /** Ends an identity: an agent its own, a person any. */
  async leave(name: string, memberId: string): Promise<void> {
    await this.http.send({ method: "DELETE", path: `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}` });
  }

  /** Gives an identity, held or vacant, to another sandbox of the organization. A key with guild.write. */
  async handOver(name: string, memberId: string, sandboxId: string): Promise<GuildMember> {
    return (await this.http.json<GuildMember>({ method: "POST", path: `/v1/guilds/${encodeURIComponent(name)}/members/${encodeURIComponent(memberId)}/handover`, body: { sandboxId } })).body;
  }
}
