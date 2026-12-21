import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import test from "node:test";

import {
  Agental,
  LISTED_SERVICE_SPECS,
  ROOT_PUBLIC_KEYS,
  SealingError,
  admittingKeyId,
  admittingKeyMessage,
  boxAttestationMessage,
  canonicalTransparencyRecord,
  certificateMessage,
  connectionAppMessage,
  ed25519Spki,
  rekorLogId,
  resolveAuthoritativePointer,
  resolveSealingTargets,
  signConnectionApp,
  signDualSealOptIn,
  verifyBoxAttestation,
  verifyConnectionAppSignature,
  verifyDualSealOptIn,
  type BoxAttestation,
  type KeyTrustEntry,
  type KeyTrustStore,
  type RekorTransparencyProof,
  type RekorTrustedLog,
  type SealingKey,
  type SealingKeyWithProof,
} from "../src/index.js";
import { connectionAppValue } from "../src/connections.js";
import { sealingKeyId, sealingKeyMessage } from "../src/sealed.js";

const b64u = (buf: Buffer | Uint8Array): string => Buffer.from(buf).toString("base64url");
const b64 = (buf: Buffer | Uint8Array): string => Buffer.from(buf).toString("base64");

function makeEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const rawPub = publicKey.export({ format: "der", type: "spki" }).subarray(12);
  const seed = privateKey.export({ format: "der", type: "pkcs8" }).subarray(16);
  return { publicKey, privateKey, rawPub, pubB64u: b64u(rawPub), seedB64u: b64u(seed) };
}

async function makeSealingKey(owner: string, signer: ReturnType<typeof makeEd25519>, seq = 1, notAfter = "2028-01-01T00:00:00Z"): Promise<SealingKey> {
  const { publicKey } = generateKeyPairSync("x25519");
  const rawPub = publicKey.export({ format: "der", type: "spki" }).subarray(12);
  const unsigned = {
    kid: await sealingKeyId(new Uint8Array(rawPub)),
    suite: "x25519-hkdf-sha256-aes256gcm",
    owner,
    publicKey: b64u(rawPub),
    ...(seq > 0 ? { seq, notAfter } : {}),
  };
  const sig = edSign(null, Buffer.from(sealingKeyMessage(unsigned)), signer.privateKey);
  return { ...unsigned, signature: b64u(sig) };
}

async function makeRekorProof(
  key: SealingKey,
  root: ReturnType<typeof makeEd25519>,
  log: ReturnType<typeof makeEd25519>,
  origin: string,
  policy: "own_only" | "dual" | "hosted",
): Promise<{ proof: RekorTransparencyProof; trustedLog: RekorTrustedLog }> {
  const ownerHash = createHash("sha256").update(key.owner).digest("hex");
  const record = {
    v: 1 as const,
    ownerHash,
    rootPublicKey: root.pubB64u,
    policy,
    sealingKey: {
      kid: key.kid,
      suite: key.suite,
      owner: key.owner,
      publicKey: key.publicKey,
      seq: key.seq!,
      notAfter: key.notAfter!,
      signature: key.signature,
    },
  };
  const recordBytes = await canonicalTransparencyRecord(record);
  const digest = createHash("sha512").update(recordBytes).digest();
  const bodyObj = {
    apiVersion: "0.0.2",
    kind: "hashedrekord",
    spec: {
      hashedRekordV002: {
        data: { algorithm: "SHA2_512", digest: b64(digest) },
        signature: {
          content: b64(edSign(null, digest, root.privateKey)),
          verifier: {
            keyDetails: "PKIX_ED25519_PH",
            publicKey: { rawBytes: b64(ed25519Spki(root.rawPub)) },
          },
        },
      },
    },
  };
  const bodyBytes = Buffer.from(JSON.stringify(bodyObj));
  const leafHash = createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), bodyBytes])).digest();
  const bodyText = `${origin}\n1\n${b64(leafHash)}\n`;
  const logId = await rekorLogId(origin, log.rawPub);
  const sig = edSign(null, Buffer.from(bodyText), log.privateKey);
  const sigPayload = Buffer.concat([Buffer.from(logId.subarray(0, 4)), sig]);
  const envelope = `${bodyText}\n\u2014 ${origin} ${b64(sigPayload)}\n`;
  return {
    trustedLog: { origin, publicKey: log.pubB64u, validFrom: "2025-01-01T00:00:00Z" },
    proof: {
      logId: { keyId: b64(logId) },
      record,
      canonicalizedBody: b64(bodyBytes),
      inclusionProof: {
        logIndex: 0,
        treeSize: 1,
        rootHash: b64(leafHash),
        hashes: [],
        checkpoint: { envelope },
      },
    },
  };
}

async function makeAttestation(
  started: { id: string; userCode?: string | null; verificationUrl?: string | null; authorizeUrl?: string | null; expiresAt: string },
  kind: "sign-in" | "connect",
  box: string,
  org: string,
  group: string,
  target: string,
  root: ReturnType<typeof makeEd25519>,
  admittedAt = "2026-12-10T00:00:00Z",
  issuedAt = "2026-12-15T00:00:00Z",
  notAfter = "2027-01-14T00:00:00Z",
  legacyV1Admitting = false,
): Promise<BoxAttestation> {
  const adm = makeEd25519();
  const idSign = makeEd25519();
  const idSeal = generateKeyPairSync("x25519").publicKey.export({ format: "der", type: "spki" }).subarray(12);
  const admittingUnsigned = {
    kid: await admittingKeyId(adm.rawPub),
    ...(legacyV1Admitting ? {} : { owner: group }),
    publicKey: adm.pubB64u,
  };
  const admittingKey = {
    ...admittingUnsigned,
    signature: b64u(edSign(null, Buffer.from(admittingKeyMessage(admittingUnsigned)), root.privateKey)),
  };
  const certUnsigned = {
    box,
    identity: { sign: idSign.pubB64u, seal: b64u(idSeal) },
    fleet: group,
    admittedAt,
    issuedAt,
    notAfter,
    admittingKid: admittingKey.kid,
  };
  const certificate = {
    ...certUnsigned,
    signature: b64u(edSign(null, Buffer.from(certificateMessage(certUnsigned)), adm.privateKey)),
  };
  const msg = boxAttestationMessage(started, kind, box, org, target);
  const signature = b64u(edSign(null, Buffer.from(msg), idSign.privateKey));
  return { kind, box, organization: org, target, signature, certificate, admittingKey };
}

function memoryTofu(): KeyTrustStore & { entries: Map<string, KeyTrustEntry> } {
  const entries = new Map<string, KeyTrustEntry>();
  return {
    entries,
    get: (apiUrl, orgId) => entries.get(`${apiUrl}|${orgId}`) ?? null,
    set: (entry) => entries.set(`${entry.apiUrl}|${entry.orgId}`, entry),
  };
}

const NOW = new Date("2026-12-20T00:00:00Z");

test("verifyBoxAttestation validates root -> admitting -> cert -> attestation chain and rejects tampering/marks/agental roots", async () => {
  const orgRoot = makeEd25519();
  const started = {
    id: "sin_123",
    userCode: "ABCD-1234",
    verificationUrl: "https://auth.openai.com/codex/device",
    authorizeUrl: null,
    expiresAt: "2026-12-20T00:15:00.456Z",
  };
  const att = await makeAttestation(started, "sign-in", "box_0123456789abcdef", "org_acme", "org_acme", "codex", orgRoot);
  await verifyBoxAttestation(started, att, { kind: "sign-in", organization: "org_acme", target: "codex" }, { roots: [orgRoot.pubB64u], now: NOW });

  // Truncated expiresAt difference fails when message changes by a full second.
  await assert.rejects(
    verifyBoxAttestation({ ...started, expiresAt: "2026-12-20T00:15:01.000Z" }, att, { kind: "sign-in", organization: "org_acme", target: "codex" }, { roots: [orgRoot.pubB64u], now: NOW }),
    SealingError,
  );
  // Invalid calendar date rejected instead of silently rolling over.
  await assert.rejects(
    verifyBoxAttestation({ ...started, expiresAt: "2026-02-30T00:15:00Z" }, att, { kind: "sign-in", organization: "org_acme", target: "codex" }, { roots: [orgRoot.pubB64u], now: NOW }),
    /valid calendar time/,
  );
  // Lost mark at or after admittedAt rejects the certificate.
  await assert.rejects(
    verifyBoxAttestation(started, att, { kind: "sign-in", organization: "org_acme", target: "codex" }, { roots: [orgRoot.pubB64u], lostMarks: { [att.box]: "2026-12-10T00:00:00Z" }, now: NOW }),
    /declared lost/,
  );
  // Built-in agental root rejected for org groups.
  await assert.rejects(
    verifyBoxAttestation(started, att, { kind: "sign-in", organization: "org_acme", target: "codex" }, { roots: ROOT_PUBLIC_KEYS, now: NOW }),
    /cannot trust agental's root key/,
  );
  // Legacy v1 admitting key rejected for org groups.
  const v1Att = await makeAttestation(started, "sign-in", "box_0123456789abcdef", "org_acme", "org_acme", "codex", orgRoot, undefined, undefined, undefined, true);
  await assert.rejects(
    verifyBoxAttestation(started, v1Att, { kind: "sign-in", organization: "org_acme", target: "codex" }, { roots: [orgRoot.pubB64u], now: NOW }),
    /must bind its owner/,
  );
});

test("signDualSealOptIn and verifyDualSealOptIn match canonical format and refuse tampering", async () => {
  const orgRoot = makeEd25519();
  const agentalRoot = makeEd25519();
  const agentalKey = await makeSealingKey("agental", agentalRoot, 1, "2028-01-01T00:00:00Z");
  const opt = await signDualSealOptIn(orgRoot.seedB64u, {
    organization: "org_acme",
    agentalKid: agentalKey.kid,
    seq: 2,
    notAfter: "2027-06-01T00:00:00Z",
  });
  await verifyDualSealOptIn(opt, agentalKey, "org_acme", [orgRoot.pubB64u], [agentalRoot.pubB64u], NOW);
  await assert.rejects(
    verifyDualSealOptIn({ ...opt, seq: 3 }, agentalKey, "org_acme", [orgRoot.pubB64u], [agentalRoot.pubB64u], NOW),
    /did not verify/,
  );
  await assert.rejects(
    verifyDualSealOptIn(opt, agentalKey, "org_other", [orgRoot.pubB64u], [agentalRoot.pubB64u], NOW),
    /is for org_acme/,
  );
});

test("signConnectionApp encodes Go-compatible authorizeParams and binds rootSignature in connectionAppValue", async () => {
  const orgRoot = makeEd25519();
  const custom = {
    clientId: "cid_123",
    clientSecret: "csecret_super_secret",
    service: {
      authorizeUrl: "https://auth.example.com/authorize",
      tokenUrl: "https://auth.example.com/token",
      hosts: ["z.example.com", "a.example.com"],
      clientAuth: "basic" as const,
      authorizeParams: { prompt: "consent", access_type: "offline" },
    },
  };
  const msg = await connectionAppMessage("org_acme", "MY_APP", "custom", custom, custom.service);
  assert.ok(msg.includes("\na.example.com,z.example.com\nbasic\naccess_type=offline&prompt=consent"), msg);
  const sig = await signConnectionApp(orgRoot.seedB64u, "org_acme", "MY_APP", custom);
  await verifyConnectionAppSignature("org_acme", "MY_APP", { ...custom, rootSignature: sig }, [orgRoot.pubB64u]);

  // Listed service uses client-side LISTED_SERVICE_SPECS (jira has authorizeParams).
  assert.ok(LISTED_SERVICE_SPECS["jira"]);
  const jiraSig = await signConnectionApp(orgRoot.seedB64u, "org_acme", "JIRA_APP", {
    clientId: "cid_jira",
    clientSecret: "secret_jira_1234",
    service: "jira",
  });
  const packed = JSON.parse(connectionAppValue({ clientId: "cid_jira", clientSecret: "secret_jira_1234", service: "jira", rootSignature: jiraSig }).value) as { rootSignature: string };
  assert.equal(packed.rootSignature, jiraSig);
  assert.throws(() => connectionAppValue({ clientId: "cid_jira", clientSecret: "secret_jira_1234", service: "jira", rootSignature: "not-a-sig" }), /rootSignature/);
});

test("resolveSealingTargets enforces hosted, own_only, dual, Rekor v2 proof, rollback, downgrade, and pointer pinning", async () => {
  const orgRoot = makeEd25519();
  const agentalRoot = makeEd25519();
  const log = makeEd25519();
  const agentalKey = await makeSealingKey("agental", agentalRoot, 0);
  const orgKey1 = await makeSealingKey("org_acme", orgRoot, 1);
  const orgKey2 = await makeSealingKey("org_acme", orgRoot, 2);
  const { proof: proof1, trustedLog } = await makeRekorProof(orgKey1, orgRoot, log, "test.rekor.local", "own_only");
  const { proof: proof2 } = await makeRekorProof(orgKey2, orgRoot, log, "test.rekor.local", "own_only");
  const tofu = memoryTofu();

  // Hosted mode unchanged.
  const hosted = await resolveSealingTargets({ keys: [agentalKey] }, "org_hosted", "variable", [agentalRoot.pubB64u], { now: NOW });
  assert.equal(hosted.mode, "hosted");
  assert.deepEqual(hosted.targets.map((k) => k.kid), [agentalKey.kid]);

  // First TOFU pin in own_only mode with valid Rekor proof (ignores rogue agental key).
  const first = await resolveSealingTargets(
    { keys: [{ ...orgKey1, rekorProof: proof1 } as SealingKeyWithProof, agentalKey], policy: "own_only", orgRootPublicKey: orgRoot.pubB64u },
    "org_acme",
    "variable",
    [agentalRoot.pubB64u],
    { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
  );
  assert.equal(first.mode, "own_only");
  assert.equal(first.firstPin, true);
  assert.equal(first.rekorVerified, true);
  assert.deepEqual(first.targets.map((k) => k.kid), [orgKey1.kid]);

  // Proof stripping refused once TOFU saw a verified Rekor proof.
  await assert.rejects(
    resolveSealingTargets(
      { keys: [orgKey1], policy: "own_only", orgRootPublicKey: orgRoot.pubB64u },
      "org_acme",
      "variable",
      [agentalRoot.pubB64u],
      { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
    ),
    /missing a Rekor v2 transparency proof/,
  );

  // Tampered proof refused.
  const badProof = structuredClone(proof1);
  badProof.inclusionProof.logIndex = 1;
  await assert.rejects(
    resolveSealingTargets(
      { keys: [{ ...orgKey1, rekorProof: badProof } as SealingKeyWithProof], policy: "own_only", orgRootPublicKey: orgRoot.pubB64u },
      "org_acme",
      "variable",
      [agentalRoot.pubB64u],
      { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
    ),
    SealingError,
  );

  // Rotation to seq 2 updates maxSeq; rollback to seq 1 refused.
  const rotated = await resolveSealingTargets(
    { keys: [{ ...orgKey2, rekorProof: proof2 } as SealingKeyWithProof], policy: "own_only", orgRootPublicKey: orgRoot.pubB64u },
    "org_acme",
    "variable",
    [agentalRoot.pubB64u],
    { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
  );
  assert.equal(rotated.firstPin, false);
  assert.equal(tofu.get("https://api.test", "org_acme")?.maxSeq, 2);
  await assert.rejects(
    resolveSealingTargets(
      { keys: [{ ...orgKey1, rekorProof: proof1 } as SealingKeyWithProof], policy: "own_only", orgRootPublicKey: orgRoot.pubB64u },
      "org_acme",
      "variable",
      [agentalRoot.pubB64u],
      { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
    ),
    /rollback refused/,
  );

  // Downgrade to hosted refused.
  await assert.rejects(
    resolveSealingTargets(
      { keys: [agentalKey], policy: "hosted" },
      "org_acme",
      "variable",
      [agentalRoot.pubB64u],
      { apiUrl: "https://api.test", tofu, now: NOW },
    ),
    /refusing downgrade/,
  );

  // The API names neither a policy nor a root once an owner removed the root key, and another root once one changed it:
  // both refused, saying what to do.
  await assert.rejects(
    resolveSealingTargets({ keys: [agentalKey] }, "org_acme", "variable", [agentalRoot.pubB64u], { apiUrl: "https://api.test", tofu, now: NOW }),
    /refusing downgrade to hosted mode.*agental secret trust reset/,
  );
  await assert.rejects(
    resolveSealingTargets({ keys: [], policy: "own_only", orgRootPublicKey: makeEd25519().pubB64u }, "org_acme", "variable", [agentalRoot.pubB64u], { apiUrl: "https://api.test", tofu, now: NOW }),
    /root key mismatch.*agental secret trust reset/,
  );

  // Dual mode seals variable to both org + agental, but connection-app / sign-in-code ONLY to org.
  const optIn = await signDualSealOptIn(orgRoot.seedB64u, {
    organization: "org_acme",
    agentalKid: agentalKey.kid,
    seq: 1,
    notAfter: "2027-06-01T00:00:00Z",
  });
  const dualVar = await resolveSealingTargets(
    { keys: [{ ...orgKey2, rekorProof: proof2 } as SealingKeyWithProof, agentalKey], policy: "dual", orgRootPublicKey: orgRoot.pubB64u, dualSealOptIn: optIn },
    "org_acme",
    "variable",
    [agentalRoot.pubB64u],
    { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
  );
  assert.equal(dualVar.mode, "dual");
  assert.deepEqual(dualVar.targets.map((k) => k.kid), [orgKey2.kid, agentalKey.kid]);

  // DualSealOptIn seq rollback refusal.
  const optIn2 = await signDualSealOptIn(orgRoot.seedB64u, {
    organization: "org_acme",
    agentalKid: agentalKey.kid,
    seq: 2,
    notAfter: "2027-06-01T00:00:00Z",
  });
  await resolveSealingTargets(
    { keys: [{ ...orgKey2, rekorProof: proof2 } as SealingKeyWithProof, agentalKey], policy: "dual", orgRootPublicKey: orgRoot.pubB64u, dualSealOptIn: optIn2 },
    "org_acme",
    "variable",
    [agentalRoot.pubB64u],
    { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
  );
  await assert.rejects(
    resolveSealingTargets(
      { keys: [{ ...orgKey2, rekorProof: proof2 } as SealingKeyWithProof, agentalKey], policy: "dual", orgRootPublicKey: orgRoot.pubB64u, dualSealOptIn: optIn },
      "org_acme",
      "variable",
      [agentalRoot.pubB64u],
      { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
    ),
    /replay refused/,
  );

  const dualApp = await resolveSealingTargets(
    { keys: [{ ...orgKey2, rekorProof: proof2 } as SealingKeyWithProof, agentalKey], policy: "dual", orgRootPublicKey: orgRoot.pubB64u, dualSealOptIn: optIn },
    "org_acme",
    "connection-app",
    [agentalRoot.pubB64u],
    { apiUrl: "https://api.test", tofu, trustedLogs: [trustedLog], now: NOW },
  );
  assert.equal(dualApp.mode, "own_only");
  assert.deepEqual(dualApp.targets.map((k) => k.kid), [orgKey2.kid]);

  // Authoritative pointer mandating own_only blocks dual mode.
  await assert.rejects(
    resolveSealingTargets(
      { keys: [{ ...orgKey2, rekorProof: proof2 } as SealingKeyWithProof, agentalKey], policy: "dual", orgRootPublicKey: orgRoot.pubB64u, dualSealOptIn: optIn },
      "org_acme",
      "variable",
      [agentalRoot.pubB64u],
      {
        apiUrl: "https://api.test",
        tofu,
        trustedLogs: [trustedLog],
        pointer: { v: 1, root: orgRoot.pubB64u, minSeq: 2, kid: orgKey2.kid, policy: "own_only" },
        now: NOW,
      },
    ),
    /mandates own_only/,
  );

  // Authoritative well-known pointer rejects non-2xx and redirects fail closed.
  const enodata = async (): Promise<string[][]> => {
    const err = new Error("ENODATA") as Error & { code: string };
    err.code = "ENODATA";
    throw err;
  };
  await assert.rejects(
    resolveAuthoritativePointer("example.com", { resolveTxt: enodata, fetch: async () => new Response("nope", { status: 404 }) }),
    /HTTP 404/,
  );
  // DNS TXT pointer is preferred when present.
  const fromDns = await resolveAuthoritativePointer("example.com", {
    resolveTxt: async () => [[`v=1; root=${orgRoot.pubB64u}; kid=${orgKey2.kid}; min_seq=2`]],
    fetch: async () => {
      throw new Error("should not fetch well-known when DNS TXT matched");
    },
  });
  assert.equal(fromDns.minSeq, 2);
  assert.equal(fromDns.kid, orgKey2.kid);
});

test("Agental client secrets.policy(), subscriptions.signIn(), and connections.connect() wire org sealing and attestation", async () => {
  const orgRoot = makeEd25519();
  const orgKey = await makeSealingKey("org_acme", orgRoot, 1);
  const subStarted = {
    id: "sin_sub1",
    userCode: "WXYZ-9999",
    verificationUrl: "https://auth.openai.com/codex/device",
    authorizeUrl: null,
    expiresAt: "2026-12-20T00:15:00Z",
  };
  const subAtt = await makeAttestation(subStarted, "sign-in", "box_0123456789abcdef", "org_acme", "org_acme", "codex", orgRoot);
  const connStarted = {
    id: "sin_con1",
    authorizeUrl: "https://github.com/login/oauth/authorize?state=abc",
    expiresAt: "2026-12-20T00:30:00Z",
  };
  const connAtt = await makeAttestation(connStarted, "connect", "box_0123456789abcdef", "org_acme", "org_acme", "github", orgRoot);
  let returnBadSubAtt = false;
  let capturedPolicyPut: unknown = null;

  const client = new Agental({
    apiKey: "ag_test",
    baseUrl: "https://api.test",
    sealing: { orgRoot: orgRoot.pubB64u, now: NOW },
    fetch: async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname === "/v1/me") {
        return new Response(JSON.stringify({ activeOrganizationId: "org_acme" }), { status: 200 });
      }
      if (url.pathname === "/v1/secrets/key") {
        return new Response(JSON.stringify({ keys: [orgKey], policy: "own_only", orgRootPublicKey: orgRoot.pubB64u }), { status: 200 });
      }
      if (url.pathname === "/v1/secrets/policy" && init?.method === "GET") {
        return new Response(
          JSON.stringify({
            mode: "own_only",
            rootPublicKey: orgRoot.pubB64u,
            sealingKey: orgKey,
            previousSealingKey: null,
            rekorProof: null,
            dualSeal: null,
            secretAdminOnly: true,
            disallowConsolePlaintext: false,
            authoritativeDomain: null,
            ownAppsAllowed: false,
            updatedAt: "2026-12-20T00:00:00Z",
          }),
          { status: 200 },
        );
      }
      if (url.pathname === "/v1/secrets/policy" && init?.method === "PUT") {
        capturedPolicyPut = JSON.parse(String(init.body));
        return new Response(JSON.stringify({ mode: "own_only", rootPublicKey: orgRoot.pubB64u, sealingKey: orgKey, previousSealingKey: null, rekorProof: null, dualSeal: null, secretAdminOnly: true, disallowConsolePlaintext: true, authoritativeDomain: null, ownAppsAllowed: false, updatedAt: "2026-12-20T00:00:00Z" }), { status: 200 });
      }
      if (url.pathname === "/v1/subscriptions/codex/sign-in") {
        return new Response(
          JSON.stringify({
            agent: "codex",
            secret: "CODEX_ACCESS_TOKEN",
            state: "signing_in",
            signIn: { ...subStarted, attestation: returnBadSubAtt ? { ...subAtt, box: "box_tampered00000000" } : subAtt },
            expiresAt: null,
            renewAfter: null,
            account: null,
            why: null,
            signedInAt: null,
            revokeAt: "https://chatgpt.com/",
          }),
          { status: 200 },
        );
      }
      if (url.pathname === "/v1/connections" && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            id: "con_1",
            name: "GITHUB_TOKEN",
            user: null,
            app: "GH_APP",
            service: "github",
            state: "signing_in",
            signIn: { id: connStarted.id, url: "https://agental.io/c/1", authorizeUrl: connStarted.authorizeUrl, expiresAt: connStarted.expiresAt, attestation: connAtt },
            scopes: [],
            granted: [],
            hosts: [],
            expiresAt: null,
            renewAfter: null,
            why: null,
            signedInAt: null,
            createdAt: "2026-12-20T00:00:00Z",
          }),
          { status: 201 },
        );
      }
      return new Response("{}", { status: 404 });
    },
  });

  const policy = await client.secrets.policy();
  assert.equal(policy.mode, "own_only");
  assert.equal(policy.ownAppsAllowed, false);
  await client.secrets.updatePolicy({ disallowConsolePlaintext: true });
  assert.deepEqual(capturedPolicyPut, { disallowConsolePlaintext: true });

  const sub = await client.subscriptions.signIn("codex");
  assert.equal(sub.signIn?.id, "sin_sub1");
  returnBadSubAtt = true;
  await assert.rejects(client.subscriptions.signIn("codex"), SealingError);

  const conn = await client.connections.connect({ name: "GITHUB_TOKEN", service: "github", app: "GH_APP" });
  assert.equal(conn.id, "con_1");
});

test("narrow API key falls back from /v1/me (403 key_action_forbidden) to /v1/auth/me for connections.connect and secrets.set, never on key_address_forbidden", async () => {
  const orgRoot = makeEd25519();
  const orgKey = await makeSealingKey("org_narrow", orgRoot, 1);
  const connStarted = {
    id: "sin_narrow_ts",
    authorizeUrl: "https://github.com/login/oauth/authorize?state=nts",
    expiresAt: "2026-12-20T00:30:00Z",
  };
  const connAtt = await makeAttestation(connStarted, "connect", "box_0123456789abcdef", "org_narrow", "org_narrow", "github", orgRoot);
  let meCode = "key_action_forbidden";
  const seen: string[] = [];

  const client = new Agental({
    apiKey: "ag_test",
    baseUrl: "https://api.test",
    sealing: { orgRoot: orgRoot.pubB64u, requireRekorProof: false, now: NOW },
    fetch: async (input, init) => {
      const url = new URL(String(input));
      seen.push(`${init?.method ?? "GET"} ${url.pathname}`);
      if (url.pathname === "/v1/me") {
        return new Response(JSON.stringify({ error: { code: meCode, message: meCode } }), { status: 403 });
      }
      if (url.pathname === "/v1/auth/me") {
        return new Response(JSON.stringify({ organizationId: "org_narrow" }), { status: 200 });
      }
      if (url.pathname === "/v1/secrets/key") {
        return new Response(JSON.stringify({ keys: [orgKey], policy: "own_only", orgRootPublicKey: orgRoot.pubB64u }), { status: 200 });
      }
      if (url.pathname === "/v1/connections" && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            id: "con_nts",
            name: "GITHUB_TOKEN",
            user: null,
            app: "GH_APP",
            service: "github",
            state: "signing_in",
            signIn: { id: connStarted.id, url: "https://agental.io/c/nts", authorizeUrl: connStarted.authorizeUrl, expiresAt: connStarted.expiresAt, attestation: connAtt },
            scopes: [],
            granted: [],
            hosts: [],
            expiresAt: null,
            renewAfter: null,
            why: null,
            signedInAt: null,
            createdAt: "2026-12-20T00:00:00Z",
          }),
          { status: 201 },
        );
      }
      if (url.pathname === "/v1/secrets" && init?.method === "POST") {
        return new Response(
          JSON.stringify({ name: "API_TOKEN", hosts: ["api.example.com"], sealedTo: [orgKey.kid], usedBy: { templates: [], sandboxes: [] }, refused: [], createdAt: "", updatedAt: "" }),
          { status: 201 },
        );
      }
      return new Response("{}", { status: 404 });
    },
  });

  const conn = await client.connections.connect({ name: "GITHUB_TOKEN", service: "github", app: "GH_APP" });
  assert.equal(conn.id, "con_nts");
  assert.deepEqual(seen, ["POST /v1/connections", "GET /v1/me", "GET /v1/auth/me", "GET /v1/secrets/key"]);
  seen.length = 0;

  await client.secrets.set("API_TOKEN", "super-secret-value", { hosts: ["api.example.com"] });
  assert.deepEqual(seen, ["GET /v1/secrets/key", "GET /v1/me", "GET /v1/auth/me", "POST /v1/secrets"]);
  seen.length = 0;

  meCode = "key_address_forbidden";
  await assert.rejects(client.connections.connect({ name: "GITHUB_TOKEN", service: "github", app: "GH_APP" }), /key_address_forbidden/);
  assert.deepEqual(seen, ["POST /v1/connections", "GET /v1/me"]);
});
