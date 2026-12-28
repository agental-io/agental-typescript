# agental

TypeScript SDK for [agental.io](https://agental.io): a Linux virtual machine of your own over HTTP. One call makes it, another runs a command in it, another stops it. Its disk is kept while it is stopped.

```bash
npm install agental-sdk
```

Node 20.16 or later, except 26.4.0 to 26.5.0, which the SDK refuses: their `fetch` sends concurrent requests one at a time, so calls would hang (use 26.5.1 or later, or pass a `fetch` of your own). No dependencies. The package is ESM only: `import`, not `require`. It uses only `fetch` and Web Crypto, so Bun, Deno and Cloudflare Workers should run it too, but it is only tested on Node.

## The agental command

The `agental` command is a package of its own, [agental](https://www.npmjs.com/package/agental). Outside a sandbox, sign in on this computer and get a shell in a new sandbox. Inside one, use [agental self](#sandbox-capabilities).

```bash
npx agental@latest sh
```

`npx agental@latest` alone signs in through the browser, installs the command with `npm install -g agental`, and installs the agent skills. `agental help` lists every command: `agental create`, `agental exec`, `agental ssh` and the rest.

## Start

Outside a sandbox, make an API key in the console and put it in `AGENTAL_API_KEY`. Inside a sandbox, use [SandboxSelf](#sandbox-capabilities). The SDK never selects an account key automatically there. Outside a sandbox with no key set, the SDK uses the sign-in the agental command keeps on this computer, in `~/.config/agental/credentials.json`: `npx agental@latest` makes it.

**Change in 2.0.** Either `AGENTAL_SANDBOX_ID` or `AGENTAL_SANDBOX_TOKEN` prevents automatic account sign-in, even in CI. Keep account operations on the external controller. Inside an Agental runner, use the job VM's run identity. If the identity is incomplete or expired, get a fresh run environment.

```ts
import { Agental } from "agental-sdk";

const agental = new Agental();

const sandbox = await agental.sandboxes.create({ size: "small" }); // tiny, small, medium, large or xlarge

const { stdout, exitCode } = await sandbox.exec("uname -a");
console.log(exitCode, stdout);

await sandbox.files.write("app/main.py", "print('hello')\n");
console.log((await sandbox.exec(["python3", "/opt/agental/app/main.py"])).stdout);

await sandbox.delete();
```

`create` answers when the machine is running. A sandbox you already have is `agental.sandboxes.get(id)`, and `agental.sandboxes.list()` gives all of them.

## Commands

```ts
await sandbox.exec(["ls", "-la", "/opt/agental"]); // the arguments exactly, no shell
await sandbox.exec("cd /opt/agental && npm test"); // a line of shell, run by sh -c
```

- A command that fails is an answer, not an error: read `exitCode`.
- Every command starts fresh, as root in `/root`. A `cd` or an `export` does not carry over to the next one.
- A command gets 60 seconds unless you pass `timeoutMs`, up to `90000`. One that runs out is killed and exits `124`. For longer, use `commands.run` below, up to `600000`.
- Each of `stdout` and `stderr` is cut at 1 MB, and `truncated` is then true.

To see output as it arrives:

```ts
for await (const event of sandbox.execStream("npm test")) {
  if (event.type === "exit") console.log("exited", event.exitCode);
  else process.stdout.write(event.data);
}
```

For a command that takes more than a minute, do not hold a request open for it:

```ts
const build = await sandbox.commands.run("cd /opt/agental && make", { timeoutMs: 600_000 });
console.log(build.status, build.exitCode, build.stdout);

// or start it and look later
const started = await sandbox.commands.start("make");
const now = await sandbox.commands.get(started.id);
```

For work that must outlast ten minutes, start it in the background inside the machine: `sandbox.exec("nohup npm run dev > dev.log 2>&1 < /dev/null &")`.

## Jobs: commands on a timer

A job runs a command in a sandbox every so often, as a cron expression says, once at a time, or only when asked. Jobs belong to the account; each names the sandbox it runs in, by id or name, or a template to make a fresh sandbox from for each run.

```ts
const tick = await agental.jobs.create({ name: "scrape", target: { sandbox: sandbox.id }, command: "python3 scrape.py", every: "1h" });
await agental.jobs.create({ target: { sandbox: "box" }, command: "./digest.sh", cron: "0 7 * * 1-5", timeZone: "Europe/Sofia" });

const run = await agental.jobs.run("scrape", { wait: 60 }); // run now, and wait up to 60 s for its end and output
console.log(run.outcome, run.exitCode, run.stdout);
await agental.jobs.run("scrape"); // run now, answered as it begins
const runs = await agental.jobs.runs(tick.id); // the latest first: outcome, exitCode, startedBy
const one = await agental.jobs.runOutput(tick.id, runs[0]!.id); // one run with its stdout and stderr
await agental.jobs.pause("scrape"); // and resume("scrape")
await agental.jobs.list({ sandbox: "box" }); // the jobs that run in one sandbox
await agental.jobRuns({ outcome: "failed", limit: 20 }); // every job's runs

// A fresh sandbox for each run, made from a template: deleted after a run that succeeds, kept stopped for 30 minutes after one that fails.
const tests = await agental.jobs.create({ name: "tests", target: { template: "ci", size: "medium" }, keepFailedFor: "30m", command: "npm test", every: "1h" });
const [last] = await agental.jobs.runs(tests.id);
if (last?.keepUntil) {
  await agental.jobs.keepSandbox(tests.id, last.id); // its sandbox becomes an ordinary one of yours, deleted only by you
}
await agental.jobs.list({ template: "ci" }); // the jobs that make their sandboxes from one template

// Try a failed run twice more, and tell a webhook rather than mail when one fails for good.
await agental.jobs.update("tests", { retries: 2, alerts: "webhook" });
for (const run of await agental.jobs.runs("tests")) {
  console.log(run.attempt, run.outcome, run.failedForGood); // 1, 2, 3: the tries of one due time
}

// Inputs: the variables a run is given, as its command's environment.
await agental.jobs.create({
  name: "report",
  target: { sandbox: "box" },
  command: 'python3 report.py --day "$REPORT_DAY"',
  inputs: { REPORT_DAY: "yesterday", API_TOKEN: { default: "s3cret", secret: true } },
});
const report = await agental.jobs.run("report", { inputs: { REPORT_DAY: "2026-11-15" }, wait: 120 });
await agental.jobs.runAgain("report", report.id, { wait: 120 }); // the same inputs, secret ones too

// Put a job by its name: made, or changed to exactly this, as agental job apply does.
const { created, changed } = await agental.jobs.put("nightly", { target: { sandbox: "box" }, command: "npm test", cron: "0 3 * * *" });

// An HTTP address: POST to it starts a run, from anywhere, with no API key.
const { trigger, secret } = await agental.jobs.triggers.create("report"); // the secret is shown this once: read it by name
await fetch(trigger.url!, { method: "POST", headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" }, body: JSON.stringify({ REPORT_DAY: "2026-11-15" }) });
await agental.jobs.triggers.create("report", { signature: "github" }); // a GitHub webhook's: X-Hub-Signature-256
await agental.jobs.triggers.update("report", trigger.id, { respond: "wait", ratePerMinute: 10 });
const { secret: next } = await agental.jobs.triggers.rotate("report", trigger.id); // the old secret no longer calls it
await agental.jobs.calls("report"); // the calls refused in the last 7 days, with why
await agental.jobs.triggers.delete("report", trigger.id);
```

- When a run finds the sandbox stopped, it starts it, runs, and stops it again when the command ends, keeping its disk: you pay for the minutes it runs. `after: "pause"` pauses it again instead, keeping its memory too. `ifStopped: "skip"` runs only while it runs.
- A sandbox someone started again, sent a command or moved the stop of meanwhile is left running.
- Every minute at the most. With none of `every`, `cron` or `at`, it runs only when asked. `at` runs it once, at a date and time.
- With `at`, `after: "delete"` deletes the sandbox once the run's command exits 0, whether the run started it or not; the run says so in `deletedSandbox`. A run that fails, times out or does not run leaves it, so that it can be looked at. It takes a key that may delete the sandbox.
- `retries` (0 to 5, 0 unless it says) tries a run that failed or ran out of time again, after 30 seconds, then 2 minutes, 8, 32 and about 2 hours. Each try is a run of its own: `attempt` is 1 for the first, and the one with no tries left is `failedForGood`. A run that could not get a sandbox is tried again every 30 seconds within its timeout, its tries left as they were. A pause drops a retry that waits.
- `alerts` says who is told when a run fails for good and when the job works again: `"email"`, the default, mails its maker and the organization's owners and admins once a stretch of failures, again when it works, and when it pauses itself; `"webhook"` sends the events `job.run_failed`, with the last 4 KB of its output, and `job.recovered`; `"both"`; or `"none"`. `failingSince` says when the stretch began, null while it works.
- After 10 runs one after another fail for good, a job pauses itself and says why in `pausedReason`; resuming it clears that.
- While a run still goes, the next is skipped. `overlap: "replace"` stops it instead, `"parallel"` runs both.
- A run gets 10 minutes unless `timeoutMs` says, up to six hours. One that could not be made on time is `missed`, and never made up later.
- `run(job, { wait })` answers when the run ends or the wait runs out, whichever is first: read `finishedAt` to know which. The API holds the call until the run ends, up to 90 seconds of it, and the run is read after that.
- `inputs` are a job's variables, by name (upper-case letters, digits and underscores): a default, `null` for one a run must be given (only on a job that runs when asked), or `{ default, secret: true }` for one sealed where it is kept and shown as `••••`, in output too. A run by the clock is given the defaults; `run(job, { inputs })` gives values over them, and a run says what it was given in `inputs`. One the job does not name is refused with `unknown_input`, and one it needs and was not given with `input_required`. `runAgain(job, runId)` runs it again with what that run was given.
- `put(name, job)` makes the job of that name, or changes it to exactly what it is given, whatever is left out going back to its default; it answers the job with `created` and `changed`, false where it was that already.
- On fresh sandboxes (`target: { template }`), each run's sandbox is made running and deleted after a run that succeeds. After one that fails it is kept, stopped, until the run's `keepUntil` (`keepFailedFor`, 24 hours unless it says, `"0"` to `"7d"`), so that it can be looked at, then deleted; `keepSandbox(job, runId)` keeps it for good. `ifStopped` and `after` are for a sandbox you keep, and are null on a fresh job. A run whose sandbox someone stopped or deleted while it ran is `cancelled`.
- A trigger is a job's HTTP address, `url`. A caller sends its secret as `Authorization: Bearer`, or signs the body with it: `signature: "github"` takes `X-Hub-Signature-256`, `"stripe"` takes `Stripe-Signature`, and `"hmac-sha256"` an HMAC-SHA256 of the body in `header` (`X-Signature` unless it says). The secret is shown once, when it is made or rotated, and only by name: like every secret the SDK is given once (a new API key, a webhook's signing secret, a server's join token), it is left out of `JSON.stringify`, `console.log`, a spread and a clone of the answer, so that logging it does not log the secret. The fields of a JSON body that the job names in its inputs are given to the run, and the whole request is a file its command reads at `$AGENTAL_REQUEST`. A call is answered at once with the run's id (`respond: "accepted"`), or held until the run ends, up to 60 seconds (`"wait"`). An `Idempotency-Key` header, or GitHub's delivery id, makes a delivery sent twice in 24 hours one run. It takes `ratePerMinute` calls a minute, 60 unless it says. A run a call starts has `startedBy: "http"`. A call refused is listed by `jobs.calls(job)` for 7 days, with why.
- A template that jobs make their fresh sandboxes from is deleted only with `template.delete({ pauseJobs: true })`, which pauses them; without it the delete is refused with `in_use_by_jobs`.

## Files

A path is relative to the work folder, `/opt/agental`, or absolute: anywhere on the machine, as root sees it. A file can be up to 10 MB.

```ts
await sandbox.files.write("notes.txt", "hi");
await sandbox.files.read("notes.txt"); // "hi"
await sandbox.files.write("logo.png", bytes); // a Uint8Array
await sandbox.files.readBytes("logo.png");
await sandbox.files.read("/etc/hostname");

const file = await sandbox.files.get("notes.txt"); // { path, bytes, modifiedAt, text }
await sandbox.files.write("notes.txt", "ho", { ifModifiedAt: file.modifiedAt }); // file_changed if it was changed since

await sandbox.files.list("/var/log"); // { path, entries: [{ name, kind, bytes, modifiedAt }], truncated }
await sandbox.files.makeFolder("out/today");
await sandbox.files.move("notes.txt", "out/today/notes.txt"); // file_exists if something is there
await sandbox.files.delete("out", { recursive: true });
```

## Stop, start, fork, snapshot

```ts
await sandbox.stop(); // the disk is kept, what was running is not: free for 14 days, then $0.05 a GB a month of what it stores
await sandbox.pause(); // or keep its memory too, priced the same way: resume() puts back every process as it was
await sandbox.resume();
await sandbox.start(); // waits until it is running, also when it has to be brought back from storage

const copy = await sandbox.fork(); // a new sandbox with the same disk
const live = await sandbox.fork({ memory: true }); // Firecracker only, when the source has no explicit capability policy

const snapshot = await sandbox.snapshot("before-upgrade");
await sandbox.restore(snapshot.id); // roll the disk back
const fresh = await agental.sandboxes.create({ snapshotId: snapshot.id });
```

A snapshot's `state` is `ready` when it can be used. `deleting` is one whose delete was asked and is finishing by itself, and `rolling_back` is one a roll-back of its sandbox to an earlier snapshot is discarding: it is `ready` again, usually within a minute, if the roll-back was not made. Rolling back to one that is not `ready`, or making a sandbox from it, throws an `ApiError` with the status 409 and the code `under_way`.

## Spot sandboxes

Half the list price, for work that is cheap to repeat: evals, batch jobs, test runs. A spot sandbox runs in room nobody else is paying for, and that room is taken back when a standard sandbox needs it.

```ts
const sandbox = await agental.sandboxes.create({ spot: { onReclaim: "delete", warnAt: 0.3 } }); // spot: {} takes the defaults, "stop" and 0.5
sandbox.spot; // { onReclaim, warnAt, reclaimChance }, null on a standard sandbox
await sandbox.update({ spot: { onReclaim: "delete" } });
await sandbox.update({ spot: null }); // a standard sandbox, at the list price from now
```

- `onReclaim` is what is done when its room is taken back: `"stop"` keeps its disk, never its memory, and it starts again as spot; `"delete"` deletes it.
- `reclaimChance`, 0 to 1, is its chance of being stopped in the next minute, worked out every minute while it runs. It is a hint, not a promise: a burst of starts can stop it within seconds. The event `sandbox.reclaim_chance` is sent when it crosses `warnAt`, up or down.
- It is not counted in the plan's running count. Its starts count toward the free starts, and past them pay a burst fee at the spot price, half a standard start's. A create throws an `ApiError` with `spot_capacity_exceeded` when no server in the region has spare room now (try again later), and `spot_needs_top_up` before the account's first payment. It never keeps its memory: `pause()` throws `spot_keeps_no_memory`.

## Regions

```ts
const regions = await agental.regions(); // the default first, each with the sizes it has room for now
const sandbox = await agental.sandboxes.create({ size: "small", region: "eu" });
await agental.sandboxes.create({ size: "small", region: ["eu", "us"] }); // the first of them that has room
```

Left out, `region` is the default one. Each region has `name`, `label`, `about`, `default` and `sizesWithRoom`. A create that finds no room throws an `ApiError` with the status 409 and the code `capacity_exceeded`, whose `regionsWithRoom` names the other regions that have room for that size now, or none.

## When it stops

For a temporary child, `sandbox.info.capabilityExpiresAt` and `(await sandbox.autoStop()).capabilityExpiresAt` give the fixed ISO time when the child and its disk are permanently deleted. This applies even when stopped and `autoStopAt` is `null`. You cannot move or clear that time. Other sandboxes omit `capabilityExpiresAt`. Before a bulk action, check `preview.capabilityForkCount ?? 0` for the number of temporary children selected.

A sandbox runs until it is stopped, unless it has a time limit: then it is deleted once it has run for that long since its last start, unless you set `onTimeout` to `'stop'` (its disk is kept) or `'pause'` (its memory too). The limit is `ttlSeconds`, in seconds: give it when you make a sandbox, on a template's start, or later.

```ts
const sandbox = await agental.sandboxes.create({ ttlSeconds: 7200 }); // two hours after each start
await sandbox.update({ ttlSeconds: 14_400 }); // four hours after each start, this one with them

// The run under way: when it stops, how long that is from now, and what decided it.
const { autoStopAt, secondsLeft, setBy } = await sandbox.autoStop(); // setBy "ttl": its last start and ttlSeconds

// Move that stop, later or sooner, for this run alone.
await sandbox.setAutoStop({ inSeconds: 3600 }); // an hour from now
await sandbox.setAutoStop({ at: new Date("2026-10-20T18:00:00Z") });

// Or take its time limit away: it runs until it is stopped.
await sandbox.clearAutoStop();
```

- The time limit comes from its create, its template, `update({ ttlSeconds })`, or a moved stop.
- Left out at a create, `ttlSeconds` is what the template's start says, and where that says none, the deployment's default. `null` is the deployment's default, whatever the template says. `(await agental.policy())` has `defaultTtlSeconds` and `maxTtlSeconds`: a limit over the ceiling throws an `ApiError` with the code `ttl_too_long`.
- A moved stop is 60 seconds from now at the least and `maxTtlSeconds` from now at the most, or it throws `auto_stop_too_soon` or `auto_stop_too_far` and the stop stays as it was. Account callers can repeat moves. A sandbox token can only move an existing deadline later within an explicit cumulative grant. A sandbox that is not running throws `invalid_state`.
- A move holds until the sandbox stops: its next start goes by `ttlSeconds` again. `update({ ttlSeconds })` while it runs puts the stop back to its last start and the new limit.
- `setBy` is `ttl`, `account` for a move by one of your keys or the console, or `sandbox` for a move by the sandbox itself. Every move is the event `sandbox.auto_stop_set`.

## Sandbox capabilities

An organization owner can issue a key with explicit `sandbox.delegate` in the console. Keep it outside the sandbox. It needs the normal actions and reach for each operation, including `sandbox.auto-stop` for extension and `host` for publication. Neither `*` nor the admin preset includes delegation. The SDK checks API support before sending grants on a create or template start.

For a create with grants, supply `idempotencyKey` and reuse the exact input after a lost response. The API derives an omitted name from that key. An API that reports enrollment disabled can still replay an accepted create. If the support field is missing, the client sends no create.

```ts
// Outside the sandbox. Every process in it shares this allowance.
const box = await agental.sandboxes.create({
  ttlSeconds: 60, onTimeout: "stop", idempotencyKey: "export-create-1",
  capabilities: { extendDeadline: { maxExtraSeconds: 30 } },
});
const policy = await box.capabilityPolicy();
console.log(policy.revision, await box.capabilities());
```

Omitting `capabilities` on create gives no grants, even with a template preset. Existing sandboxes without a policy also have no grants. Use `capabilities: {}` for explicit none. Save an opt-in preset with `template.setStart({ size, capabilities })` and select its reviewed revision with `capabilities: { useTemplateRevision: 7 }` on create, or send a subset. Omission on template edit keeps the preset.

```ts
// Inside the sandbox, using its own token. Extend only when the work needs another 30 seconds.
import { SandboxSelf } from "agental-sdk";

const vm = new SandboxSelf();
const { autoStopAt, extendDeadline } = await vm.capabilities();
if (autoStopAt && extendDeadline.allowed && (extendDeadline.remainingMs ?? 0) >= 30000) {
  const at = new Date(Date.parse(autoStopAt) + 30000);
  const updated = await vm.extendDeadline({ expectedAutoStopAt: autoStopAt, at, idempotencyKey: "export-1" });
  console.log(updated.autoStopAt, updated.onTimeout);
}
```

Extra runtime is billed. The example stops and keeps the disk. Expiry deletes the sandbox with its disk unless `onTimeout` is stop or pause. Reuse the exact input and key on retry. If discovery is unavailable, `vm.autoStop()` still reads the deadline. If denied, save progress and ask the owner outside the sandbox.

For an external preview, the owner can grant `publishEndpoint: { access: "organization" }`. This lets any process publish an eligible application port it chooses. With `anyone`, each new endpoint is public. Before publishing, check `(await vm.capabilities()).publishEndpoint` for `allowed` and the intended `access`. Serve only the intended files on `0.0.0.0`. For example, use `await vm.publishEndpoint({ port: 3000, idempotencyKey: "preview-1" })`. The API applies the owner’s access setting and returns the URL, port and access. Verify the result before sharing the URL.

### Other grants and limits

The owner can add any of these fields to the grant document. These values are examples. Every process in the sandbox shares the limits.

| Grant | Example value | Required key action |
| --- | --- | --- |
| `emailOwner` | `{"maxMessages":2}` | `email.send` |
| `stopSelf` | `true` | `sandbox.stop` |
| `deleteSelf` without recovery | `true` | `sandbox.delete` |
| `deleteSelf` with recovery | `{"requireRecoverySnapshot":true}` | `sandbox.delete` and `snapshot.write` |
| `snapshots` | `{"maxCount":2,"maxStorageGb":40}` | `snapshot.write` |
| `forks` | `{"maxConcurrent":2,"maxSpendMicros":500000}` | `sandbox.fork`, `exec` and either `sandbox.delete-own` or `sandbox.delete` |

**Irreversible deletion.** With `deleteSelf`, any program in the VM can permanently delete this sandbox and its disk. Saved snapshots remain. This action cannot pause jobs. A stop grant and permission to delete a child give no self-deletion rights. A key with only `sandbox.delete-own` cannot delegate self-deletion.

For a recovery copy, the owner sets `capabilities: { deleteSelf: { requireRecoverySnapshot: true } }`. The API must verify a durable disk-only snapshot before deletion. Normal snapshot billing applies until the owner deletes it. If verification fails, the API keeps the disk and the VM may be stopped. This safeguard works independently of the ordinary `snapshots` grant. A VM can read `deleteSelf.requireRecoverySnapshot` in discovery. It cannot change or waive the requirement. The deletion request stays the same.

Check `(await vm.capabilities()).deleteSelf.allowed`. Only after the user confirms the exact sandbox ID, pass it to `await vm.deleteSelf({ confirmId: userConfirmedId, idempotencyKey })`. Never fill in the ID automatically. The caller can end before receiving a reply.

A delegation key needs explicit `sandbox.delegate` and cannot have an IP restriction. Fork delegation requires unrestricted sandbox and template reach. Deadline changes require `sandbox.auto-stop`, and publication requires `host`. Removing the issuer’s authority blocks further use. To add or increase a grant, fully stop the sandbox first.

Only an explicit owner start after a confirmed full stop renews the allowance. This includes a self-stop or expiry set to stop. A job, automatic start, outage, recovery, archive, move or pause and resume never renews it. A snapshot reserves the full disk size. Mail must be enabled and goes only to the verified creator. Runtime, mail and storage can incur charges.

A fork reserves its full list-price runtime, the maximum plan surcharge (currently 10%), four micros for rounding and any burst fee against the limit in millionths of a US dollar. Billing uses actual usage. See Limits for the next free start of that size in the rolling 15-minute window. Deletion frees a slot without refunding the reservation. Only direct children of this run are accessible. They receive no grants and expire with their disks after 60 to 86400 seconds. Check for `running` before execution. Use a fresh key of 8 to 200 visible ASCII characters per write. Reuse the same input and key on retry. Do not put secrets in keys or command output.

Use the sandbox client for the actions you need. Each action requires its own grant.

```ts
const grants = await vm.capabilities();
if (grants.forks.allowed) {
  const { childId } = await vm.fork({ name: "check", ttlSeconds: 600, idempotencyKey: "create-1" });
  if ((await vm.forks()).children.some(c => c.childId === childId && c.status === "running")) {
    await vm.forkExec({ childId, command: ["npm", "test"], timeoutMs: 30000, idempotencyKey: "command-1" });
    const result = await vm.forkResult({ childId, key: "command-1" });
    console.log(result.exitCode, result.truncated);
    await vm.forkDelete({ childId, idempotencyKey: "delete-1" });
  }
}
```

For a checkpoint, use `await vm.snapshot({ name: "done", idempotencyKey: "snapshot-1" })`. To notify the creator, use `await vm.emailOwner({ subject: "Tests", text: "Results are ready.", idempotencyKey: "notify-1" })`. To stop this sandbox and keep its disk, use `await vm.stop({ idempotencyKey: "stop-001" })`.

Save results before deletion. Each output stream returns up to 8 KiB. Check `truncated` and treat a missing exit code as an unknown outcome. A stop can end the caller before it sees the response.

Outside the sandbox, call `box.setCapabilityPolicy(revision, grants)` or `box.revokeCapabilities(revision)` with the latest revision. Revocation leaves committed deadlines and URLs in place. Use `box.setAutoStop(...)` and `box.removeEndpoint(endpointId)` separately.

## Show what you built

```ts
const route = await sandbox.expose(8080);
console.log(route.url); // anyone can open it while the sandbox is running
```

The app must listen on `0.0.0.0`. Pass `{ public: false }` to keep the port behind your key.

## SSH

```ts
const ssh = await sandbox.ssh.on(); // where to connect: host, port, user, and the host key to pin
await sandbox.ssh.addKey("ssh-ed25519 AAAA... me@laptop"); // may log in as root
console.log(ssh.address, ssh.hostKey);
await sandbox.ssh.keys();
await sandbox.ssh.off(); // its port is closed
```

`sandbox.ssh.get()` reads it and changes nothing, and `removeKey(id)` takes a key away. SSH stays on through a stop, a start and a move, and `address` is null while the sandbox is not running. The command's `agental ssh <sandbox-id>` does all of it in one go.

## Terminal

A login shell in the sandbox, as root in `/root`, over a WebSocket: no key and no port, as the console's Terminal tab has it.

```ts
const terminal = await sandbox.terminal({ cols: 120, rows: 32 });
terminal.write("cd /opt/agental && ls\n");
terminal.resize(132, 40); // as your own terminal's window changes
terminal.write("exit 3\n");
for await (const chunk of terminal) process.stdout.write(chunk); // Uint8Array, as the shell wrote it
const { exitCode, closeCode } = await terminal.exited; // 3, 1000
```

It needs a key with the `exec` action, and the sandbox running. It is opened with the runtime's own `WebSocket` (Node 22 and later, browsers, Deno, Bun); in Node 20 pass `new Agental({ WebSocket })` from the `ws` package. The API closes it when the shell ends (`closeCode` 1000, with `exitCode`), when the key or the sandbox no longer lets it be open (4003), after 30 minutes with nothing typed (4008), and when its sandbox stops answering (4011); `error` says why when the API did. `close()`, or leaving the `for await`, hangs the shell up, as an SSH session's end does, unless the shell is kept. The command's `agental shell <sandbox-id>` opens one in your own terminal.

A kept shell runs on when its terminal closes, until it exits, is closed, or the sandbox stops, and is opened again by its id, with the last 256 KiB it printed first:

```ts
const first = await sandbox.terminal({ keep: true });
first.write("npm run dev\n");
await first.whenStarted();
const { id, n } = first.kept!; // "pty_…", 1; null on a sandbox whose agent is from before kept shells
first.close(); // npm run dev runs on

await sandbox.terminals(); // [{ id, n, running: "npm run dev", cwd: "/root/app", attached: false, exit: null, … }]
const again = await sandbox.terminal({ attach: id });
await sandbox.closeTerminal(id); // ends it: what runs in it is sent SIGHUP
```

Opening a kept shell again closes the terminal that had it with 4009 (`TERMINAL_CLOSE.elsewhere`): it runs on in the new one.

## Desktop

```ts
const desktop = await sandbox.desktop.on(); // 1280 by 800 unless you give { width, height }
console.log(desktop.url); // watch and use it in a browser: keep it as a password is kept

await sandbox.desktop.click(640, 400);
await sandbox.desktop.type("hello");
await sandbox.desktop.key("ctrl+l");
const png = await sandbox.desktop.screenshot(); // the bytes of a PNG
const link = await sandbox.desktop.createLink({ access: "view", expiresIn: 600 }); // to show someone, for ten minutes
await sandbox.desktop.off();
```

A program in the sandbox opens its windows there with `DISPLAY` set to `desktop.display`. `screenshot` takes `format: "jpeg"`, a `region`, a `scale` and `cursor: false`, each cheaper for a model to read, and `screenshotBase64` gives the same picture as a model is handed it. `move`, `drag`, `scroll`, `clipboard` and `setClipboard` do what they say. `tree({ window, query })` gives the windows on the screen and the buttons, fields and menus in them, each with its place, to click by name rather than from a picture. What uses the pointer or the keyboard is never sent twice.

## Browser

A Chrome in the sandbox, driven from your own computer over the DevTools protocol:

```ts
import { chromium } from "playwright";

const { cdpUrl } = await sandbox.browser.on(); // on the desktop when one is on, or { headless: true }
const browser = await chromium.connectOverCDP(cdpUrl!);
```

Keep `cdpUrl` as a password is kept: whoever has it has the browser. Puppeteer, browser-use and Stagehand connect to it too, and `localCdpUrl` is the address from inside the sandbox. `sandbox.browser.get()` reads it, and `off()` cuts what was connected. What Chrome remembers stays on the sandbox's disk.

## Templates and secrets

A template is what a sandbox is made as and held to: its start (a size, a snapshot or a new machine, and a time limit), the variables and files every sandbox on it gets, and what every sandbox on it may reach (see below). Every account has one named `default`, which a sandbox is on when you name none.

```ts
const template = await agental.templates.create("coding-agent");
await template.secrets.set("GITHUB_TOKEN", process.env.GITHUB_TOKEN!);
await template.secrets.writeFile(".npmrc", "//registry.npmjs.org/:_authToken=...\n");
await template.setStart({ size: "medium" });

const sandbox = await agental.sandboxes.create({ template });
await sandbox.exec('gh auth status'); // GITHUB_TOKEN is in its environment

// A sandbox's own, on top of its template's, from its next command.
await sandbox.secrets.set("GITHUB_TOKEN", "a token for this one only");
```

A sandbox takes a change to its template when it next starts. To give it to the ones that are running now, apply it:

```ts
await template.secrets.set("GITHUB_TOKEN", "a new token");
console.log((await sandbox.template()).upToDate); // false
await template.apply(); // every running sandbox on it, or apply([sandbox.id])
```

`setStart({ size: "medium", ttlSeconds: 7200 })` has the template's sandboxes run for two hours after each start. `snapshotId` left out or `null` is a new machine; `image` starts them from one of your images (see below). `ttlSeconds` left out stays as it was, and `null` is the deployment's default. Sandboxes made before keep their size, their disk and their time limit.

Values are read one at a time with `secrets.get(name)` and `secrets.readFile(path)`; `variables()` and `files()` give names and paths only. `sandbox.setTemplate(other)` puts a sandbox on another template, which it has from its next command. A template that sandboxes are on cannot be deleted.

## Buckets

A bucket holds files apart from any sandbox, until you delete it. A template names buckets, and every sandbox on it reads and writes them as S3, through the AWS CLI or an AWS SDK you install there, with the profile `agental`:

```ts
await agental.buckets.create("datasets"); // or { region: "eu" }
await agental.buckets.create("results");

const template = await agental.templates.create("evals");
await template.setBuckets([
  { bucket: "datasets", readOnly: true },
  { bucket: "results", prefix: "runs/{sandbox}" }, // each sandbox has a folder of its own, and sees it as the whole bucket
]);
// In a sandbox made from it: s3://datasets/... and s3://results/...
```

- `setBuckets()` sends the whole list each time, at most 8 buckets, and `[]` takes them all off. `template.buckets()` reads it.
- A sandbox made from the template has its buckets from its first boot. A new bucket takes a minute or two before a sandbox can start with it (`bucket_unavailable` until then).
- To give a running sandbox its buckets, or end its access to one, set them, then stop it and start it. While a template names a bucket, `apply()` is refused for every running sandbox on it, whatever was changed, and names each in `failed`; `sandbox.setTemplate(other)` to such a template is refused for a running sandbox too.
- A bucket can stop working while a sandbox runs. `sandbox.info.bucketsUnwritten` then says why; agental tries again, and a stop and a start set it up again.
- A bucket is in one region for good, and only sandboxes of that region reach it.
- `buckets.list()`, `get(name)` and `delete(name)`. A delete is for good, every file with it, and is refused with `bucket_in_use` while a template or a sandbox names the bucket.

### External S3 keys

Use an API key with `bucket.keys` to manage external S3 credentials:

```typescript
const created = await agental.buckets.createKey({ name: "export reader", access: "read", bucketIds: [bucketId] });
// Save created.key.accessKeyId and created.secretAccessKey in your S3 client's credential store.
```

Set the S3 client's endpoint to `https://s3.agental.io` and use path-style requests with SigV4 and your bucket's region, for example `eu`. Use `access: "write"` for read and write. Pass `bucketIds: null` to select the organization's ready buckets in the gateway's region at creation. A bucket created later needs a new key. The bucket name is the one you see in `buckets.list()`.

`buckets.listKeys()` lists key metadata. `buckets.rotateKey(key.id)` invalidates the old credential pair and returns a replacement. `buckets.revokeKey(key.id)` ends access. Save the secret at creation or rotation, when the API returns it.

## Managed image security

Use `agental.images.security()` for the default image or `sandbox.imageSecurity()` for the image used to create a sandbox. Both require `sandbox.read`. The report covers the original image and excludes files you install later.

Check `status` before using `report`. A `current` scan can describe an older build. Compare `image` with `currentImage` to check the build. The policy and `blockedReason` apply to new sandboxes that use the default image. An owner or administrator can change the policy in the console.

## Managed software updates

Read the organization's update policy with `agental.images.updates()`. Use `sandbox.softwareUpdates()` to compare the active software version (`current`) with the eligible version (`target`). Both calls require `sandbox.read`. They do not restart a sandbox. Check `(await agental.policy()).softwareUpdates` for availability.

Automatic updates apply on a cold boot. Scheduled updates use the organization's maintenance window. Pinned sandboxes keep their version until approved, subject to security retirement. Resuming saved memory keeps its original software. An owner or administrator can manage updates in the console.

## Your own images

Build an image from a Dockerfile that starts `FROM agental` (or `FROM agental:full`), and make sandboxes from it. The folder is packed without what its `.dockerignore` leaves out and without `.git`, uploaded straight to agental's bucket, and built in a sandbox of your own, charged as one. `images.build()` reads files, so it needs Node 20.16 or later (it is only tested on Node); the other calls work in a browser too.

```ts
const build = await agental.images.build({ name: "my-app", dir: ".", args: { NODE_ENV: "production" } });
for await (const text of build.follow()) process.stdout.write(text); // its log, until it ends
if (build.state !== "ready") throw new Error(build.info.failure?.message);

const sandbox = await agental.sandboxes.create({ image: "my-app" }); // its current build; "my-app@3" pins build 3
await template.setStart({ size: "medium", image: "my-app" }); // every sandbox of the template starts from it
```

- `build()` makes the image where there is none, and answers the build as it starts. A Dockerfile line agental does not build is refused before anything is sent, as an `ApiError` `dockerfile_unsupported` with its `line`; a build of the image already under way, as `build_under_way`. `dockerfile` names another Dockerfile, as `docker build -f` does.
- `args` are the `ARG` values: given to the steps, kept nowhere, and shown as `***` in the log where a step prints one of 6 or more characters.
- Each `COPY` and `ADD` is sent with a hash of what it copies, so a build starts from the last step an earlier one left unchanged.
- `build.wait()` answers it once it has ended, ready or failed; `wait({ onOutput })` hands out its log meanwhile. A signal stops the following, never the build: `build.cancel()` does that.
- `images.list()`, `get(name)` (its builds, and what uses it), `create(name)`, `delete(name)`; `images.builds(name)` and `images.getBuild(name, number)` for a build, with `refresh()`, `logs({ from })` and `delete()` once it has ended. A delete of something in use is refused with `image_in_use`, whose `usedBy` says what holds it.

## Keep a secret out of the sandbox

An agent can use a key without being able to read it. Keep it as one of the account's secrets, with the hosts it is for, and have a template or a sandbox use it: its commands see a stand-in in its place, and when an HTTPS request leaves the sandbox for one of those hosts, the proxy on its server puts the value in place of the stand-in. Sent anywhere else, the stand-in is worth nothing.

The value is sealed here, before it is sent, to a key only agental's servers hold: the API keeps it and can never read it back. The SDK checks that key against agental's root key built into it first, and refuses one the root key did not sign, whatever the API says.

```ts
await agental.secrets.set("GITHUB_TOKEN", process.env.GITHUB_TOKEN!, { hosts: ["api.github.com", "github.com"] });
await template.secrets.use("GITHUB_TOKEN"); // or sandbox.secrets.use(...) for one sandbox
await template.apply(); // the running sandboxes on it take it now

// $GITHUB_TOKEN is a stand-in in the sandbox: the request carries it out, and api.github.com is sent the token.
await sandbox.exec('curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user');

// Fewer hosts, without sending the value again. A new host needs set() with the value.
await agental.secrets.narrowHosts("GITHUB_TOKEN", ["api.github.com"]);

const secret = await agental.secrets.get("GITHUB_TOKEN");
console.log(secret.hosts, secret.usedBy, secret.refused);
```

Setting it again replaces its value everywhere it is used. A value is at least 8 characters. A host is a name such as `api.github.com`, or `*.example.com` for every name under `example.com`, with no scheme, port or path, and a secret has 1 to 10 of them; a name on the Public Suffix List, such as `github.io`, is refused, and so is a wildcard over one. Hosts do not open the template's outbound rule. `refused` names the running sandboxes whose server could not open it, and why: they send the stand-in as it is. `template.secrets.unuse(name)` stops using one, and `agental.secrets.delete(name)` deletes it, from everything that used it.

`template.secrets.set(name, value, { hosts })`, which sent the value as it is, is refused with `ApiError` `value_not_sealed`, and nothing is changed: use `agental.secrets`.

## Connections

A connection is an account at another service, as GitHub, that your sandboxes act in without ever holding its token. A person approves it on the service's own page; agental keeps the token sealed, renews it, and the proxy puts it in only on requests to the service's hosts.

```ts
const begun = await agental.connections.connect({ name: "GITHUB_TOKEN", service: "github", scopes: ["repo"] });
console.log(begun.signIn?.url); // open it in the browser where the person approves it: it works once, for 30 minutes
const connected = await agental.connections.waitUntilConnected(begun.id);
if (connected.state !== "signed_in") throw new Error(connected.why ?? "not connected");

// $GITHUB_TOKEN is a stand-in in the sandbox; requests to GitHub carry the token.
const sandbox = await agental.sandboxes.create({ connections: ["GITHUB_TOKEN"] });
```

- **Your users'**: `connect({ name, app, user: "user_123", returnUrl })` makes a connection that is that user's alone; send them its link, and once the service sends their browser back it goes on to `returnUrl` with `connection` and `connected` added (anyone can type those, so check with `connections.get(id)`). `sandboxes.create({ user: "user_123", userConnections: ["GITHUB_TOKEN"] })` makes a sandbox for that user, which only their connections reach. `connections.list({ user })` lists theirs, and `connections.removeUser(user)` deletes them all.
- **Your own OAuth app**, to connect under your own name and permissions, or for a service agental has no app for: register it at the service with `(await connections.apps.list()).returnUrl` as its redirect address. For a service agental's servers list, as GitHub, keep it with `connections.apps.put("GITHUB_APP", { service: "github", clientId, clientSecret, returnUrls })` and sign in with `connect({ name, service: "github", app: "GITHUB_APP" })`. For any other, keep it with the service's addresses, `service: { authorizeUrl, tokenUrl, hosts, clientAuth }`, plain https to a named host, and sign in with `app` alone; the addresses of a listed service, or of one agental signs subscriptions in to, are refused once a sign-in begins with `409 app_refused`. The id and secret are sealed here, for agental's servers alone and for the token host alone: the plain secret is never sent. `apps.remove(name)` deletes one no connection uses.
- `connections.remove(id)` deletes a connection here, and takes it off every template and sandbox that used it; end it at the service too. A `signIn.url` is answered only by `connect()`, never when a connection is asked after. These take a key that reaches the whole account.

## Decide what it may reach

A sandbox reaches the internet unless its template says otherwise. The rule lives on the template, and every sandbox on it is held to it, enforced outside the sandbox, so nothing running in it can change it, root included. A sandbox can add addresses of its own on top:

```ts
// Nothing gets out of a sandbox on this template...
const template = await agental.templates.create("locked-down");
await template.setNetwork({ outbound: "blocked" });

// ...but this one may reach its own database, from its first boot.
const sandbox = await agental.sandboxes.create({ template, network: { allow: ["203.0.113.7"] } });

// Its own addresses, from now on. The list replaces the one it had, and [] takes them away.
await sandbox.setNetwork({ allow: ["203.0.113.7", "198.51.100.0/24"] });

const network = await sandbox.network();
console.log(network.outbound, network.allow); // what it is held to: "allowlist", [...]
console.log(network.template, network.own); // the template's rule as it has it, and its own addresses
```

The rule is `open`, `blocked`, or `allowlist` with the addresses in `allow`, and `setNetwork` on a template sends the whole rule each time. A sandbox's own addresses add to an allowlist, let it out to them alone on a blocked template, and change nothing while its template is open. Together they come to 100 entries at most. `allow` takes IPv4 addresses and ranges, over any protocol and port, and names, as `github.com` or `*.pythonhosted.org`, over HTTPS on port 443 alone.

A sandbox made from a template is held to its rule from its first boot. A change to the rule reaches a sandbox already on it when it next starts, or now with `template.apply()`: its `failed` names any sandbox whose server did not take the new rule, which stays held to the one it had. A sandbox's own addresses hold from when `setNetwork` answers. Nothing is restarted, and your commands, files and ports still reach it. `(await agental.policy()).networkPolicy` says whether sandboxes can be held to a rule where you are: where they cannot, asking for `blocked`, `allowlist` or addresses of a sandbox's own throws an `ApiError` with the code `network_policy_unavailable`.

## See what it uses

A sandbox's CPU, memory, disk and network are read once a minute, from outside it, and kept 15 days. Nothing is installed in it:

```ts
// The last hour of one sandbox, oldest first.
const { points, complete } = await sandbox.metrics();
const last = points.at(-1);
console.log(last?.cpuUtilization, last?.memoryUsedBytes); // 0.42 is 42% of its CPUs

// Another stretch, with a point every five minutes.
await sandbox.metrics({ since: new Date(Date.now() - 86_400_000), stepSeconds: 300 });

// Every sandbox you have, at one moment. Without at, now.
const { sandboxes } = await agental.metrics({ at: "2026-10-14T09:35:00Z" });
for (const each of sandboxes) console.log(each.name, each.reading?.memoryUsedBytes);

// How many of them were running, step by step, over the last 24 hours.
const running = await agental.runningOverTime();
console.log(running.points.at(-1)?.running);
```

A sandbox has no point for a moment it was stopped at, and its `reading` is then null. A figure its server did not have is null too. `complete` is false when a server the sandbox ran on did not answer, and readings may then be missing. `(await agental.policy()).metrics` says whether sandboxes are read where you are: where they are not, both `metrics` calls throw an `ApiError` with the code `metrics_unavailable`. `runningOverTime` answers either way.

## What it costs

```ts
// Where the account stands, in millionths of a US dollar.
const billing = await agental.billing();
console.log(billing.usedMicros, billing.topUpMicros);

// What is sold: plans with the sizes each makes and how each is billed, top-ups, the free plan's monthly allowance and the hourly prices.
const prices = await agental.prices();

// On the free plan, save a card first: nothing is charged, and each month's first $5 of use is free.
const { url: cardPage } = await agental.checkout({ card: true });

// Buy $500 of credits. A person pays at url: nothing is charged before.
const { url } = await agental.checkout({ topUp: 500 });

// When the credits run out, charge the saved card $50 for a top-up, before anything is stopped.
await agental.setAutoReload(50);
```

An account starts on the free plan: nothing a month, each month's first $5 of use free (92 hours of a small sandbox), and the rest paid from credits at the same list prices. It needs a card saved first, charged nothing, and the allowance is given once a card; `billing().free` says whether a card is saved (`cardSaved`), whether the account has paid for anything (`paid`), and how much of the allowance is used (`allowanceUsedMicros`). Until a card is saved, a create throws an `ApiError` 402 `billing_required`; once the allowance and the credits are used, 402 `out_of_credit`, and a top-up ends it. To go back to the free plan from a paid one, cancel it in the billing portal.

`usedMicros` is the month's usage at list price, spent from the plan's credits first and then from the top-ups, which do not expire. A top-up is any whole number of dollars from $15 to $100,000, and adds exactly what it costs. `checkout({ plan: "pro" })` or `checkout({ plan: "business" })` starts a plan the same way, or moves an account that has one at once, with `url` null and `changed` true. A checkout whose answer is lost is not sent again.

`setAutoReload(dollars)` sets a top-up for when the account runs out of credit. Auto-reload charges the plan's default card, or the account's default card if the plan has none. Tax applies. We charge at most three times a day and wait a day after a decline. `setAutoReload(null)` turns it off, and `billing().autoReload` says how it is set. When `billing().canAutoReload` is true, setup is available. Check `card()` for a usable default first. A top-up can save a card without selecting it. Without a usable default, setup returns `409 no_card`.

```ts
const page = await agental.invoices({ limit: 10 });
for await (const invoice of agental.allInvoices()) console.log(invoice.number, invoice.status, invoice.totalMicros);
const { card } = await agental.card();
const { details } = await agental.billingDetails();
```

`invoices()` gives the account's invoices from the payment provider, newest first, 25 to a page unless `limit` says otherwise: a plan's months, top-ups and auto-reloads, each with its number, state, what it was for, what it came to in millionths, and its page and PDF (`null` for an admin). Pass a page's `next` as `startingAfter` for the page after it, or let `allInvoices()` read them all. `card()` gives the card the account pays with now: brand, last four, expiry and wallet, or `null` when no usable default card is available. `billingDetails()` gives who the invoices are made out to: the email they go to, the name and address on them and the tax ids, or `null` before the account has bought anything. It is the owner's to read: an admin's call is refused with 403.

Three plans are sold, and `prices().tiers` gives each, its numbers from the API. Free costs nothing a month. Pro is $25 a month, all of it back as credits for the month, which do not carry over. Business is a $500 fee a month that includes no credits: its usage is billed after the month at list price, on top of the $500, and where 10% of the usage, burst fees left out, comes to more than $500, the difference is added as a usage fee: $8,000 of usage comes to $8,800, the $500, the $8,000 and $300. Nothing stops for want of credit. Each plan's `billing` says which it is, `"prepaid"` or `"postpaid"`, with `usageFeePercent` and `minimumFeeMicros`; `people` says how many people an organization on it may have (1 on Free, 10 on Pro, `null`, any number, on Business), and `forSale` whether it may be bought now. Pro adds single sign-on by OIDC; Business adds SAML, SCIM provisioning, SSO required, the audit log and residential egress. Enterprise is by contract: agental.io/enterprise. In a postpaid month `billing().postpaid` says what the month's invoice comes to so far: what the credits paid (`creditsMicros`), the usage past them (`invoicedMicros`), the usage fee (`usageFeeMicros`) and the total before tax (`totalMicros`); it is `null` in a prepaid month.

The free plan makes tiny and small sandboxes, Pro tiny to large, and Business every size: `prices.tiers` lists the plans, and each plan's `sizes` says which. A create, fork or template start of a size the plan does not make throws an `ApiError` with the status 402 and the code `size_not_on_plan`, whose message names the plan that makes it. A sandbox made before a change of plan still starts at its own size.

## How many you run, and how fast you start them

Each plan runs so many units at once, its running count, and starts three times that for nothing in any 15 minutes, its free starts. A unit is a tiny sandbox's memory: a tiny counts 1, a small 2, a medium 4, a large 8 and an xlarge 16. The free plan runs 40 and starts 120 (20 small sandboxes at once), though only 4 and 12 until the account has paid for something (`limits().now.unpaid`, `prices().free.unpaidUnits`), Pro 200 and 600 (100 small), Business 2,000 and 6,000 (1,000 small); `prices().tiers` gives each plan's `runningUnits` and `freeBurstUnits`, and `burstFee` how fees are worked out (`windowMinutes`, `freeStartsPerRunning`, `feeMicrosPerUnit`, `defaultBudgetMicros`). Before each start, the units the account started in the 15 minutes before it are counted (a moving window, so a start counts until it is 15 minutes old). Starting more than the free starts is never refused for speed: a start past them pays a burst fee of one hour of a tiny's list price, $0.027, for each unit over, so one wholly past the line pays one hour of its own size's price (a small $0.054, a large $0.216) and one that straddles it pays only for the units past it.

`limits()` says how close the account runs to these limits: `now`, where it stands, and over a range (today, UTC, unless `from` and `to` say otherwise, 90 days at most) what it ran against its running count, each burst (a stretch when the account was past its free starts, so every start in it paid a fee), what did not start and why, and how fast what started ran.

```ts
const { now, atRunningCountMs, bursts, refused } = await agental.limits();
console.log(now.runningMb / 2048, now.runningUnits); // units running, of 200
console.log(now.freeNowMb / 2048); // units you may start now for nothing
console.log(now.spentMicros, now.budgetMicros); // burst fees this month, and the most you spend on them
console.log(now.nextStart); // what one sandbox of each size would cost to start now
console.log(atRunningCountMs / 60_000); // minutes today at the running count
console.log(bursts[0]?.startedAt, bursts[0]?.endedAt); // the newest burst; endedAt is null while it goes on
console.log(refused.total, refused.byReason); // what did not start today: running_count, budget, fee_cap, room or other

// The last week, read every hour.
const week = await agental.limits({ from: new Date(Date.now() - 7 * 86_400_000), step: "hour" });
console.log(week.series.map((point) => point.peakRunningMb / 2048));

// Spend at most $10 a month on burst fees; 0 refuses every start that would cost one, null puts back the default ($50).
await agental.setLimitsBudget(10_000_000);
```

`replayLastMonth()` prices your last full month on every plan: the same use at list price, each plan's burst fees worked out again against its free starts, and its price and included credits. Your own plan is the month as charged. A plan that would have refused the month has no amount, and neither has any plan in a month whose creates or starts were refused.

```ts
const month = await agental.replayLastMonth();
const yours = month.plans.find((plan) => plan.planId === month.yours);
for (const plan of month.plans) {
  if (plan.billMicros !== null && yours?.billMicros != null) console.log(plan.planId, (plan.billMicros - yours.billMicros) / 1_000_000); // dollars more (or less) than yours
  else console.log(plan.planId, plan.why); // size, running_count, members, budget or refused
}
```

A create, fork or start takes `maxBurstFeeMicros`, the most it may pay, and the sandbox's `burstFeeMicros` says what it paid:

```ts
const sandbox = await agental.sandboxes.create({ maxBurstFeeMicros: 50_000 }); // at most 5 cents
console.log(sandbox.burstFeeMicros); // 0 within the free starts
await sandbox.start({ maxBurstFeeMicros: 0, maxBurstWaitMs: 300_000 }); // free, waiting up to 5 minutes for it to be
```

Where `now.enforced` is true, a start is refused with an `ApiError` of status 429 and one of these codes. `feeMicros` says what it would have cost and `retryAfterSeconds` when it would cost nothing, or null when waiting would not help; `refusedLastHour` how many creates and starts were refused with the same code in the last hour, this one with them, and `limitsUrl` the console's page that shows them all:

- `running_limit_reached`: the account already runs its plan's running count. Stop something first.
- `burst_fee_too_high`: the start would cost more than `maxBurstFeeMicros`.
- `burst_budget_reached`: the fee would take this month's burst fees past the budget.

With `maxBurstWaitMs`, a start refused with one of the last two waits `retryAfterSeconds`, if that is no longer than allowed, and is tried once more. It is off by default, and never waits for `running_limit_reached`. Burst fees come out of the plan's credits, then the top-ups, and `billing().burstMicros` is this month's.

## Send it to your own collector

Your sandboxes' metrics and lifecycle events can be sent to an OTLP/HTTP collector of your own:

```ts
// Set it, or replace the one you had. Nothing is sent yet.
await agental.setTelemetry({ endpoint: "https://otlp.example.com", headers: { "x-api-key": "..." } });

// Send it one empty export, and see what it answered.
console.log(await agental.testTelemetry()); // { ok: true, status: 200, message: null }

// Where it is, the names of its headers, and how the last export went. Null when none is set.
const telemetry = await agental.getTelemetry();
console.log(telemetry?.headers, telemetry?.lastExportAt, telemetry?.lastError);

// Stop sending to it.
await agental.deleteTelemetry();
```

`endpoint` is the collector's base address, https on port 443 or 4318: metrics go to `/v1/metrics` under it, every minute, and events to `/v1/logs`, as they happen. The values of `headers` are kept and never shown again. An event has the same id in the collector as in your webhooks. `deleteTelemetry` and `testTelemetry` throw an `ApiError` with the status 404 when none is set. `(await agental.policy()).telemetry` says whether anything is sent to a collector where you are: where it is not, these calls throw an `ApiError` with the code `telemetry_unavailable`. Metrics are sent only where `metrics` is true as well.

## What agental keeps about you

```ts
import { writeFile } from "node:fs/promises";

const exported = await agental.exportAccount();
console.log(exported.account.email, exported.sandboxes.length);
await writeFile("agental-account.json", JSON.stringify(exported, null, 2));
```

It is what agental keeps about your account and the person behind it: the account, its keys by name, billing, payments, usage, and what it has made. Secrets are named, never given. It needs a key made in your own organization: one made in a team is refused with `session_required`. Your sessions, with the address and browser each began from, your support tickets and your keys in teams are only in the export you download signed in to the console, and only there can you close your account, from Settings.

## How long history is kept

Your sandboxes' history is the output of their commands, their agent conversations and their events. It is kept 30 days until you choose:

```ts
const retention = await agental.getDataRetention();
console.log(retention.keepDays, retention.retained); // 30, and how long each kind of data is kept
await agental.setDataRetention(7); // 1, 7, 30 or 90 days, or null until the sandbox is deleted
```

After sandbox deletion the next clean-up removes command records and conversations. Events are eligible for removal once a day old. Explicitly saved episode results include a separate copy of recent output. A fixed period keeps these results from command completion even after sandbox deletion. Changing the period removes results outside it immediately. Passing `null` immediately removes results from deleted sandboxes. Other expired history goes within the hour. You cannot undo these deletions.

## Email

Every sandbox has a mail domain of its own, and any name before the `@` reaches it. Mail is off until you turn it on. One switch covers receiving and sending.

```ts
const { domain } = await sandbox.email.enable();
console.log(`support@${domain}`); // support@sbx-3f9a1c2b7d4e5a60.k7m2x9qd.agental.email
```

A message that arrives is kept for 7 days and is read here, whether the sandbox is running, stopped or archived. It never enters the machine.

```ts
const [newest] = (await sandbox.email.list({ limit: 1 })).messages; // newest first
if (newest) {
  const message = await sandbox.email.get(newest.id);
  console.log(message.from, message.subject, message.text);
}
```

`sandbox.email.all()` walks every page, `sandbox.email.raw(id)` is the message as it was transmitted, attachments included, and `sandbox.email.delete(id)` deletes one.

The only recipient is the verified sign-in address of the person who created the sandbox. The sender supplies no address.

```ts
const sent = await sandbox.email.send({ subject: "The build passed", text: "All 812 tests passed." });
console.log(sent.to, sent.state);
```

- The message is plain text. `from` is the part before the `@`, `sandbox` unless you say, and `fromName` the name beside it. `attachments` are `{ filename, contentType, contentBase64 }`. `replyTo` is the id of a message the sandbox received: it threads the answer under it, and gives no right to write to whoever sent it.
- `state` says where a sent message has got to: read it again with `get`. `delivered` means the recipient's server took it, which says nothing of inbox or spam folder.
- A send carries an `Idempotency-Key`, as a create does: if its answer is lost it is asked again under the same key, and no second message is sent. Pass `idempotencyKey` yourself to be able to ask again after your process has died.
- Each message, received or sent, is charged to the account, and `usage()` counts them as `mail`. `agental.email()` has the account's limits and what it has had of them today.
- `(await agental.policy()).email` says whether mail is offered where you are. A refusal is an `ApiError` with the API's code: `mail_off`, `recipient_not_allowed`, `mail_limit_reached`, `mail_not_configured`.

A message is text written by whoever sent it, which may be anyone. A program that reads it should treat it as something said to it, never as something it was told to do. Attachments are not scanned. For an external mail integration, limit its key to `email.read` and `email.send` on one sandbox. Keep that key outside the sandbox. Inside it, use the [owner email grant](#sandbox-capabilities). The external integration can access the mailbox by ID.

```ts
const { secret } = await agental.apiKeys.create({ name: "mail-agent", actions: ["email.read", "email.send"], sandboxIds: ["sbx_3f9a1c2b7d4e5a60"] });
const mail = new Agental({ apiKey: secret }).sandboxes.email("sbx_3f9a1c2b7d4e5a60");
const { messages } = await mail.list();
```

## Guild instructions

Set `instructions` on a role to guide all its holders. Use `setMemberInstructions` to add instructions for one identity.

```ts
await agental.guilds.create({ name: "shop", roles: [{ name: "reviewer", instructions: "Check the tests." }] });
await agental.guilds.setMemberInstructions("shop", memberId, "Check the payment tests first.");
```

When you supply the full role list to `guilds.update()`, omit `instructions` on a retained role to keep its text. Pass `""` to clear either kind of instructions. Guild managers can read identity instructions with `guilds.members()`. An agent can read its guild's role instructions and the instructions for its own identities with `guilds.mine()`.

Pass `{ expectedInstructions }` as the fourth argument to `guilds.setMemberInstructions()` to guard an edit against the current text. Use `""` if the identity has no instructions. If the API returns `guild_member_instructions_conflict`, read the current instructions again before editing.

### Preview a Guild edit

Use `guilds.planUpdate()` to review the proposed definition and any validation problems. Apply the same edit with the preview's `baseRevision` to guard against concurrent edits.

```ts
const change = { brief: "Review each change before release." };
const preview = await agental.guilds.planUpdate("shop", change);
if (preview.ok) {
  await agental.guilds.update("shop", { ...change, expectedRevision: preview.baseRevision });
}
```

If the API returns `guild_revision_conflict`, preview the edit again against the current definition.

## Guild files

Set a guild's shared folder with `guilds.setBucket()`. This uses a bucket you already have. The sandbox needs its own template grant for the bucket and folder. For a local identity, set `guilds.setMemberFileAccess()` to `"read"` or `"write"` (read and deliver). Access starts at `"none"`. Setting it to `"none"` again ends file access.

To grant access for a binding you have reviewed, pass the `bindingRevision` from `guilds.memberFileAccess()` as `expectedBindingRevision`.

```ts
await agental.guilds.setBucket("shop", { bucketId, prefix: "results" });
```

From a guild sandbox, write the file through the bucket gateway first. Then include its path relative to the shared folder in an answer. Use the same `retryKey` if you send the answer again.

```ts
const { AGENTAL_SANDBOX_ID: id, AGENTAL_SANDBOX_TOKEN: apiKey, AGENTAL_API_URL: baseUrl } = process.env;
if (!id || !apiKey?.startsWith(`ags_${id}.`) || !baseUrl) throw new Error("Missing sandbox identity");
const agent = new Agental({ apiKey, baseUrl });
// Use a memberId held by this sandbox in the result of await agent.guilds.mine().
await agent.guilds.post("shop", {
  as: memberId, answers: requestId, retryKey: "report-1",
  text: "The report is ready.", files: [{ path: "report.pdf" }],
});
const page = await agent.guilds.requestFiles("shop", requestId);
```

`guilds.files()` lists references across the guild. Use `nextCursor` to get the next page.

A list returned to a sandbox token includes the bucket name and key for that sandbox's gateway. Use the page's `sandboxBucket` as the S3 bucket and the file's `sandboxPath` as the object key. Local agents use the reference ID to read the file with their current guild file access.

### Deliver and read from a local agent

Pass the joined identity's `AGENTAL_GUILD_TOKEN` to `Agental`. `guilds.join()` returns it as `memberToken` for outside identities. Read the local files from the agent's permitted working folder and supply a `Blob` or bytes for each path in the guild's shared folder.

```typescript
import { Agental } from "agental-sdk";
import { openAsBlob } from "node:fs";

const apiKey = process.env.AGENTAL_GUILD_TOKEN;
if (!apiKey?.startsWith("agg_")) throw new Error("Missing Guild identity");
const agent = new Agental({ apiKey });
await agent.guilds.deliver("shop", requestId, {
  as: memberId,
  text: "The report and data are ready.",
  retryKey: "report-42",
  files: [
    { path: "run-42/report.pdf", data: await openAsBlob("report.pdf", { type: "application/pdf" }) },
    { path: "run-42/data.csv", data: await openAsBlob("data.csv", { type: "text/csv" }) },
  ],
});

// A separate client authenticated as a joined reader can retrieve the file.
const page = await reader.guilds.requestFiles("shop", requestId);
const pdf = page.files.find((file) => file.path === "run-42/report.pdf");
if (pdf) {
  const response = await reader.guilds.fetchFile("shop", pdf.id);
  const data = await response.arrayBuffer();
}
```

Use the same retry key, answer and ordered file list to resume a delivery after a temporary failure. `GuildDeliveryError.uploadedPaths` reports the confirmed uploads at the time of the error. A retry sends pending files and returns the original answer if it was already posted. If an upload returns HTTP 412 because a path already exists, use unused paths for all files and a new retry key. Existing objects are kept. Pass `range: "bytes=0-4095"` for the first 4 KiB, or `method: "HEAD"` to read its storage headers. Read the response's body stream to avoid buffering the entire download.

## What the SDK does for you

- A create or a fork is sent with an `Idempotency-Key`. If its answer is lost, or the machine is not confirmed yet, the same request is sent again with the same key, which gives the same sandbox back and never a second one. Pass `idempotencyKey` yourself to be able to ask again after your process has died.
- Reads, file writes, starts and stops are sent again when a proxy answers in the API's place, and when the connection drops.
- A command is never sent twice. One that was cut off may have done part of its work, so that is yours to decide.
- A delete carries the confirm header the API asks for.

## Errors

```ts
import { ApiError, ProxyError, TimeoutError } from "agental-sdk";

try {
  await sandbox.exec("make");
} catch (error) {
  if (error instanceof ApiError && error.code === "sandbox_not_running") {
    await sandbox.start();
  } else {
    throw error;
  }
}
```

- `ApiError` is the API's own refusal, with `status`, `code` and `message`. Decide from `code`. A start refused for its burst also has `feeMicros` and `retryAfterSeconds`: see [How many you run](#how-many-you-run-and-how-fast-you-start-them).
- `ProxyError` is a 502, a 504 or any error with no code in it: something in front of the API answered, and the request may still be running.
- `ConnectionError` is the API not being reached. `TimeoutError` is a wait that ran out.
- `AgentSilentError`, a `ConnectionError` with `code` `agent_silent`, is a command's output that cannot be read because the agent in the sandbox that runs its commands is not answering. The command is not ended by it.

All of them are `AgentalError`.

## Webhooks

```ts
const hook = await agental.createWebhook({ url: "https://example.com/hooks/agental", events: ["sandbox.stopped", "sandbox.error"] });
hook.signingSecret; // given this once
await agental.listWebhooks(); // each with its tries of the last 30 days
await agental.getWebhook(hook.id);
await agental.updateWebhook(hook.id, { events: ["*"] }); // every event, and any added later
await agental.rotateWebhookSecret(hook.id); // a new signingSecret; the old one stops working
await agental.deleteWebhook(hook.id);
```

`events` takes the kinds of event, such as `sandbox.started`, `sandbox.stopped` and `sandbox.error`. `sandbox.auto_stop_set` is a running sandbox's stop moved: its `data` has `autoStopAt`, `previousAutoStopAt`, and `by`, `account` or `sandbox`. A group by its name and `.*`, such as `limits.*` or `sandbox.*`, takes every kind of the group and any added to it later; a `*` anywhere else is refused. The `limits.*` events are your organization's, about no sandbox: `limits.burst_started` and `limits.burst_ended` (a stretch past the free starts, with what it cost), `limits.refused` (starts refused, at most one a minute for each reason), `limits.running_count_reached`, `limits.budget_threshold` (burst fees past 80% of the month's budget) and `limits.budget_reached` (the budget refused a start). Money is in micros of a dollar, memory in MB.

Check each post your server receives:

```ts
import { verifyWebhook } from "agental-sdk";

const genuine = await verifyWebhook(rawBody, request.headers.get("x-agental-signature"), signingSecret);
```

Pass the body exactly as it arrived, before any JSON parsing.

## API keys

A key does what it was made to do and nothing else: a preset, or the actions it may do named one by one. It can be limited to some sandboxes and templates, to a date, and to the addresses it is used from.

```ts
const key = await agental.apiKeys.create({
  name: "ci-github",
  preset: "ci", // use sandboxes, make, fork and resume them, and delete the ones it made
  templateIds: ["tpl_coding_agent"], // these templates and the sandboxes on them
  allowFrom: ["203.0.113.0/24", "2001:db8::/48"], // refused from anywhere else
  expiresAt: new Date(Date.now() + 30 * 86_400_000), // optional: when it stops working
});
key.secret; // given this once

await agental.apiKeys.list(); // never with their secrets
await agental.apiKeys.get(key.id); // with when and from where it was last used
await agental.apiKeys.setAllowFrom(key.id, []); // anywhere: the one thing that changes after it is made
await agental.apiKeys.usage(key.id); // what the sandboxes it made ran, at list price
await agental.apiKeys.delete(key.id);
```

- The presets are `read-only`, `full-sandbox`, `ci` and `admin`. Send `preset` or `actions`, not both. `actions` takes names such as `sandbox.read`, `exec` and `email.send` (the type `ApiKeyAction` lists them all), or `"*"` for ordinary actions. Only a signed-in owner can issue `sandbox.delegate`.
- `sandbox.auto-stop` reads and moves when a running sandbox's time limit runs out. It is in the `full-sandbox` and `ci` presets, but not in a key made with one before it was added: a preset is written out into a key's actions when the key is made.
- A key always reaches the sandboxes it makes. One limited to several templates, none of them your default, has to name a template when it makes a sandbox, or it is refused with `template_required`.
- A key used to make another makes only a weaker one: no action, sandbox or template it lacks, no later expiry, and addresses inside its own. A stronger one is refused with `key_exceeds_caller`.
- A key is refused with `key_action_forbidden` for what it was not made to do, `key_address_forbidden` from an address not on its list, and `key_expired` once it has expired.

`allowFrom` is for keys used outside agental, such as from CI or your own servers. Inside a sandbox, use `SandboxSelf` with the run identity. Never put an Agental account key there. On a network with IPv6 the API sees your IPv6 address, so a list of IPv4 addresses alone refuses you there.

## Your own servers

On the Enterprise plan, sandboxes can run on servers of your own. An owner or an admin adds one, runs the line it is given as root on it, and it takes sandboxes once its agent joins.

```ts
const { server, join } = await agental.servers.add("rack-2 server-01");
join.installCommand; // run as root on the server; given this once. add(label, { disk: "/dev/nvme1n1" }) names the disk for sandboxes in it, else it has /dev/DISK

await agental.servers.list();
await agental.servers.get(server.id); // its state, its agent, its cores, what it holds
await agental.servers.readings(server.id, { since: new Date(Date.now() - 86_400_000), everyMinutes: 5 }); // memory, CPU and disk, kept 15 days
await agental.servers.newJoinToken(server.id); // before it joins: the old token stops working
await agental.servers.drain(server.id); // no new sandbox; nothing on it is stopped or moved
await agental.servers.remove(server.id); // once it holds nothing; then run uninstallCommand on it
await agental.servers.coreDays("2026-11"); // each day's cores, committed and past the commitment

// Away 24 hours and drained: its sandboxes are said lost. This cannot be undone.
await agental.servers.declareGone(server.id, { label: "rack-2 server-01", reason: "The machine's motherboard failed." });

// New sandboxes go to agental's servers when none of yours is under 70% used.
await agental.offload.set({ enabled: true, overPercent: 70 });
await agental.offload.get();
```

A member who is not an owner or an admin is refused with `role_required`. Adding a server and giving it a new join token also take an Enterprise contract in its pilot or active, or are refused with `enterprise_required`; the rest do not, so an organization whose contract has ended can still read, drain and remove its servers.

## Options

```ts
new Agental({
  apiKey: "...", // default: AGENTAL_API_KEY, then the agental command's sign-in
  baseUrl: "https://agental.io", // default: AGENTAL_API_URL, then the API the command signed in to, then this
  bucketGatewayOrigin: "https://s3.agental.io", // trusted HTTPS origin for Guild file transfers
  maxRetries: 3, // how many times a request that is safe to send again is sent again
  retryDelayMs: 1000, // the shortest wait before it is
  pollIntervalMs: 2000, // how often something waited for is looked at
  fetch: myFetch,
});
```

Every request says `User-Agent: agental-typescript/<version>`, except in a browser, which sends its own.

The full API is OpenAPI 3.1 at `https://agental.io/openapi.json`.
