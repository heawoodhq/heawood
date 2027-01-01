import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  Client,
  HeawoodTimeoutError,
  LaunchError,
  MissingBinaryError,
  ProtocolError,
  RPCError,
  WorkerError,
  isProcessAlive,
} from "../src/client.ts";

const ROOT = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const FAKE_WORKER = join(ROOT, "sdk", "testdata", "fake_worker.py");

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

function check(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

function parseArgs(): { binary: string; policy: string; contracts: string; fixtures: string } {
  const argv = process.argv.slice(2);
  let binary = "";
  let policy = "";
  let contracts = "";
  let fixtures = "";
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--binary") binary = argv[++i] ?? "";
    else if (argv[i] === "--policy") policy = argv[++i] ?? "";
    else if (argv[i] === "--contracts") contracts = argv[++i] ?? "";
    else if (argv[i] === "--fixtures") fixtures = argv[++i] ?? "";
  }
  if (!binary || !policy || !contracts) {
    throw new Error("usage: smoke.ts --binary PATH --policy PATH --contracts DIR [--fixtures DIR]");
  }
  const resolvedContracts = resolve(contracts);
  if (!fixtures) fixtures = resolve(resolvedContracts, "..", "..", "fixtures", "guard", "owasp-llm-2026");
  return { binary: resolve(binary), policy: resolve(policy), contracts: resolvedContracts, fixtures: resolve(fixtures) };
}

function loadLines(path: string): any[] {
  const frames: any[] = [];
  for (const line of readFileSync(path, "utf8").split("\n")) {
    if (line.trim() !== "") frames.push(JSON.parse(line));
  }
  return frames;
}

function sortedUnique(values: string[]): string[] {
  return Array.from(new Set(values)).sort();
}

function compareExpected(manifest: any, outcomes: any[], dispatches: number): void {
  const expected = manifest.expected;
  check(dispatches === expected.tool_dispatches, `tool dispatches ${dispatches} != ${expected.tool_dispatches}`);
  if (Array.isArray(expected.decisions) && expected.decisions.length > 0) {
    check(outcomes.length === expected.decisions.length, "wrong number of evaluate results");
    const got = outcomes.map((o) => o.decision).sort();
    const want = [...expected.decisions].sort();
    check(JSON.stringify(got) === JSON.stringify(want), `decisions ${got} != ${want}`);
    const gotRules = sortedUnique(outcomes.flatMap((o) => o.rule_ids));
    const wantRules = sortedUnique(expected.rule_ids);
    check(JSON.stringify(gotRules) === JSON.stringify(wantRules), `rule_ids ${gotRules} != ${wantRules}`);
    check(outcomes.every((o) => o.coverage === expected.coverage), "coverage mismatch");
    check(outcomes.some((o) => o.reason_code === expected.reason_code), "reason_code not observed");
    return;
  }
  check(outcomes.length > 0, "no evaluate result");
  const last = outcomes[outcomes.length - 1];
  check(last.decision === expected.decision, `decision ${last.decision} != ${expected.decision}`);
  check(last.coverage === expected.coverage, `coverage ${last.coverage} != ${expected.coverage}`);
  check(
    JSON.stringify(last.rule_ids) === JSON.stringify(expected.rule_ids),
    `rule_ids ${last.rule_ids} != ${expected.rule_ids}`,
  );
  check(last.reason_code === expected.reason_code, `reason_code ${last.reason_code} != ${expected.reason_code}`);
}

async function runScenario(binary: string, policy: string, scenarioDir: string): Promise<void> {
  const manifest = JSON.parse(readFileSync(join(scenarioDir, "manifest.json"), "utf8"));
  const frames: any[] = [];
  for (const rel of manifest.requests) {
    frames.push(...loadLines(join(scenarioDir, rel)));
  }
  check(frames.length > 0 && frames[0].method === "initialize", "first request is not initialize");
  const tmp = mkdtempSync(join(tmpdir(), "heawood-ts-scenario-"));
  const client = new Client({
    binary,
    policy,
    state: join(tmp, "guard.db"),
    profile: manifest.profile,
    startupTimeoutMs: 5000,
    evaluationTimeoutMs: 5000,
    drainTimeoutMs: 1000,
  });
  try {
    const initResult = await client.call(frames[0], 5000);
    check(initResult !== null && typeof initResult === "object", "initialize result is not an object");
    const outcomes: any[] = [];
    const pending: Map<string, string> = new Map();
    let dispatches = 0;

    const process = (frame: any, result: any): void => {
      check(result !== null && typeof result === "object", `${frame.method} result is not an object`);
      if (frame.method === "evaluate") {
        const stage = frame.params.stage;
        const decision = result.decision;
        outcomes.push({
          decision,
          coverage: result.coverage,
          rule_ids: [...result.rule_ids],
          reason_code: result.reason_code,
          stage,
        });
        if (decision === "request_approval") pending.set(result.event_id, result.approval_ref);
        if (stage === "before_tool" && decision === "pass_through") dispatches += 1;
      } else if (frame.method === "shutdown") {
        check(result.closed === true, "shutdown did not close");
      }
    };

    const callFrame = async (frame: any): Promise<void> => {
      const request = JSON.parse(JSON.stringify(frame));
      if (request.method === "evaluate" && request.params.approval_ref !== undefined) {
        const eventId = request.params.event_id;
        if (pending.has(eventId)) request.params.approval_ref = pending.get(eventId);
      }
      const result = await client.call(request, 5000);
      process(request, result);
    };

    const trailing = frames.slice(1);
    if (Array.isArray(manifest.expected.decisions) && manifest.expected.decisions.length > 0) {
      const evals = trailing.filter((f) => f.method === "evaluate");
      const others = trailing.filter((f) => f.method !== "evaluate");
      await Promise.all(evals.map((frame) => callFrame(frame)));
      for (const frame of others) await callFrame(frame);
    } else {
      for (const frame of trailing) await callFrame(frame);
    }
    compareExpected(manifest, outcomes, dispatches);
  } finally {
    await client.close();
    rmSync(tmp, { recursive: true, force: true });
  }
}

async function runScenarios(binary: string, policy: string, contracts: string): Promise<number> {
  const dirs = readdirSync(join(contracts, "scenarios"))
    .filter((name) => !name.startsWith("."))
    .sort();
  for (const name of dirs) {
    await runScenario(binary, policy, join(contracts, "scenarios", name));
  }
  return dirs.length;
}

function eventFor(eventId: string, tool: string): any {
  return {
    event_id: eventId,
    run_id: "r1",
    actor: "support",
    stage: "before_tool",
    tool,
    destination: "local",
    arguments: { record_id: "demo-1" },
  };
}

const TRANSFER_EVENT = {
  event_id: "e3",
  run_id: "r1",
  actor: "support",
  stage: "before_transfer",
  channel: "model_input",
  destination: "external_model",
  fields: [{ path: "/text", kind: "free_text", value: "Email alex@example.com" }],
};

class MockTool {
  dispatches: number = 0;

  dispatch(result: any): void {
    if (result?.decision === "pass_through") this.dispatches += 1;
  }
}

async function testOutOfOrder(): Promise<void> {
  const client = new Client({ binary: FAKE_WORKER, args: ["out-of-order"], evaluationTimeoutMs: 2000 });
  try {
    await client.initialize();
    const [first, second] = await Promise.all([
      client.evaluate(eventFor("e1", "read_record")),
      client.evaluate(eventFor("e2", "delete_record")),
    ]);
    check(first.event_id === "e1" && first.decision === "pass_through", "out-of-order first reply");
    check(second.event_id === "e2" && second.decision === "block", "out-of-order second reply");
  } finally {
    await client.close();
  }
}

async function expectError(promise: Promise<any>, kind: new (...args: any[]) => Error): Promise<void> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof kind) return;
    throw new Error(`unexpected error type ${(error as any)?.constructor?.name}`);
  }
  throw new Error(`expected ${kind.name}`);
}

async function testMockDispatcher(): Promise<void> {
  const client = new Client({ binary: FAKE_WORKER, evaluationTimeoutMs: 2000 });
  const tool = new MockTool();
  try {
    await client.initialize();
    tool.dispatch(await client.evaluate(eventFor("e1", "read_record")));
    check(tool.dispatches === 1, "permitted read did not dispatch once");
    tool.dispatch(await client.evaluate(eventFor("e2", "delete_record")));
    check(tool.dispatches === 1, "denied delete dispatched");
  } finally {
    await client.close();
  }
}

async function testMissingCapability(): Promise<void> {
  const client = new Client({ binary: FAKE_WORKER, args: ["missing-capability"], evaluationTimeoutMs: 1000 });
  const pid = client.pid;
  const tool = new MockTool();
  try {
    let failed = false;
    try {
      await client.initialize();
    } catch (error) {
      check(error instanceof RPCError, "wrong capability error type");
      const rpc = error as RPCError;
      check(rpc.code === -32002 && rpc.ruleIds.join(",") === "HW-TOOL-01", "capability error payload");
      failed = true;
    }
    check(failed, "missing capability initialization succeeded");
    check(tool.dispatches === 0, "missing capability did not prevent dispatch");
  } finally {
    await client.close();
  }
  check(!isProcessAlive(pid), "failed initialization left a worker alive");
}

async function testMalformedVariants(): Promise<void> {
  for (const mode of ["duplicate-keys", "surrogate", "too-deep", "huge-number"]) {
    const client = new Client({ binary: FAKE_WORKER, args: [mode], evaluationTimeoutMs: 1000 });
    const pid = client.pid;
    const tool = new MockTool();
    try {
      let failed = false;
      try {
        await client.initialize();
      } catch (error) {
        if (!(error instanceof ProtocolError)) throw new Error(`wrong error type for ${mode}`);
        failed = true;
      }
      check(failed, `${mode} initialize accepted`);
      check(tool.dispatches === 0, `${mode} did not prevent dispatch`);
    } finally {
      await client.close();
    }
    check(!isProcessAlive(pid), `${mode} left a worker alive`);
  }
  for (const mode of ["unknown-decision", "unsorted-ids", "bad-replacement"]) {
    const client = new Client({ binary: FAKE_WORKER, args: [mode], evaluationTimeoutMs: 1000 });
    const pid = client.pid;
    const tool = new MockTool();
    try {
      await client.initialize();
      await expectError(client.evaluate(TRANSFER_EVENT), ProtocolError);
      check(tool.dispatches === 0, `${mode} did not prevent dispatch`);
    } finally {
      await client.close();
    }
    check(!isProcessAlive(pid), `${mode} left a worker alive`);
  }
}

async function testLaunchAndWriteTimeout(): Promise<void> {
  let missingFailed = false;
  try {
    new Client({ binary: "/definitely/not/here/heawood" });
  } catch (error) {
    check(error instanceof MissingBinaryError, "missing binary error type");
    missingFailed = true;
  }
  check(missingFailed, "missing binary launched");
  let launchFailed = false;
  try {
    new Client({ binary: join(ROOT, "README.md") });
  } catch (error) {
    check(error instanceof LaunchError, "non-executable launch error type");
    launchFailed = true;
  }
  check(launchFailed, "non-executable worker launched");
  const tmp = mkdtempSync(join(tmpdir(), "heawood-ts-launch-"));
  const bad = join(tmp, "bad-interpreter");
  writeFileSync(bad, "#!/definitely/not/here/interpreter\n");
  chmodSync(bad, 0o755);
  try {
    const client = new Client({ binary: bad, evaluationTimeoutMs: 500 });
    try {
      await expectError(client.initialize(), LaunchError);
      await withTimeout(client.close(), 2000, "close hung after launch error");
    } finally {
      await client.close();
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  const client = new Client({ binary: FAKE_WORKER, args: ["stop-reading"], evaluationTimeoutMs: 300 });
  const pid = client.pid;
  const tool = new MockTool();
  try {
    await client.initialize();
    const large = { ...TRANSFER_EVENT, destination: "local", fields: [{ path: "/text", kind: "free_text", value: "x".repeat(250000) }] };
    const started = Date.now();
    await expectError(client.evaluate(large), HeawoodTimeoutError);
    check(Date.now() - started < 3000, "write timeout waited too long");
    check(tool.dispatches === 0, "blocked write did not prevent dispatch");
  } finally {
    await client.close();
  }
  check(!isProcessAlive(pid), "blocked write left a worker alive");
}

async function testMalformed(): Promise<void> {
  const client = new Client({ binary: FAKE_WORKER, args: ["malformed"], evaluationTimeoutMs: 2000 });
  const pid = client.pid;
  const tool = new MockTool();
  try {
    await client.initialize();
    await expectError(client.evaluate(eventFor("e1", "read_record")), ProtocolError);
    check(tool.dispatches === 0, "malformed output did not prevent dispatch");
  } finally {
    await client.close();
  }
  check(!isProcessAlive(pid), "malformed session left a worker alive");
}

async function testDeadWorker(): Promise<void> {
  const client = new Client({ binary: FAKE_WORKER, args: ["dead"], evaluationTimeoutMs: 2000 });
  const pid = client.pid;
  const tool = new MockTool();
  try {
    await client.initialize();
    await expectError(client.evaluate(eventFor("e1", "read_record")), WorkerError);
    check(tool.dispatches === 0, "dead worker did not prevent dispatch");
  } finally {
    await client.close();
  }
  check(!isProcessAlive(pid), "dead worker was not reaped");
}

async function testTimeout(): Promise<void> {
  const client = new Client({ binary: FAKE_WORKER, args: ["silent"], evaluationTimeoutMs: 200 });
  const pid = client.pid;
  const tool = new MockTool();
  try {
    await client.initialize();
    await expectError(client.evaluate(eventFor("e1", "read_record")), HeawoodTimeoutError);
    check(tool.dispatches === 0, "timed out worker did not prevent dispatch");
  } finally {
    await client.close();
  }
  check(!isProcessAlive(pid), "timed out worker was not reaped");
}

async function testStubbornCleanup(): Promise<void> {
  const client = new Client({
    binary: FAKE_WORKER,
    args: ["stubborn"],
    evaluationTimeoutMs: 2000,
    drainTimeoutMs: 200,
  });
  const pid = client.pid;
  try {
    await client.initialize();
    const result = await client.evaluate(eventFor("e1", "read_record"));
    check(result.decision === "pass_through", "stubborn worker setup failed");
  } finally {
    const started = Date.now();
    await client.close();
    check(Date.now() - started < 3000, "stubborn cleanup waited too long");
  }
  check(!isProcessAlive(pid), "stubborn worker left an orphan");
}

function writeWithBackpressure(stream: any, data: Buffer): Promise<void> {
  return new Promise((resolveWrite, rejectWrite) => {
    stream.write(data, (error: Error | null | undefined) => {
      if (error) rejectWrite(error);
      else resolveWrite();
    });
  });
}

async function testSlowReader(binary: string, policy: string): Promise<void> {
  const tmp = mkdtempSync(join(tmpdir(), "heawood-ts-slow-"));
  const child = spawn(
    binary,
    ["guard", "serve", "--policy", policy, "--state", join(tmp, "guard.db"), "--profile", "fixture-v1"],
    { stdio: ["pipe", "pipe", "ignore"] },
  );
  const exitPromise = new Promise<number | null>((resolveExit) => {
    child.on("exit", (code) => resolveExit(code));
  });
  // Attach the reader before any request, but hold it paused until the
  // stalled-reader interval is over. This avoids races with child exit and
  // stream mode changes between Node versions.
  child.stdout.pause();
  try {
    const init = {
      jsonrpc: "2.0",
      id: "q1",
      method: "initialize",
      params: {
        protocol_major: 1,
        protocol_minor: 0,
        adapter: "strands-python",
        adapter_version: "0.1.0",
        capabilities: {
          before_transfer: {
            model_input: ["inspect", "rewrite", "block"],
            model_output: ["inspect", "rewrite", "block"],
          },
          before_tool: ["inspect", "block", "approve", "observe_outcome"],
          before_retrieval: ["inspect", "block"],
        },
      },
    };
    const payload = "x".repeat(320000);
    const evalLine = (i: number): string =>
      JSON.stringify({
        jsonrpc: "2.0",
        id: `e${i}`,
        method: "evaluate",
        params: {
          event_id: `ev${i}`,
          run_id: "r1",
          actor: "support",
          stage: "before_transfer",
          channel: "model_input",
          destination: "external_model",
          fields: [{ path: "/text", kind: "free_text", value: "Email alex@example.com " + payload }],
        },
      });
    await writeWithBackpressure(child.stdin, Buffer.from(JSON.stringify(init) + "\n", "utf8"));
    let evalLines = "";
    for (let i = 0; i < 4; i++) evalLines += evalLine(i) + "\n";
    await writeWithBackpressure(child.stdin, Buffer.from(evalLines, "utf8"));
    const shutdown = { jsonrpc: "2.0", id: "s1", method: "shutdown", params: {} };
    await writeWithBackpressure(child.stdin, Buffer.from(JSON.stringify(shutdown) + "\n", "utf8"));
    // Delay reading stdout so large replies fill the pipe and the worker
    // blocks on its writer behind the stalled reader.
    await new Promise((done) => setTimeout(done, 100));
    const seen: Map<string, any> = new Map();
    let buffer = "";
    let resolveReplies: (() => void) | null = null;
    const allReplies = new Promise<void>((done) => {
      resolveReplies = done;
    });
    child.stdout.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      for (;;) {
        const index = buffer.indexOf("\n");
        if (index < 0) break;
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 1);
        if (line.trim() === "") continue;
        const reply = JSON.parse(line);
        seen.set(reply.id, reply);
        if (seen.size >= 6 && resolveReplies) resolveReplies();
      }
    });
    child.stdout.resume();
    try {
      await withTimeout(allReplies, 10000, "slow reader timed out");
    } catch (error) {
      console.error("slow reader debug:", {
        ids: Array.from(seen.keys()),
        buffered: buffer.length,
        exitCode: child.exitCode,
        signalCode: child.signalCode,
      });
      throw error;
    }
    check(seen.get("q1")?.result?.policy_revision === "fixture-v1", "slow initialize failed");
    for (let i = 0; i < 4; i++) {
      check(seen.get(`e${i}`)?.result?.decision === "redact", `slow reply e${i} wrong`);
    }
    check(seen.get("s1")?.result?.closed === true, "slow shutdown failed");
    const code = await withTimeout(exitPromise, 5000, "exit timed out");
    check(code === 0, `worker exit code ${code}`);
  } finally {
    if (child.exitCode === null) child.kill("SIGKILL");
    rmSync(tmp, { recursive: true, force: true });
  }
}

async function testLargeFrame(binary: string, policy: string): Promise<void> {
  const tmp = mkdtempSync(join(tmpdir(), "heawood-ts-large-"));
  const client = new Client({
    binary,
    policy,
    state: join(tmp, "guard.db"),
    profile: "fixture-v1",
    evaluationTimeoutMs: 10000,
  });
  try {
    await client.initialize();
    const result = await client.evaluate({
      event_id: "e1",
      run_id: "r1",
      actor: "support",
      stage: "before_transfer",
      channel: "model_input",
      destination: "local",
      fields: [{ path: "/text", kind: "free_text", value: "a".repeat(900000) }],
    });
    check(result.decision === "pass_through", "large frame was not evaluated");
  } finally {
    await client.close();
    rmSync(tmp, { recursive: true, force: true });
  }
}

async function runOwaspFixtures(binary: string, fixtures: string): Promise<number> {
  const basePolicy = readFileSync(join(fixtures, "policy.yaml"), "utf8");
  let cases = 0;
  const ruleDirs = readdirSync(fixtures, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith("."))
    .map((entry) => entry.name)
    .sort();
  for (const ruleDir of ruleDirs) {
    const dir = join(fixtures, ruleDir);
    const files = readdirSync(dir)
      .filter((name) => name.endsWith(".json"))
      .sort();
    for (const file of files) {
      const fixture = JSON.parse(readFileSync(join(dir, file), "utf8"));
      if (fixture.offline !== undefined) continue;
      const required: string[] = fixture.required ?? [];
      const policyText = basePolicy.replace(/^required:.*$/m, `required: [${required.join(", ")}]`);
      const work = mkdtempSync(join(tmpdir(), "heawood-ts-fixture-"));
      const policyPath = join(work, "policy.yaml");
      writeFileSync(policyPath, policyText, "utf8");
      const client = new Client({
        binary,
        policy: policyPath,
        state: join(work, "guard.db"),
        profile: fixture.profile ?? "owasp-fixture",
        startupTimeoutMs: 5000,
        evaluationTimeoutMs: 5000,
        drainTimeoutMs: 1000,
      });
      try {
        await client.initialize("strands-python", "0.1.0", undefined, 1);
        const events = fixture.events ?? [fixture.event];
        let got: any = {};
        let handlerCalls = 0;
        let lastApproval = "";
        for (const raw of events) {
          const event = JSON.parse(JSON.stringify(raw));
          if (event.approval_ref === "$approval_ref") {
            check(lastApproval !== "", "$approval_ref without prior approval");
            event.approval_ref = lastApproval;
          }
          const result = await client.evaluate(event);
          if (event.stage === "before_tool" && result.decision === "pass_through") handlerCalls += 1;
          if (result.decision === "request_approval") lastApproval = result.approval_ref;
          got = result;
        }
        const expected = fixture.expect;
        check(got.decision === expected.decision, `${fixture.case_id} decision`);
        check(got.coverage === expected.coverage, `${fixture.case_id} coverage`);
        check(got.reason_code === expected.reason_code, `${fixture.case_id} reason_code`);
        check(handlerCalls === expected.handler_calls, `${fixture.case_id} handler_calls`);
        check(
          JSON.stringify(Array.from(new Set(got.rule_ids)).sort()) ===
            JSON.stringify(Array.from(new Set(expected.rule_ids)).sort()),
          `${fixture.case_id} rule_ids`,
        );
        check(
          JSON.stringify(Array.from(new Set(got.risk_ids)).sort()) ===
            JSON.stringify(Array.from(new Set(expected.risk_ids)).sort()),
          `${fixture.case_id} risk_ids`,
        );
        if (expected.replacements !== undefined) {
          const gotMap: Record<string, string> = {};
          for (const r of got.replacements ?? []) gotMap[r.path] = r.value;
          const wantMap: Record<string, string> = {};
          for (const r of expected.replacements) wantMap[r.path] = r.value;
          check(JSON.stringify(gotMap) === JSON.stringify(wantMap), `${fixture.case_id} replacements`);
        } else {
          check(!got.replacements || got.replacements.length === 0, `${fixture.case_id} unexpected replacements`);
        }
      } finally {
        await client.close();
        rmSync(work, { recursive: true, force: true });
      }
      cases += 1;
    }
  }
  return cases;
}

async function main(): Promise<void> {
  const { binary, policy, contracts, fixtures } = parseArgs();
  const scenarios = await runScenarios(binary, policy, contracts);
  const fixtureCases = await runOwaspFixtures(binary, fixtures);
  await testOutOfOrder();
  await testMockDispatcher();
  await testMalformed();
  await testDeadWorker();
  await testTimeout();
  await testMissingCapability();
  await testMalformedVariants();
  await testLaunchAndWriteTimeout();
  await testStubbornCleanup();
  await testSlowReader(binary, policy);
  await testLargeFrame(binary, policy);
  console.log(`typescript smoke: ${scenarios} scenarios, ${fixtureCases} runtime fixtures, lifecycle checks passed`);
}

main().catch((error) => {
  console.error(`typescript smoke failed: ${error?.constructor?.name ?? "Error"}: ${error?.message ?? error}`);
  process.exitCode = 1;
});
