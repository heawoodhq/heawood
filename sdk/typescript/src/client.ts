import { spawn } from "node:child_process";
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { accessSync, constants, existsSync, statSync } from "node:fs";
import { resolve as resolvePath } from "node:path";
import { isUtf8 } from "node:buffer";

export const MAX_FRAME_BYTES = 1 << 20;
const MAX_DEPTH = 32;
const MAX_SAFE = 9007199254740991;
const ID_PATTERN = /^[A-Za-z0-9._-]{1,128}$/;
const RULE_ID_PATTERN = /^HW-[A-Z0-9]+-[0-9]{2}$/;
const RISK_ID_PATTERN = /^[A-Z]{2,4}[0-9]{2}:[0-9]{4}$/;
const REASON_PATTERN = /^[A-Z][A-Z0-9_]{0,127}$/;
const SCOPE_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;
const APPROVAL_REF_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const EXPIRES_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const EXTENSION_KEY_PATTERN = /^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+\/[A-Za-z0-9._-]+$/;
const COVERAGES = new Set(["checked", "partial", "unknown", "unsupported"]);
const DECISIONS = new Set(["pass_through", "block", "redact", "request_approval"]);
const CAPABILITY_FLAGS = new Set(["inspect", "block", "rewrite", "approve", "observe_outcome"]);
const ERROR_CONTRACT: Record<number, [string, boolean]> = {
  [-32700]: ["PARSE_ERROR", false],
  [-32600]: ["INVALID_REQUEST", false],
  [-32601]: ["METHOD_NOT_FOUND", false],
  [-32602]: ["INVALID_PARAMS", false],
  [-32603]: ["INTERNAL_ERROR", false],
  [-32001]: ["VERSION_MISMATCH", false],
  [-32002]: ["CAPABILITY_MISSING", false],
  [-32003]: ["UNAVAILABLE", true],
  [-32004]: ["DEADLINE_EXCEEDED", true],
  [-32005]: ["INVALID_STATE", false],
  [-32006]: ["EVENT_CONFLICT", false],
  [-32007]: ["APPROVAL_INVALID", false],
  [-32008]: ["OVERLOADED", true],
};

export class HeawoodError extends Error {}
export class MissingBinaryError extends HeawoodError {}
export class LaunchError extends HeawoodError {}
export class ProtocolError extends HeawoodError {}
export class WorkerError extends HeawoodError {}
export class HeawoodTimeoutError extends HeawoodError {}
export class ClosedError extends HeawoodError {}
export class OverloadedError extends HeawoodError {}

export class RPCError extends HeawoodError {
  code: number;
  messageText: string;
  retryable: boolean;
  ruleIds: string[];

  constructor(code: number, message: string, retryable: boolean, ruleIds: string[]) {
    super(`guard rpc error ${code} ${message}`);
    this.code = code;
    this.messageText = message;
    this.retryable = retryable;
    this.ruleIds = ruleIds;
  }
}

export interface ClientOptions {
  binary: string;
  args?: string[];
  policy?: string;
  state?: string;
  profile?: string;
  startupTimeoutMs?: number;
  evaluationTimeoutMs?: number;
  drainTimeoutMs?: number;
  maxOutstanding?: number;
}

interface Pending {
  resolve: (value: any) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  method: string;
  params: any;
}

interface WriteJob {
  data: Buffer;
  resolve: () => void;
  reject: (error: Error) => void;
}

function delay(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms));
}

function hasClosed(value: any): boolean {
  return value !== null && typeof value === "object" && value.closed === true;
}

export class Client {
  binary: string;
  startupTimeoutMs: number;
  evaluationTimeoutMs: number;
  drainTimeoutMs: number;
  maxOutstanding: number;

  proc: ChildProcessWithoutNullStreams;
  pending: Map<string, Pending> = new Map();
  canceled: Set<string> = new Set();
  seenIds: Set<string> = new Set();
  nextId: number = 0;
  failed: Error | null = null;
  closing: boolean = false;
  closed: boolean = false;
  initialized: boolean = false;
  shutdownDone: boolean = false;
  capabilitiesValue: any = null;
  runByEvent: Map<string, string> = new Map();
  procExited: boolean = false;
  procExit: Promise<void>;
  resolveProcExit: () => void = () => {};
  stdoutBuffer: Buffer = Buffer.alloc(0);
  writeQueue: WriteJob[] = [];
  writing: boolean = false;
  cleanupPromise: Promise<void> | null = null;

  constructor(opts: ClientOptions) {
    if (!opts.binary || !existsSync(opts.binary) || !statSync(opts.binary).isFile()) {
      throw new MissingBinaryError("worker executable not found");
    }
    this.binary = resolvePath(opts.binary);
    try {
      accessSync(this.binary, constants.X_OK);
    } catch {
      throw new LaunchError("worker executable not runnable");
    }
    let args = opts.args;
    if (args === undefined) {
      args = ["guard", "serve"];
      if (opts.policy !== undefined) args.push("--policy", opts.policy);
      if (opts.state !== undefined) args.push("--state", opts.state);
      if (opts.profile !== undefined) args.push("--profile", opts.profile);
    }
    this.startupTimeoutMs = opts.startupTimeoutMs ?? 5000;
    this.evaluationTimeoutMs = opts.evaluationTimeoutMs ?? 2000;
    this.drainTimeoutMs = opts.drainTimeoutMs ?? 1000;
    this.maxOutstanding = opts.maxOutstanding ?? 64;
    this.procExit = new Promise<void>((done) => {
      this.resolveProcExit = done;
    });
    try {
      this.proc = spawn(this.binary, args, { stdio: ["pipe", "pipe", "ignore"] });
    } catch (error) {
      throw new LaunchError("could not launch worker");
    }
    this.proc.on("error", () => {
      this.procExited = true;
      this.resolveProcExit();
      this.fail(new LaunchError("could not launch worker"));
    });
    this.proc.on("exit", () => {
      this.procExited = true;
      this.resolveProcExit();
      if (!this.closing && !this.failed && !this.shutdownDone) {
        this.fail(new WorkerError("worker stopped"));
      }
    });
    this.proc.stdout.on("error", () => {
      this.fail(new ProtocolError("malformed frame"));
    });
    this.proc.stdout.on("end", () => {
      if (this.stdoutBuffer.length > 0 && !this.failed) {
        this.fail(new ProtocolError("malformed frame"));
        return;
      }
      if (!this.closing && !this.failed && !this.shutdownDone) {
        this.fail(new WorkerError("worker stopped"));
      }
    });
    this.proc.stdout.on("data", (chunk: Buffer) => this.onStdoutData(chunk));
    this.proc.stdin.on("error", () => {
      if (!this.closing && !this.failed) this.fail(new WorkerError("worker pipe failed"));
    });
    this.proc.stdin.on("close", () => {
      this.pumpWrites();
    });
  }

  get pid(): number {
    return this.proc.pid ?? 0;
  }

  onStdoutData(chunk: Buffer): void {
    if (this.failed) return;
    this.stdoutBuffer = Buffer.concat([this.stdoutBuffer, chunk]);
    for (;;) {
      const newline = this.stdoutBuffer.indexOf(0x0a);
      if (newline < 0) {
        if (this.stdoutBuffer.length > MAX_FRAME_BYTES) {
          this.fail(new ProtocolError("malformed frame"));
        }
        return;
      }
      if (newline > MAX_FRAME_BYTES) {
        this.fail(new ProtocolError("malformed frame"));
        return;
      }
      const raw = this.stdoutBuffer.subarray(0, newline);
      this.stdoutBuffer = this.stdoutBuffer.subarray(newline + 1);
      try {
        const value = parseReply(raw);
        this.handleReply(value);
      } catch (error) {
        if (error instanceof HeawoodError) {
          this.fail(error);
        } else {
          this.fail(new ProtocolError("malformed frame"));
        }
        return;
      }
      if (this.failed) return;
    }
  }

  handleReply(obj: any): void {
    if (obj.jsonrpc !== "2.0") throw new ProtocolError("malformed reply");
    const hasResult = Object.prototype.hasOwnProperty.call(obj, "result");
    const hasError = Object.prototype.hasOwnProperty.call(obj, "error");
    if (hasResult === hasError) throw new ProtocolError("malformed reply");
    const id = obj.id;
    if (typeof id !== "string" || !ID_PATTERN.test(id)) {
      throw new ProtocolError("malformed reply id");
    }
    const pending = this.pending.get(id);
    if (!pending) {
      if (this.canceled.has(id)) return;
      throw new ProtocolError("reply for unknown id");
    }
    this.pending.delete(id);
    clearTimeout(pending.timer);
    if (hasError) {
      let rpcError: RPCError;
      try {
        rpcError = parseRPCError(obj.error);
      } catch (error) {
        const failure = error instanceof HeawoodError ? error : new ProtocolError("malformed error reply");
        pending.reject(failure);
        throw failure;
      }
      pending.reject(rpcError);
      if ([-32700, -32600, -32603].includes(rpcError.code)) {
        this.fail(rpcError);
      }
    } else {
      try {
        validateResult(pending.method, pending.params, obj.result);
      } catch (error) {
        const failure = error instanceof HeawoodError ? error : new ProtocolError("malformed reply");
        pending.reject(failure);
        throw failure;
      }
      pending.resolve(obj.result);
    }
  }

  fail(error: Error): void {
    if (this.failed) return;
    this.failed = error;
    this.closing = true;
    const waiters = Array.from(this.pending.values());
    this.pending.clear();
    for (const waiter of waiters) {
      clearTimeout(waiter.timer);
      waiter.reject(error);
    }
    while (this.writeQueue.length > 0) {
      const job = this.writeQueue.shift()!;
      job.reject(error);
    }
    if (!this.cleanupPromise) {
      this.cleanupPromise = this.killAndReap();
    }
  }

  async killAndReap(): Promise<void> {
    if (this.procExited) return;
    try {
      this.proc.stdin.end();
    } catch {
      // already closed
    }
    if (!this.procExited) {
      try {
        this.proc.kill("SIGTERM");
      } catch {
        // already gone
      }
      const exited = await Promise.race([this.procExit.then(() => true), delay(200).then(() => false)]);
      if (!exited && !this.procExited) {
        try {
          this.proc.kill("SIGKILL");
        } catch {
          // already gone
        }
        await this.procExit;
      }
    }
  }

  async initialize(
    adapter: string = "strands-python",
    adapterVersion: string = "0.1.0",
    capabilities: any = {
      before_transfer: {
        model_input: ["inspect", "rewrite", "block"],
        model_output: ["inspect", "rewrite", "block"],
      },
      before_tool: ["inspect", "block", "approve", "observe_outcome"],
      before_retrieval: ["inspect", "block"],
    },
    protocolMinor: number = 0,
  ): Promise<any> {
    validateCapabilities(capabilities);
    const result = await this.request(
      "initialize",
      {
        protocol_major: 1,
        protocol_minor: protocolMinor,
        adapter,
        adapter_version: adapterVersion,
        capabilities,
      },
      this.startupTimeoutMs,
    );
    if (result === null || typeof result !== "object" || Array.isArray(result)) {
      throw new ProtocolError("malformed initialize result");
    }
    this.initialized = true;
    this.capabilitiesValue = { ...result };
    return result;
  }

  capabilities(): any {
    return this.capabilitiesValue === null ? null : { ...this.capabilitiesValue };
  }

  async evaluate(event: any, timeoutMs?: number): Promise<any> {
    const result = await this.request("evaluate", event, timeoutMs ?? this.evaluationTimeoutMs);
    if (result === null || typeof result !== "object" || Array.isArray(result)) {
      throw new ProtocolError("malformed evaluate result");
    }
    if (typeof event?.event_id === "string" && typeof event?.run_id === "string") {
      this.runByEvent.set(event.event_id, event.run_id);
    }
    return result;
  }

  async outcome(eventId: string, status: string, runId?: string): Promise<any> {
    let run = runId;
    if (run === undefined) {
      run = this.runByEvent.get(eventId);
    }
    if (run === undefined) throw new HeawoodError("unknown event run");
    const result = await this.request(
      "outcome",
      { run_id: run, event_id: eventId, status },
      this.evaluationTimeoutMs,
    );
    if (result === null || typeof result !== "object" || Array.isArray(result)) {
      throw new ProtocolError("malformed outcome result");
    }
    return result;
  }

  request(method: string, params: any, timeoutMs?: number): Promise<any> {
    return this.sendRequest(method, params, undefined, false, timeoutMs);
  }

  call(request: any, timeoutMs?: number): Promise<any> {
    if (request === null || typeof request !== "object" || Array.isArray(request)) {
      return Promise.reject(new HeawoodError("request must be an object"));
    }
    const id = request.id;
    const params = request.params ?? {};
    if (
      request.jsonrpc !== "2.0" ||
      typeof request.method !== "string" ||
      params === null ||
      typeof params !== "object" ||
      Array.isArray(params) ||
      typeof id !== "string" ||
      !ID_PATTERN.test(id)
    ) {
      return Promise.reject(new HeawoodError("invalid request object"));
    }
    return this.sendRequest(request.method, params, request, false, timeoutMs, id);
  }

  sendRequest(
    method: string,
    params: any,
    rawRequest?: any,
    allowClosing: boolean = false,
    timeoutMs?: number,
    requestId?: string,
  ): Promise<any> {
    if (this.closed) return Promise.reject(new ClosedError("client closed"));
    if (this.failed) return Promise.reject(this.failed);
    if (this.closing && !allowClosing) return Promise.reject(new ClosedError("client closing"));
    if (this.pending.size >= this.maxOutstanding) {
      return Promise.reject(new OverloadedError("too many outstanding calls"));
    }
    let id = requestId;
    if (id === undefined) {
      do {
        this.nextId += 1;
        id = `q${this.nextId}`;
      } while (this.seenIds.has(id));
    }
    if (this.seenIds.has(id)) {
      return Promise.reject(new HeawoodError("duplicate request id"));
    }
    const request = rawRequest ?? { jsonrpc: "2.0", id, method, params };
    let encoded: Buffer;
    try {
      encoded = Buffer.from(JSON.stringify(request), "utf8");
    } catch {
      return Promise.reject(new HeawoodError("request is not valid JSON"));
    }
    if (encoded.length > MAX_FRAME_BYTES) {
      return Promise.reject(new HeawoodError("request frame too large"));
    }
    this.seenIds.add(id);

    const waitMs = timeoutMs ?? this.evaluationTimeoutMs;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!this.pending.has(id!)) return;
        this.pending.delete(id!);
        this.canceled.add(id!);
        const error = new HeawoodTimeoutError("call timed out");
        this.fail(error);
        reject(error);
      }, waitMs);
      this.pending.set(id!, {
        method,
        params,
        resolve: (value: any) => {
          if (
            method === "shutdown" &&
            value !== null &&
            typeof value === "object" &&
            hasClosed(value)
          ) {
            this.shutdownDone = true;
          }
          resolve(value);
        },
        reject,
        timer,
      });
      const line = Buffer.concat([encoded, Buffer.from("\n", "utf8")]);
      this.enqueueWrite(line).catch((error) => {
        const failure = error instanceof Error ? error : new WorkerError("worker pipe failed");
        this.fail(failure);
      });
    });
  }

  enqueueWrite(data: Buffer): Promise<void> {
    return new Promise((resolve, reject) => {
      this.writeQueue.push({ data, resolve, reject });
      this.pumpWrites();
    });
  }

  pumpWrites(): void {
    if (this.writing) return;
    const job = this.writeQueue.shift();
    if (!job) return;
    if (this.failed) {
      job.reject(this.failed);
      queueMicrotask(() => this.pumpWrites());
      return;
    }
    this.writing = true;
    let settled = false;
    const finish = (error?: Error) => {
      if (settled) return;
      settled = true;
      this.proc.stdin.off("drain", onDrain);
      this.proc.stdin.off("error", onError);
      this.proc.stdin.off("close", onClose);
      this.writing = false;
      if (error) {
        job.reject(error);
      } else {
        job.resolve();
      }
      this.pumpWrites();
    };
    const onDrain = () => finish();
    const onError = () => finish(new WorkerError("worker pipe failed"));
    const onClose = () => finish(new WorkerError("worker pipe closed"));
    try {
      const ok = this.proc.stdin.write(job.data);
      if (ok) {
        this.writing = false;
        job.resolve();
        this.pumpWrites();
        return;
      }
    } catch {
      this.writing = false;
      job.reject(new WorkerError("worker pipe failed"));
      this.pumpWrites();
      return;
    }
    this.proc.stdin.once("drain", onDrain);
    this.proc.stdin.once("error", onError);
    this.proc.stdin.once("close", onClose);
  }

  async close(): Promise<void> {
    if (this.closed) return;
    if (this.failed) {
      if (this.cleanupPromise) await this.cleanupPromise;
      await this.procExit;
      this.closed = true;
      return;
    }
    this.closing = true;
    if (this.initialized && !this.shutdownDone) {
      try {
        const result = await this.sendRequest("shutdown", {}, undefined, true, this.drainTimeoutMs);
        if (!hasClosed(result)) throw new ProtocolError("malformed shutdown result");
      } catch {
        // kill and reap below
      }
    }
    if (this.failed) {
      if (this.cleanupPromise) await this.cleanupPromise;
      await this.procExit;
      this.closed = true;
      return;
    }
    try {
      this.proc.stdin.end();
    } catch {
      // already closed
    }
    const exited = await Promise.race([this.procExit.then(() => true), delay(this.drainTimeoutMs).then(() => false)]);
    if (!exited && !this.procExited) {
      await this.killAndReap();
    }
    await this.procExit;
    this.closed = true;
  }
}

function parseReply(raw: Buffer): any {
  if (raw.length > MAX_FRAME_BYTES) throw new ProtocolError("malformed frame");
  if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new ProtocolError("malformed frame");
  }
  if (!isUtf8(raw)) throw new ProtocolError("malformed frame");
  let value: any;
  try {
    value = new StrictJSONParser(raw.toString("utf8")).parse();
  } catch (error) {
    throw new ProtocolError("malformed frame");
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ProtocolError("malformed frame");
  }
  return value;
}

class StrictJSONParser {
  text: string;
  index: number = 0;

  constructor(text: string) {
    this.text = text;
  }

  parse(): any {
    this.skipWhitespace();
    const value = this.parseValue(1);
    this.skipWhitespace();
    if (this.index !== this.text.length) throw new Error("trailing tokens");
    return value;
  }

  skipWhitespace(): void {
    while (this.index < this.text.length) {
      const c = this.text.charCodeAt(this.index);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) this.index += 1;
      else break;
    }
  }

  parseValue(depth: number): any {
    if (this.index >= this.text.length) throw new Error("unexpected end");
    const c = this.text[this.index];
    if (c === "{") return this.parseObject(depth);
    if (c === "[") return this.parseArray(depth);
    if (c === '"') return this.parseString();
    if (c === "t" && this.text.slice(this.index, this.index + 4) === "true") {
      this.index += 4;
      return true;
    }
    if (c === "f" && this.text.slice(this.index, this.index + 5) === "false") {
      this.index += 5;
      return false;
    }
    if (c === "n" && this.text.slice(this.index, this.index + 4) === "null") {
      this.index += 4;
      return null;
    }
    if (c === "-" || (c >= "0" && c <= "9")) return this.parseNumber();
    throw new Error("invalid value");
  }

  parseObject(depth: number): any {
    if (depth > MAX_DEPTH) throw new Error("depth");
    this.index += 1;
    const out: Record<string, any> = {};
    const seen = new Set<string>();
    this.skipWhitespace();
    if (this.text[this.index] === "}") {
      this.index += 1;
      return out;
    }
    for (;;) {
      this.skipWhitespace();
      if (this.text[this.index] !== '"') throw new Error("object key");
      const key = this.parseString();
      if (seen.has(key)) throw new Error("duplicate key");
      seen.add(key);
      this.skipWhitespace();
      if (this.text[this.index] !== ":") throw new Error("colon");
      this.index += 1;
      this.skipWhitespace();
      out[key] = this.parseValue(depth + 1);
      this.skipWhitespace();
      const next = this.text[this.index];
      if (next === ",") {
        this.index += 1;
        continue;
      }
      if (next === "}") {
        this.index += 1;
        return out;
      }
      throw new Error("object end");
    }
  }

  parseArray(depth: number): any[] {
    if (depth > MAX_DEPTH) throw new Error("depth");
    this.index += 1;
    const out: any[] = [];
    this.skipWhitespace();
    if (this.text[this.index] === "]") {
      this.index += 1;
      return out;
    }
    for (;;) {
      this.skipWhitespace();
      out.push(this.parseValue(depth + 1));
      this.skipWhitespace();
      const next = this.text[this.index];
      if (next === ",") {
        this.index += 1;
        continue;
      }
      if (next === "]") {
        this.index += 1;
        return out;
      }
      throw new Error("array end");
    }
  }

  parseString(): string {
    this.index += 1;
    let out = "";
    while (this.index < this.text.length) {
      const c = this.text.charCodeAt(this.index);
      if (c === 0x22) {
        this.index += 1;
        return out;
      }
      if (c < 0x20) throw new Error("control character");
      if (c !== 0x5c) {
        out += this.text[this.index];
        this.index += 1;
        continue;
      }
      this.index += 1;
      if (this.index >= this.text.length) throw new Error("escape");
      const esc = this.text[this.index];
      this.index += 1;
      switch (esc) {
        case '"':
        case "\\":
        case "/":
          out += esc;
          break;
        case "b":
          out += "\b";
          break;
        case "f":
          out += "\f";
          break;
        case "n":
          out += "\n";
          break;
        case "r":
          out += "\r";
          break;
        case "t":
          out += "\t";
          break;
        case "u": {
          const code = this.readHex4();
          if (code >= 0xd800 && code <= 0xdbff) {
            if (
              this.index + 1 >= this.text.length ||
              this.text[this.index] !== "\\" ||
              this.text[this.index + 1] !== "u"
            ) {
              throw new Error("surrogate");
            }
            this.index += 2;
            const low = this.readHex4();
            if (low < 0xdc00 || low > 0xdfff) throw new Error("surrogate");
            out += String.fromCharCode(code, low);
          } else if (code >= 0xdc00 && code <= 0xdfff) {
            throw new Error("surrogate");
          } else {
            out += String.fromCharCode(code);
          }
          break;
        }
        default:
          throw new Error("escape");
      }
    }
    throw new Error("unterminated string");
  }

  readHex4(): number {
    if (this.index + 4 > this.text.length) throw new Error("hex");
    const hex = this.text.slice(this.index, this.index + 4);
    if (!/^[0-9A-Fa-f]{4}$/.test(hex)) throw new Error("hex");
    this.index += 4;
    return parseInt(hex, 16);
  }

  parseNumber(): number {
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(this.text.slice(this.index));
    if (!match) throw new Error("number");
    this.index += match[0].length;
    const value = Number(match[0]);
    if (!Number.isFinite(value) || Math.abs(value) > MAX_SAFE) throw new Error("unsafe number");
    if (this.index < this.text.length) {
      const next = this.text[this.index];
      if ((next >= "0" && next <= "9") || next === ".") throw new Error("number");
    }
    return value;
  }
}

function isObject(value: any): value is Record<string, any> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requireKeys(obj: any, required: string[], optional: string[] = []): void {
  if (!isObject(obj)) throw new ProtocolError("malformed reply");
  const allowed = new Set([...required, ...optional]);
  const keys = Object.keys(obj);
  if (keys.length !== new Set(keys).size) throw new ProtocolError("malformed reply");
  for (const key of keys) {
    if (!allowed.has(key)) throw new ProtocolError("malformed reply");
  }
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(obj, key)) throw new ProtocolError("malformed reply");
  }
}

function validIdList(value: any, pattern: RegExp, limit: number = 64): boolean {
  if (!Array.isArray(value) || value.length > limit) return false;
  let previous = "";
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (typeof item !== "string" || !pattern.test(item)) return false;
    if (i > 0 && item <= previous) return false;
    previous = item;
  }
  return true;
}

function validateExtensions(value: any): void {
  if (value === undefined) return;
  if (!isObject(value) || Object.keys(value).length > 32) throw new ProtocolError("malformed reply");
  for (const key of Object.keys(value)) {
    if (!EXTENSION_KEY_PATTERN.test(key)) throw new ProtocolError("malformed reply");
  }
}

function validateInitializeResult(result: any): void {
  requireKeys(
    result,
    ["protocol_major", "protocol_minor", "engine_version", "policy_revision", "effective_controls", "gaps"],
    ["extensions"],
  );
  validateExtensions(result.extensions);
  if (result.protocol_major !== 1) throw new ProtocolError("malformed initialize result");
  if (!Number.isInteger(result.protocol_minor) || result.protocol_minor < 0) {
    throw new ProtocolError("malformed initialize result");
  }
  if (
    typeof result.engine_version !== "string" ||
    Buffer.byteLength(result.engine_version, "utf8") < 1 ||
    Buffer.byteLength(result.engine_version, "utf8") > 128
  ) {
    throw new ProtocolError("malformed initialize result");
  }
  if (
    typeof result.policy_revision !== "string" ||
    Buffer.byteLength(result.policy_revision, "utf8") < 1 ||
    Buffer.byteLength(result.policy_revision, "utf8") > 256
  ) {
    throw new ProtocolError("malformed initialize result");
  }
  if (!validIdList(result.effective_controls, RULE_ID_PATTERN)) {
    throw new ProtocolError("malformed initialize result");
  }
  if (!Array.isArray(result.gaps) || result.gaps.length > 64) {
    throw new ProtocolError("malformed initialize result");
  }
  for (const gap of result.gaps) {
    requireKeys(gap, ["rule_id", "scope", "missing"]);
    if (typeof gap.rule_id !== "string" || !RULE_ID_PATTERN.test(gap.rule_id)) {
      throw new ProtocolError("malformed initialize result");
    }
    if (typeof gap.scope !== "string" || !SCOPE_PATTERN.test(gap.scope)) {
      throw new ProtocolError("malformed initialize result");
    }
    if (
      !Array.isArray(gap.missing) ||
      gap.missing.length < 1 ||
      gap.missing.length > 4 ||
      new Set(gap.missing).size !== gap.missing.length ||
      !gap.missing.every((v: any) => typeof v === "string" && CAPABILITY_FLAGS.has(v))
    ) {
      throw new ProtocolError("malformed initialize result");
    }
  }
}

function validateEvaluateResult(params: any, result: any): void {
  if (!isObject(result)) throw new ProtocolError("malformed evaluate result");
  const base = ["event_id", "decision", "coverage", "rule_ids", "risk_ids", "reason_code"];
  const decision = result.decision;
  if (typeof decision !== "string" || !DECISIONS.has(decision)) {
    throw new ProtocolError("malformed evaluate result");
  }
  const required = [...base];
  if (decision === "redact") required.push("replacements");
  if (decision === "request_approval") required.push("approval_ref", "expires_at");
  requireKeys(result, required, ["extensions"]);
  validateExtensions(result.extensions);
  if (
    typeof result.event_id !== "string" ||
    result.event_id !== params.event_id ||
    !ID_PATTERN.test(result.event_id)
  ) {
    throw new ProtocolError("malformed evaluate result");
  }
  if (typeof result.coverage !== "string" || !COVERAGES.has(result.coverage)) {
    throw new ProtocolError("malformed evaluate result");
  }
  if (!validIdList(result.rule_ids, RULE_ID_PATTERN)) throw new ProtocolError("malformed evaluate result");
  if (!validIdList(result.risk_ids, RISK_ID_PATTERN)) throw new ProtocolError("malformed evaluate result");
  if (typeof result.reason_code !== "string" || !REASON_PATTERN.test(result.reason_code)) {
    throw new ProtocolError("malformed evaluate result");
  }
  if (decision === "redact" && params.stage !== "before_transfer") {
    throw new ProtocolError("malformed evaluate result");
  }
  if (decision === "request_approval" && params.stage !== "before_tool") {
    throw new ProtocolError("malformed evaluate result");
  }
  if (decision === "redact") {
    if (!Array.isArray(result.replacements) || result.replacements.length < 1 || result.replacements.length > 256) {
      throw new ProtocolError("malformed evaluate result");
    }
    const byPath = new Map<string, any>();
    if (Array.isArray(params.fields)) {
      for (const field of params.fields) {
        if (isObject(field) && typeof field.path === "string") byPath.set(field.path, field);
      }
    }
    const seen = new Set<string>();
    for (const repl of result.replacements) {
      requireKeys(repl, ["path", "value"]);
      if (typeof repl.path !== "string" || typeof repl.value !== "string") {
        throw new ProtocolError("malformed evaluate result");
      }
      const field = byPath.get(repl.path);
      if (!field || field.kind !== "free_text" || seen.has(repl.path)) {
        throw new ProtocolError("malformed evaluate result");
      }
      seen.add(repl.path);
    }
  }
  if (decision === "request_approval") {
    if (typeof result.approval_ref !== "string" || !APPROVAL_REF_PATTERN.test(result.approval_ref)) {
      throw new ProtocolError("malformed evaluate result");
    }
    if (typeof result.expires_at !== "string" || !EXPIRES_PATTERN.test(result.expires_at)) {
      throw new ProtocolError("malformed evaluate result");
    }
  }
}

function validateResult(method: string, params: any, result: any): void {
  if (method === "initialize") {
    validateInitializeResult(result);
  } else if (method === "evaluate") {
    validateEvaluateResult(params, result);
  } else if (method === "outcome") {
    requireKeys(result, ["recorded"], ["extensions"]);
    validateExtensions(result.extensions);
    if (result.recorded !== true) throw new ProtocolError("malformed outcome result");
  } else if (method === "shutdown") {
    requireKeys(result, ["closed"], ["extensions"]);
    validateExtensions(result.extensions);
    if (result.closed !== true) throw new ProtocolError("malformed shutdown result");
  } else {
    throw new ProtocolError("malformed reply");
  }
}

function validFlags(value: any, allowed: Set<string>): boolean {
  if (!Array.isArray(value) || new Set(value).size !== value.length) return false;
  if (!value.every((v: any) => typeof v === "string" && allowed.has(v))) return false;
  if (value.some((v: string) => ["block", "rewrite", "approve", "observe_outcome"].includes(v)) && !value.includes("inspect")) {
    return false;
  }
  return true;
}

function validateCapabilities(capabilities: any): void {
  if (!isObject(capabilities)) throw new HeawoodError("invalid capabilities");
  for (const key of Object.keys(capabilities)) {
    if (!["before_transfer", "before_tool", "before_retrieval"].includes(key)) {
      throw new HeawoodError("invalid capabilities");
    }
  }
  if ("before_tool" in capabilities && !validFlags(capabilities.before_tool, new Set(["inspect", "block", "approve", "observe_outcome"]))) {
    throw new HeawoodError("invalid capabilities");
  }
  if ("before_retrieval" in capabilities && !validFlags(capabilities.before_retrieval, new Set(["inspect", "block", "observe_outcome"]))) {
    throw new HeawoodError("invalid capabilities");
  }
  if ("before_transfer" in capabilities) {
    const bt = capabilities.before_transfer;
    if (!isObject(bt)) throw new HeawoodError("invalid capabilities");
    const channels = new Set(["prompt", "model_input", "model_output", "tool_arguments", "tool_result", "user_output"]);
    for (const channel of Object.keys(bt)) {
      if (!channels.has(channel) || !validFlags(bt[channel], new Set(["inspect", "block", "rewrite"]))) {
        throw new HeawoodError("invalid capabilities");
      }
    }
  }
}

function parseRPCError(raw: any): RPCError {
  requireKeys(raw, ["code", "message", "data"]);
  const code = raw.code;
  const message = raw.message;
  const data = raw.data;
  if (
    typeof code !== "number" ||
    !Number.isInteger(code) ||
    !(code in ERROR_CONTRACT) ||
    typeof message !== "string" ||
    !isObject(data)
  ) {
    throw new ProtocolError("malformed error reply");
  }
  const contract = ERROR_CONTRACT[code];
  requireKeys(data, ["retryable", "rule_ids"]);
  if (message !== contract[0] || data.retryable !== contract[1]) {
    throw new ProtocolError("malformed error reply");
  }
  if (!validIdList(data.rule_ids, RULE_ID_PATTERN)) {
    throw new ProtocolError("malformed error reply");
  }
  return new RPCError(code, message, data.retryable, [...data.rule_ids]);
}

export function isProcessAlive(pid: number): boolean {
  if (pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error: any) {
    if (error?.code === "ESRCH") return false;
    return true;
  }
}
