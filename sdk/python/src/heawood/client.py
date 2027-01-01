"""Small JSON-RPC stdio client for the Heawood guard worker.

The client keeps one reader thread, one write lock and bounded pending calls.
It never includes event payloads in exception messages.
"""

from __future__ import annotations

import json
import math
import os
import queue
import re
import subprocess
import sys
import threading
import time
from typing import Any

MAX_FRAME_BYTES = 1 << 20
MAX_DEPTH = 32
MAX_SAFE_INTEGER = 9007199254740991
_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_RULE_ID_PATTERN = re.compile(r"^HW-[A-Z0-9]+-[0-9]{2}$")
_RISK_ID_PATTERN = re.compile(r"^[A-Z]{2,4}[0-9]{2}:[0-9]{4}$")
_REASON_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")
_SCOPE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_APPROVAL_REF_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
_EXPIRES_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_EXTENSION_KEY_PATTERN = re.compile(r"^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+/[A-Za-z0-9._-]+$")
_COVERAGES = {"checked", "partial", "unknown", "unsupported"}
_DECISIONS = {"pass_through", "block", "redact", "request_approval"}
_CAPABILITY_FLAGS = {"inspect", "block", "rewrite", "approve", "observe_outcome"}
_ERROR_CONTRACT = {
    -32700: ("PARSE_ERROR", False),
    -32600: ("INVALID_REQUEST", False),
    -32601: ("METHOD_NOT_FOUND", False),
    -32602: ("INVALID_PARAMS", False),
    -32603: ("INTERNAL_ERROR", False),
    -32001: ("VERSION_MISMATCH", False),
    -32002: ("CAPABILITY_MISSING", False),
    -32003: ("UNAVAILABLE", True),
    -32004: ("DEADLINE_EXCEEDED", True),
    -32005: ("INVALID_STATE", False),
    -32006: ("EVENT_CONFLICT", False),
    -32007: ("APPROVAL_INVALID", False),
    -32008: ("OVERLOADED", True),
}


class HeawoodError(Exception):
    """Base class for client errors."""


class MissingBinaryError(HeawoodError):
    """The worker executable path is missing or not a file."""


class LaunchError(HeawoodError):
    """The worker process could not be started."""


class ProtocolError(HeawoodError):
    """The worker wrote output that violates the wire contract."""


class WorkerError(HeawoodError):
    """The worker exited or its pipe failed."""


class HeawoodTimeoutError(HeawoodError):
    """A call timed out and the session was abandoned."""


class ClosedError(HeawoodError):
    """Work was attempted after close or after a failed session."""


class OverloadedError(HeawoodError):
    """Too many calls are outstanding on this client."""


class RPCError(HeawoodError):
    """A typed JSON-RPC error reply."""

    def __init__(self, code: int, message: str, retryable: bool, rule_ids: list[str]):
        super().__init__(f"guard rpc error {code} {message}")
        self.code = code
        self.message = message
        self.retryable = retryable
        self.rule_ids = rule_ids


def _check_surrogates(raw: bytes) -> None:
    in_string = False
    i = 0
    n = len(raw)
    while i < n:
        c = raw[i]
        if not in_string:
            if c == 0x22:
                in_string = True
            i += 1
            continue
        if c == 0x22:
            in_string = False
            i += 1
            continue
        if c != 0x5C:
            i += 1
            continue
        if i + 1 >= n:
            raise ProtocolError("malformed frame")
        if raw[i + 1] != 0x75:
            i += 2
            continue
        if i + 5 >= n:
            raise ProtocolError("malformed frame")
        try:
            code = int(raw[i + 2 : i + 6].decode("ascii"), 16)
        except Exception as exc:
            raise ProtocolError("malformed frame") from exc
        if 0xD800 <= code <= 0xDBFF:
            if i + 11 >= n or raw[i + 6] != 0x5C or raw[i + 7] != 0x75:
                raise ProtocolError("malformed frame")
            try:
                low = int(raw[i + 8 : i + 12].decode("ascii"), 16)
            except Exception as exc:
                raise ProtocolError("malformed frame") from exc
            if not (0xDC00 <= low <= 0xDFFF):
                raise ProtocolError("malformed frame")
            i += 12
            continue
        if 0xDC00 <= code <= 0xDFFF:
            raise ProtocolError("malformed frame")
        i += 6


def _parse_int(raw: str) -> int:
    value = int(raw)
    if abs(value) > MAX_SAFE_INTEGER:
        raise ValueError("unsafe number")
    return value


def _parse_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value) or abs(value) > MAX_SAFE_INTEGER:
        raise ValueError("unsafe number")
    return value


def _check_depth(value: Any, depth: int = 1) -> None:
    if isinstance(value, dict):
        if depth > MAX_DEPTH:
            raise ProtocolError("malformed frame")
        for item in value.values():
            _check_depth(item, depth + 1)
    elif isinstance(value, list):
        if depth > MAX_DEPTH:
            raise ProtocolError("malformed frame")
        for item in value:
            _check_depth(item, depth + 1)


def _valid_id_list(value: Any, pattern: "re.Pattern[str]", limit: int = 64) -> bool:
    if not isinstance(value, list) or len(value) > limit:
        return False
    previous = None
    for item in value:
        if not isinstance(item, str) or not pattern.match(item):
            return False
        if previous is not None and item <= previous:
            return False
        previous = item
    return True


def _validate_extensions(value: Any) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or len(value) > 32:
        raise ProtocolError("malformed reply")
    for key in value:
        if not isinstance(key, str) or not _EXTENSION_KEY_PATTERN.match(key):
            raise ProtocolError("malformed reply")


def _require_keys(obj: dict[str, Any], required: set[str], optional: set[str] | None = None) -> None:
    optional = optional or set()
    keys = set(obj.keys())
    if not required.issubset(keys) or not keys.issubset(required | optional):
        raise ProtocolError("malformed reply")


def _is_int(value: Any) -> bool:
    return type(value) is int


def _validate_initialize_result(result: Any) -> None:
    if not isinstance(result, dict):
        raise ProtocolError("malformed initialize result")
    required = {
        "protocol_major",
        "protocol_minor",
        "engine_version",
        "policy_revision",
        "effective_controls",
        "gaps",
    }
    _require_keys(result, required, {"extensions"})
    _validate_extensions(result.get("extensions"))
    if result["protocol_major"] != 1 or not _is_int(result["protocol_major"]):
        raise ProtocolError("malformed initialize result")
    if not _is_int(result["protocol_minor"]) or result["protocol_minor"] < 0:
        raise ProtocolError("malformed initialize result")
    engine = result["engine_version"]
    revision = result["policy_revision"]
    if not isinstance(engine, str) or not (1 <= len(engine.encode("utf-8")) <= 128):
        raise ProtocolError("malformed initialize result")
    if not isinstance(revision, str) or not (1 <= len(revision.encode("utf-8")) <= 256):
        raise ProtocolError("malformed initialize result")
    if not _valid_id_list(result["effective_controls"], _RULE_ID_PATTERN):
        raise ProtocolError("malformed initialize result")
    gaps = result["gaps"]
    if not isinstance(gaps, list) or len(gaps) > 64:
        raise ProtocolError("malformed initialize result")
    for gap in gaps:
        if not isinstance(gap, dict):
            raise ProtocolError("malformed initialize result")
        _require_keys(gap, {"rule_id", "scope", "missing"})
        if not isinstance(gap["rule_id"], str) or not _RULE_ID_PATTERN.match(gap["rule_id"]):
            raise ProtocolError("malformed initialize result")
        if not isinstance(gap["scope"], str) or not _SCOPE_PATTERN.match(gap["scope"]):
            raise ProtocolError("malformed initialize result")
        missing = gap["missing"]
        if (
            not isinstance(missing, list)
            or not (1 <= len(missing) <= 4)
            or not all(isinstance(v, str) and v in _CAPABILITY_FLAGS for v in missing)
            or len(set(missing)) != len(missing)
        ):
            raise ProtocolError("malformed initialize result")


def _validate_evaluate_result(method_params: dict[str, Any], result: Any) -> None:
    if not isinstance(result, dict):
        raise ProtocolError("malformed evaluate result")
    base = {"event_id", "decision", "coverage", "rule_ids", "risk_ids", "reason_code"}
    decision = result.get("decision")
    if decision not in _DECISIONS:
        raise ProtocolError("malformed evaluate result")
    if decision == "redact":
        required = base | {"replacements"}
    elif decision == "request_approval":
        required = base | {"approval_ref", "expires_at"}
    else:
        required = base
    _require_keys(result, required, {"extensions"})
    _validate_extensions(result.get("extensions"))
    if (
        not isinstance(result["event_id"], str)
        or result["event_id"] != method_params.get("event_id")
        or not _ID_PATTERN.match(result["event_id"])
    ):
        raise ProtocolError("malformed evaluate result")
    if result["coverage"] not in _COVERAGES:
        raise ProtocolError("malformed evaluate result")
    if not _valid_id_list(result["rule_ids"], _RULE_ID_PATTERN):
        raise ProtocolError("malformed evaluate result")
    if not _valid_id_list(result["risk_ids"], _RISK_ID_PATTERN):
        raise ProtocolError("malformed evaluate result")
    if not isinstance(result["reason_code"], str) or not _REASON_PATTERN.match(result["reason_code"]):
        raise ProtocolError("malformed evaluate result")
    stage = method_params.get("stage")
    if decision == "redact" and stage != "before_transfer":
        raise ProtocolError("malformed evaluate result")
    if decision == "request_approval" and stage != "before_tool":
        raise ProtocolError("malformed evaluate result")
    if decision == "redact":
        replacements = result["replacements"]
        if not isinstance(replacements, list) or not (1 <= len(replacements) <= 256):
            raise ProtocolError("malformed evaluate result")
        fields = method_params.get("fields")
        by_path: dict[str, dict[str, Any]] = {}
        if isinstance(fields, list):
            for field in fields:
                if isinstance(field, dict) and isinstance(field.get("path"), str):
                    by_path[field["path"]] = field
        seen: set[str] = set()
        for repl in replacements:
            if not isinstance(repl, dict):
                raise ProtocolError("malformed evaluate result")
            _require_keys(repl, {"path", "value"})
            path = repl["path"]
            if not isinstance(path, str) or not isinstance(repl["value"], str):
                raise ProtocolError("malformed evaluate result")
            field = by_path.get(path)
            if field is None or field.get("kind") != "free_text" or path in seen:
                raise ProtocolError("malformed evaluate result")
            seen.add(path)
    if decision == "request_approval":
        if not isinstance(result["approval_ref"], str) or not _APPROVAL_REF_PATTERN.match(result["approval_ref"]):
            raise ProtocolError("malformed evaluate result")
        if not isinstance(result["expires_at"], str) or not _EXPIRES_PATTERN.match(result["expires_at"]):
            raise ProtocolError("malformed evaluate result")


def _validate_result(method: str, params: dict[str, Any], result: Any) -> None:
    if method == "initialize":
        _validate_initialize_result(result)
    elif method == "evaluate":
        _validate_evaluate_result(params, result)
    elif method == "outcome":
        if not isinstance(result, dict):
            raise ProtocolError("malformed outcome result")
        _require_keys(result, {"recorded"}, {"extensions"})
        _validate_extensions(result.get("extensions"))
        if result["recorded"] is not True:
            raise ProtocolError("malformed outcome result")
    elif method == "shutdown":
        if not isinstance(result, dict):
            raise ProtocolError("malformed shutdown result")
        _require_keys(result, {"closed"}, {"extensions"})
        _validate_extensions(result.get("extensions"))
        if result["closed"] is not True:
            raise ProtocolError("malformed shutdown result")
    else:
        raise ProtocolError("malformed reply")


def _validate_capabilities(capabilities: Any) -> None:
    if not isinstance(capabilities, dict):
        raise HeawoodError("invalid capabilities")
    keys = set(capabilities.keys())
    if not keys.issubset({"before_transfer", "before_tool", "before_retrieval"}):
        raise HeawoodError("invalid capabilities")
    allowed_channels = {"prompt", "model_input", "model_output", "tool_arguments", "tool_result", "user_output"}
    if "before_tool" in capabilities and not _valid_flags(capabilities["before_tool"], {"inspect", "block", "approve", "observe_outcome"}):
        raise HeawoodError("invalid capabilities")
    if "before_retrieval" in capabilities and not _valid_flags(capabilities["before_retrieval"], {"inspect", "block", "observe_outcome"}):
        raise HeawoodError("invalid capabilities")
    if "before_transfer" in capabilities:
        bt = capabilities["before_transfer"]
        if not isinstance(bt, dict) or not set(bt.keys()).issubset(allowed_channels):
            raise HeawoodError("invalid capabilities")
        for flags in bt.values():
            if not _valid_flags(flags, {"inspect", "block", "rewrite"}):
                raise HeawoodError("invalid capabilities")


def _valid_flags(value: Any, allowed: set[str]) -> bool:
    if not isinstance(value, list) or len(value) != len(set(value)):
        return False
    if not all(isinstance(v, str) and v in allowed for v in value):
        return False
    if any(v in {"block", "rewrite", "approve", "observe_outcome"} for v in value) and "inspect" not in value:
        return False
    return True


class _Pending:
    def __init__(self, method: str = "", params: dict[str, Any] | None = None) -> None:
        self.event = threading.Event()
        self.result: Any = None
        self.error: BaseException | None = None
        self.method = method
        self.params = params or {}


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _reject_constant(_value: str) -> Any:
    raise ValueError("non-finite number")


def _parse_reply_line(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_FRAME_BYTES:
        raise ProtocolError("malformed frame")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ProtocolError("malformed frame")
    _check_surrogates(raw)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("malformed frame") from exc
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
            parse_float=_parse_float,
        )
    except Exception as exc:
        raise ProtocolError("malformed frame") from exc
    if not isinstance(value, dict):
        raise ProtocolError("malformed frame")
    _check_depth(value)
    return value


def _parse_rpc_error(raw: Any) -> RPCError:
    if not isinstance(raw, dict):
        raise ProtocolError("malformed error reply")
    _require_keys(raw, {"code", "message", "data"})
    code = raw["code"]
    message = raw["message"]
    data = raw["data"]
    if type(code) is not int or code not in _ERROR_CONTRACT or not isinstance(message, str) or not isinstance(data, dict):
        raise ProtocolError("malformed error reply")
    expected_message, expected_retryable = _ERROR_CONTRACT[code]
    if message != expected_message:
        raise ProtocolError("malformed error reply")
    _require_keys(data, {"retryable", "rule_ids"})
    retryable = data["retryable"]
    rule_ids = data["rule_ids"]
    if type(retryable) is not bool or retryable is not expected_retryable:
        raise ProtocolError("malformed error reply")
    if not _valid_id_list(rule_ids, _RULE_ID_PATTERN):
        raise ProtocolError("malformed error reply")
    return RPCError(code, message, retryable, list(rule_ids))


class Client:
    """Thin synchronous JSON-RPC client. Use as a context manager or call close()."""

    def __init__(
        self,
        binary: str,
        *,
        args: list[str] | None = None,
        policy: str | None = None,
        state: str | None = None,
        profile: str | None = None,
        startup_timeout: float = 5.0,
        evaluation_timeout: float = 2.0,
        drain_timeout: float = 1.0,
        max_outstanding: int = 64,
    ) -> None:
        if not binary or not os.path.isfile(binary):
            raise MissingBinaryError("worker executable not found")
        self._binary = os.path.abspath(binary)
        if args is None:
            args = ["guard", "serve"]
            if policy is not None:
                args += ["--policy", policy]
            if state is not None:
                args += ["--state", state]
            if profile is not None:
                args += ["--profile", profile]
        self._args = list(args)
        self.startup_timeout = startup_timeout
        self.evaluation_timeout = evaluation_timeout
        self.drain_timeout = drain_timeout
        self._max_outstanding = max_outstanding
        try:
            self._proc = subprocess.Popen(
                [self._binary, *self._args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=-1,
            )
        except OSError as exc:
            raise LaunchError("could not launch worker") from exc
        if self._proc.stdin is None or self._proc.stdout is None:
            self._kill_and_reap()
            raise LaunchError("could not open worker pipes")

        self._mu = threading.RLock()
        self._cleanup_lock = threading.Lock()
        self._write_queue: "queue.Queue[Any]" = queue.Queue()
        self._writer_stopped = False
        self._pending: dict[str, _Pending] = {}
        self._canceled: set[str] = set()
        self._seen_ids: set[str] = set()
        self._next_id = 0
        self._failed: BaseException | None = None
        self._closing = False
        self._closed = False
        self._initialized = False
        self._shutdown_done = False
        self._capabilities: dict[str, Any] | None = None
        self._run_by_event: dict[str, str] = {}
        self._writer = threading.Thread(target=self._writer_loop, daemon=True)
        self._writer.start()
        self._reader = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader.start()

    @property
    def pid(self) -> int:
        return self._proc.pid

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    # Lifecycle methods

    def initialize(
        self,
        adapter: str = "strands-python",
        adapter_version: str = "0.1.0",
        capabilities: dict[str, Any] | None = None,
        protocol_minor: int = 0,
    ) -> dict[str, Any]:
        if capabilities is None:
            capabilities = {
                "before_transfer": {
                    "model_input": ["inspect", "rewrite", "block"],
                    "model_output": ["inspect", "rewrite", "block"],
                },
                "before_tool": ["inspect", "block", "approve", "observe_outcome"],
                "before_retrieval": ["inspect", "block"],
            }
        _validate_capabilities(capabilities)
        params = {
            "protocol_major": 1,
            "protocol_minor": protocol_minor,
            "adapter": adapter,
            "adapter_version": adapter_version,
            "capabilities": capabilities,
        }
        result = self.request("initialize", params, timeout=self.startup_timeout)
        if not isinstance(result, dict):
            raise ProtocolError("malformed initialize result")
        self._initialized = True
        self._capabilities = dict(result)
        return result

    def capabilities(self) -> dict[str, Any] | None:
        if self._capabilities is None:
            return None
        return dict(self._capabilities)

    def evaluate(self, event: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
        result = self.request("evaluate", event, timeout=timeout or self.evaluation_timeout)
        if not isinstance(result, dict):
            raise ProtocolError("malformed evaluate result")
        event_id = event.get("event_id")
        run_id = event.get("run_id")
        if isinstance(event_id, str) and isinstance(run_id, str):
            with self._mu:
                self._run_by_event[event_id] = run_id
        return result

    def outcome(
        self,
        event_id: str,
        status: str,
        *,
        run_id: str | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if run_id is None:
            with self._mu:
                run_id = self._run_by_event.get(event_id)
        if run_id is None:
            raise HeawoodError("unknown event run")
        result = self.request(
            "outcome",
            {"run_id": run_id, "event_id": event_id, "status": status},
            timeout=timeout or self.evaluation_timeout,
        )
        if not isinstance(result, dict):
            raise ProtocolError("malformed outcome result")
        return result

    def close(self) -> None:
        with self._mu:
            if self._closed:
                return
            self._closing = True
            failed = self._failed
            initialized = self._initialized

        if failed is not None:
            self._kill_and_reap()
            self._join_reader()
            with self._mu:
                self._closed = True
            return

        if initialized and not self._shutdown_done:
            try:
                result = self._send_request(
                    "shutdown",
                    {},
                    timeout=self.drain_timeout,
                    allow_closing=True,
                )
                if not isinstance(result, dict) or result.get("closed") is not True:
                    raise ProtocolError("malformed shutdown result")
            except BaseException:
                # Unresponsive or failed shutdown: kill and reap below.
                pass
        self._close_stdin()
        self._wait_or_reap(self.drain_timeout)
        self._stop_writer()
        self._join_writer()
        self._join_reader()
        with self._mu:
            self._closed = True

    # Request path

    def request(self, method: str, params: dict[str, Any], *, timeout: float | None = None) -> Any:
        return self._send_request(method, params, timeout=timeout, request_id=None)

    def call(self, request: dict[str, Any], *, timeout: float | None = None) -> Any:
        """Send a complete request object, preserving its id and method."""
        if not isinstance(request, dict):
            raise HeawoodError("request must be an object")
        method = request.get("method")
        params = request.get("params", {})
        request_id = request.get("id")
        if (
            not isinstance(method, str)
            or not isinstance(params, dict)
            or not isinstance(request_id, str)
            or not _ID_PATTERN.match(request_id)
            or request.get("jsonrpc") != "2.0"
        ):
            raise HeawoodError("invalid request object")
        return self._send_request(
            method,
            params,
            timeout=timeout,
            request_id=request_id,
            raw_request=request,
        )

    def _send_request(
        self,
        method: str,
        params: dict[str, Any],
        *,
        timeout: float | None,
        allow_closing: bool = False,
        request_id: str | None = None,
        raw_request: dict[str, Any] | None = None,
    ) -> Any:
        pending = _Pending(method, params)
        with self._mu:
            if self._closed:
                raise ClosedError("client closed")
            if self._failed is not None:
                raise self._failed
            if self._closing and not allow_closing:
                raise ClosedError("client closing")
            if request_id is None:
                while True:
                    self._next_id += 1
                    candidate = f"q{self._next_id}"
                    if candidate not in self._seen_ids:
                        request_id = candidate
                        break
            if request_id in self._seen_ids:
                raise HeawoodError("duplicate request id")
            if len(self._pending) >= self._max_outstanding:
                raise OverloadedError("too many outstanding calls")
            self._seen_ids.add(request_id)
            self._pending[request_id] = pending

        if raw_request is None:
            raw_request = {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": params,
            }
        try:
            encoded = json.dumps(
                raw_request,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            with self._mu:
                self._pending.pop(request_id, None)
            raise HeawoodError("request is not valid JSON") from exc
        if len(encoded) > MAX_FRAME_BYTES:
            with self._mu:
                self._pending.pop(request_id, None)
            raise HeawoodError("request frame too large")

        wait_for = self.evaluation_timeout if timeout is None else timeout
        deadline = time.monotonic() + wait_for
        job = {"data": encoded + b"\n", "event": threading.Event(), "error": None}
        self._write_queue.put(job)
        if not job["event"].wait(max(0.0, deadline - time.monotonic())):
            timeout_error = HeawoodTimeoutError("call timed out")
            self._fail(timeout_error)
            raise timeout_error
        if job["error"] is not None:
            with self._mu:
                self._pending.pop(request_id, None)
            self._fail(job["error"])
            raise job["error"]
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not pending.event.wait(remaining):
            with self._mu:
                still = self._pending.pop(request_id, None) is not None
                if still:
                    self._canceled.add(request_id)
            timeout_error = HeawoodTimeoutError("call timed out")
            # A timeout abandons the session and reaps the worker.
            self._fail(timeout_error)
            raise timeout_error
        if pending.error is not None:
            raise pending.error
        if (
            method == "shutdown"
            and isinstance(pending.result, dict)
            and pending.result.get("closed") is True
        ):
            self._shutdown_done = True
        return pending.result

    # Reader and failure paths

    def _writer_loop(self) -> None:
        while True:
            job = self._write_queue.get()
            if job is None:
                return
            with self._mu:
                failed = self._failed
            if failed is not None:
                job["error"] = failed
                job["event"].set()
                continue
            error = None
            try:
                self._proc.stdin.write(job["data"])
                self._proc.stdin.flush()
            except Exception:
                with self._mu:
                    failed = self._failed
                error = failed if failed is not None else WorkerError("worker pipe failed")
            if error is not None:
                job["error"] = error
            job["event"].set()

    def _stop_writer(self) -> None:
        if not self._writer_stopped:
            self._writer_stopped = True
            self._write_queue.put(None)

    def _join_writer(self) -> None:
        self._stop_writer()
        if self._writer.is_alive() and threading.current_thread() is not self._writer:
            self._writer.join(timeout=2.0)

    def _reader_loop(self) -> None:
        stdout = self._proc.stdout
        assert stdout is not None
        while True:
            try:
                line = stdout.readline(MAX_FRAME_BYTES + 2)
            except Exception as exc:
                self._fail(ProtocolError("malformed frame"))
                return
            if not line:
                with self._mu:
                    failed = self._failed is not None
                    closing = self._closing
                if not failed and not closing:
                    self._fail(WorkerError("worker stopped"))
                return
            if len(line) > MAX_FRAME_BYTES + 1 or not line.endswith(b"\n"):
                self._fail(ProtocolError("malformed frame"))
                return
            try:
                self._handle_reply(_parse_reply_line(line[:-1]))
            except BaseException as exc:
                if not isinstance(exc, HeawoodError):
                    exc = ProtocolError("malformed reply")
                self._fail(exc)
                return

    def _handle_reply(self, obj: dict[str, Any]) -> None:
        if obj.get("jsonrpc") != "2.0":
            raise ProtocolError("malformed reply")
        has_result = "result" in obj
        has_error = "error" in obj
        if has_result == has_error:
            raise ProtocolError("malformed reply")
        request_id = obj.get("id")
        if not isinstance(request_id, str) or not _ID_PATTERN.match(request_id):
            raise ProtocolError("malformed reply id")
        with self._mu:
            pending = self._pending.pop(request_id, None)
            if pending is None:
                if request_id in self._canceled:
                    return
                raise ProtocolError("reply for unknown id")
        try:
            if has_error:
                pending.error = _parse_rpc_error(obj.get("error"))
            else:
                result = obj.get("result")
                _validate_result(pending.method, pending.params, result)
                pending.result = result
        except BaseException as exc:
            if not isinstance(exc, HeawoodError):
                exc = ProtocolError("malformed reply")
            pending.error = exc
            pending.event.set()
            raise exc
        pending.event.set()
        if isinstance(pending.error, RPCError) and pending.error.code in (-32700, -32600, -32603):
            self._fail(pending.error)

    def _fail(self, error: BaseException) -> None:
        with self._mu:
            if self._failed is not None:
                return
            self._failed = error
            pending = list(self._pending.values())
            self._pending.clear()
            self._closing = True
        for waiter in pending:
            waiter.error = error
            waiter.event.set()
        self._kill_and_reap()

    def _close_stdin(self) -> None:
        try:
            if self._proc.stdin is not None:
                self._proc.stdin.close()
        except OSError:
            pass

    def _kill_and_reap(self) -> None:
        with self._cleanup_lock:
            if self._proc.poll() is None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=0.2)
                except Exception:
                    try:
                        self._proc.kill()
                    except OSError:
                        pass
                    try:
                        self._proc.wait(timeout=2.0)
                    except Exception:
                        pass
            else:
                try:
                    self._proc.wait(timeout=0)
                except Exception:
                    pass
            # Killing the worker unblocks a writer that was stuck on a full pipe.
            self._join_writer()
            self._close_stdin()

    def _wait_or_reap(self, grace: float) -> None:
        with self._cleanup_lock:
            if self._proc.poll() is None:
                try:
                    self._proc.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    pass
            if self._proc.poll() is None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=0.2)
                except Exception:
                    pass
            if self._proc.poll() is None:
                try:
                    self._proc.kill()
                except OSError:
                    pass
                try:
                    self._proc.wait(timeout=2.0)
                except Exception:
                    pass

    def _join_reader(self) -> None:
        if self._reader.is_alive() and threading.current_thread() is not self._reader:
            self._reader.join(timeout=2.0)


def is_process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
