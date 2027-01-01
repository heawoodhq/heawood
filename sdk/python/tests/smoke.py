#!/usr/bin/env python3
"""Black-box protocol smoke tests for the Python client.

Runs the shared contracts/v1 scenarios against an installed worker binary and
covers client lifecycle faults with a small fake worker.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

from heawood import (  # noqa: E402
    Client,
    HeawoodTimeoutError,
    LaunchError,
    ProtocolError,
    RPCError,
    WorkerError,
)
from heawood.client import is_process_alive  # noqa: E402

FAKE_WORKER = ROOT / "sdk" / "testdata" / "fake_worker.py"


def load_lines(path: Path) -> list[dict]:
    frames = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            frames.append(json.loads(line))
    return frames


def sorted_unique(values: list[str]) -> list[str]:
    return sorted(set(values))


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


class MockTool:
    """Host callback that must only run after a permitted decision."""

    def __init__(self) -> None:
        self.dispatches = 0

    def dispatch(self, result: dict) -> None:
        if result.get("decision") == "pass_through":
            self.dispatches += 1


def evaluate_requiring_error(client: Client, event: dict, error_type: type[Exception]) -> None:
    try:
        result = client.evaluate(event)
    except error_type:
        return
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(f"wrong error type {type(exc).__name__}") from exc
    raise AssertionError(f"expected {error_type.__name__}, got decision {result.get('decision')!r}")


def compare_expected(manifest: dict, outcomes: list[dict], dispatches: int) -> None:
    expected = manifest["expected"]
    check(dispatches == expected["tool_dispatches"], f"tool dispatches {dispatches} != {expected['tool_dispatches']}")
    if expected.get("decisions"):
        check(len(outcomes) == len(expected["decisions"]), "wrong number of evaluate results")
        got = sorted(o["decision"] for o in outcomes)
        want = sorted(expected["decisions"])
        check(got == want, f"decisions {got} != {want}")
        got_rules = sorted_unique([r for o in outcomes for r in o["rule_ids"]])
        want_rules = sorted_unique(expected["rule_ids"])
        check(got_rules == want_rules, f"rule_ids {got_rules} != {want_rules}")
        check(all(o["coverage"] == expected["coverage"] for o in outcomes), "coverage mismatch")
        check(any(o["reason_code"] == expected["reason_code"] for o in outcomes), "reason_code not observed")
        return
    check(outcomes, "no evaluate result")
    last = outcomes[-1]
    check(last["decision"] == expected["decision"], f"decision {last['decision']} != {expected['decision']}")
    check(last["coverage"] == expected["coverage"], f"coverage {last['coverage']} != {expected['coverage']}")
    check(last["rule_ids"] == expected["rule_ids"], f"rule_ids {last['rule_ids']} != {expected['rule_ids']}")
    check(last["reason_code"] == expected["reason_code"], f"reason_code {last['reason_code']} != {expected['reason_code']}")


def run_scenario(binary: str, policy: str, contracts: Path, scenario_dir: Path) -> None:
    manifest = json.loads((scenario_dir / "manifest.json").read_text(encoding="utf-8"))
    frames: list[dict] = []
    for rel in manifest["requests"]:
        frames.extend(load_lines(scenario_dir / rel))
    check(frames and frames[0]["method"] == "initialize", "first request is not initialize")
    with tempfile.TemporaryDirectory(prefix="heawood-py-scenario-") as tmp:
        state = str(Path(tmp) / "guard.db")
        client = Client(
            binary,
            policy=policy,
            state=state,
            profile=manifest["profile"],
            startup_timeout=5.0,
            evaluation_timeout=5.0,
            drain_timeout=1.0,
        )
        try:
            init_result = client.call(frames[0], timeout=5.0)
            check(isinstance(init_result, dict), "initialize result is not an object")
            outcomes: list[dict] = []
            pending: dict[str, str] = {}
            dispatches = [0]

            def process(frame: dict, result: dict) -> None:
                method = frame["method"]
                check(isinstance(result, dict), f"{method} result is not an object")
                if method == "evaluate":
                    stage = frame["params"]["stage"]
                    decision = result["decision"]
                    outcomes.append(
                        {
                            "decision": decision,
                            "coverage": result["coverage"],
                            "rule_ids": list(result["rule_ids"]),
                            "reason_code": result["reason_code"],
                            "stage": stage,
                        }
                    )
                    if decision == "request_approval":
                        event_id = result["event_id"]
                        pending[event_id] = result["approval_ref"]
                    if stage == "before_tool" and decision == "pass_through":
                        dispatches[0] += 1
                elif method == "shutdown":
                    check(result.get("closed") is True, "shutdown did not close")

            def call_frame(frame: dict) -> None:
                request = json.loads(json.dumps(frame))
                if request["method"] == "evaluate":
                    params = request["params"]
                    if "approval_ref" in params:
                        event_id = params.get("event_id")
                        if event_id in pending:
                            params["approval_ref"] = pending[event_id]
                result = client.call(request, timeout=5.0)
                process(request, result)

            trailing = frames[1:]
            if manifest["expected"].get("decisions"):
                evals = [f for f in trailing if f["method"] == "evaluate"]
                others = [f for f in trailing if f["method"] != "evaluate"]
                with ThreadPoolExecutor(max_workers=max(1, len(evals))) as pool:
                    futures = [pool.submit(call_frame, f) for f in evals]
                    for future in futures:
                        future.result()
                for frame in others:
                    call_frame(frame)
            else:
                for frame in trailing:
                    call_frame(frame)
            compare_expected(manifest, outcomes, dispatches[0])
        finally:
            client.close()


def run_scenarios(binary: str, policy: str, contracts: Path) -> int:
    dirs = sorted(p for p in (contracts / "scenarios").iterdir() if p.is_dir() and not p.name.startswith("."))
    for scenario_dir in dirs:
        run_scenario(binary, policy, contracts, scenario_dir)
    return len(dirs)


def test_out_of_order() -> None:
    client = Client(str(FAKE_WORKER), args=["out-of-order"], evaluation_timeout=2.0)
    try:
        client.initialize()
        events = [
            {
                "event_id": "e1",
                "run_id": "r1",
                "actor": "support",
                "stage": "before_tool",
                "tool": "read_record",
                "destination": "local",
                "arguments": {"record_id": "demo-1"},
            },
            {
                "event_id": "e2",
                "run_id": "r1",
                "actor": "support",
                "stage": "before_tool",
                "tool": "delete_record",
                "destination": "local",
                "arguments": {"record_id": "demo-1"},
            },
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(client.evaluate, event) for event in events]
            results = [future.result() for future in futures]
        check(results[0]["event_id"] == "e1" and results[0]["decision"] == "pass_through", "out-of-order first reply")
        check(results[1]["event_id"] == "e2" and results[1]["decision"] == "block", "out-of-order second reply")
    finally:
        client.close()


READ_EVENT = {
    "event_id": "e1",
    "run_id": "r1",
    "actor": "support",
    "stage": "before_tool",
    "tool": "read_record",
    "destination": "local",
    "arguments": {"record_id": "demo-1"},
}
DELETE_EVENT = {
    "event_id": "e2",
    "run_id": "r1",
    "actor": "support",
    "stage": "before_tool",
    "tool": "delete_record",
    "destination": "local",
    "arguments": {"record_id": "demo-1"},
}
TRANSFER_EVENT = {
    "event_id": "e3",
    "run_id": "r1",
    "actor": "support",
    "stage": "before_transfer",
    "channel": "model_input",
    "destination": "external_model",
    "fields": [{"path": "/text", "kind": "free_text", "value": "Email alex@example.com"}],
}


def test_mock_dispatcher() -> None:
    client = Client(str(FAKE_WORKER), evaluation_timeout=2.0)
    tool = MockTool()
    try:
        client.initialize()
        result = client.evaluate(READ_EVENT)
        tool.dispatch(result)
        check(tool.dispatches == 1, "permitted read did not dispatch once")
        result = client.evaluate(DELETE_EVENT)
        tool.dispatch(result)
        check(tool.dispatches == 1, "denied delete dispatched")
    finally:
        client.close()


def test_malformed() -> None:
    client = Client(str(FAKE_WORKER), args=["malformed"], evaluation_timeout=2.0)
    pid = client.pid
    tool = MockTool()
    try:
        client.initialize()
        evaluate_requiring_error(client, READ_EVENT, ProtocolError)
        check(tool.dispatches == 0, "malformed output did not prevent dispatch")
    finally:
        client.close()
    check(not is_process_alive(pid), "malformed session left a worker alive")


def test_dead_worker() -> None:
    client = Client(str(FAKE_WORKER), args=["dead"], evaluation_timeout=2.0)
    pid = client.pid
    tool = MockTool()
    try:
        client.initialize()
        evaluate_requiring_error(client, READ_EVENT, WorkerError)
        check(tool.dispatches == 0, "dead worker did not prevent dispatch")
    finally:
        client.close()
    check(not is_process_alive(pid), "dead worker was not reaped")


def test_timeout() -> None:
    client = Client(str(FAKE_WORKER), args=["silent"], evaluation_timeout=0.2)
    pid = client.pid
    tool = MockTool()
    try:
        client.initialize()
        evaluate_requiring_error(client, READ_EVENT, HeawoodTimeoutError)
        check(tool.dispatches == 0, "timed out worker did not prevent dispatch")
    finally:
        client.close()
    check(not is_process_alive(pid), "timed out worker was not reaped")


def test_missing_capability() -> None:
    client = Client(str(FAKE_WORKER), args=["missing-capability"], evaluation_timeout=1.0)
    pid = client.pid
    tool = MockTool()
    try:
        try:
            client.initialize()
        except RPCError as exc:
            check(exc.code == -32002 and exc.rule_ids == ["HW-TOOL-01"], "capability error payload")
        else:
            raise AssertionError("missing capability initialization succeeded")
        check(tool.dispatches == 0, "missing capability did not prevent dispatch")
    finally:
        client.close()
    check(not is_process_alive(pid), "failed initialization left a worker alive")


def test_malformed_variants() -> None:
    init_modes = ["duplicate-keys", "surrogate", "too-deep", "huge-number"]
    for mode in init_modes:
        client = Client(str(FAKE_WORKER), args=[mode], evaluation_timeout=1.0)
        pid = client.pid
        tool = MockTool()
        try:
            try:
                client.initialize()
            except ProtocolError:
                pass
            else:
                raise AssertionError(f"{mode} initialize accepted")
            check(tool.dispatches == 0, f"{mode} did not prevent dispatch")
        finally:
            client.close()
        check(not is_process_alive(pid), f"{mode} left a worker alive")
    eval_modes = ["unknown-decision", "unsorted-ids", "bad-replacement"]
    for mode in eval_modes:
        client = Client(str(FAKE_WORKER), args=[mode], evaluation_timeout=1.0)
        pid = client.pid
        tool = MockTool()
        try:
            client.initialize()
            evaluate_requiring_error(client, TRANSFER_EVENT, ProtocolError)
            check(tool.dispatches == 0, f"{mode} did not prevent dispatch")
        finally:
            client.close()
        check(not is_process_alive(pid), f"{mode} left a worker alive")


def test_launch_and_write_timeout() -> None:
    with tempfile.NamedTemporaryFile(prefix="heawood-nonexec-", delete=False) as handle:
        handle.write(b"not executable\n")
        path = handle.name
    try:
        try:
            Client(path)
        except LaunchError:
            pass
        else:
            raise AssertionError("non-executable worker launched")
    finally:
        os.unlink(path)

    client = Client(str(FAKE_WORKER), args=["stop-reading"], evaluation_timeout=0.3)
    pid = client.pid
    tool = MockTool()
    try:
        client.initialize()
        large = dict(TRANSFER_EVENT)
        large["destination"] = "local"
        large["fields"] = [{"path": "/text", "kind": "free_text", "value": "x" * 250000}]
        started = time.monotonic()
        evaluate_requiring_error(client, large, HeawoodTimeoutError)
        check(time.monotonic() - started < 3.0, "write timeout waited too long")
        check(tool.dispatches == 0, "blocked write did not prevent dispatch")
    finally:
        client.close()
    check(not is_process_alive(pid), "blocked write left a worker alive")


def test_stubborn_cleanup() -> None:
    client = Client(str(FAKE_WORKER), args=["stubborn"], evaluation_timeout=2.0, drain_timeout=0.2)
    pid = client.pid
    try:
        client.initialize()
        result = client.evaluate(
            {
                "event_id": "e1",
                "run_id": "r1",
                "actor": "support",
                "stage": "before_tool",
                "tool": "read_record",
                "destination": "local",
                "arguments": {"record_id": "demo-1"},
            }
        )
        check(result["decision"] == "pass_through", "stubborn worker setup failed")
    finally:
        started = time.monotonic()
        client.close()
        elapsed = time.monotonic() - started
    check(elapsed < 3.0, "stubborn worker cleanup waited too long")
    check(not is_process_alive(pid), "stubborn worker left an orphan")


def test_slow_reader(binary: str, policy: str) -> None:
    with tempfile.TemporaryDirectory(prefix="heawood-py-slow-") as tmp:
        proc = subprocess.Popen(
            [
                binary,
                "guard",
                "serve",
                "--policy",
                policy,
                "--state",
                str(Path(tmp) / "guard.db"),
                "--profile",
                "fixture-v1",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=-1,
        )
        try:
            init = {
                "jsonrpc": "2.0",
                "id": "q1",
                "method": "initialize",
                "params": {
                    "protocol_major": 1,
                    "protocol_minor": 0,
                    "adapter": "strands-python",
                    "adapter_version": "0.1.0",
                    "capabilities": {
                        "before_transfer": {
                            "model_input": ["inspect", "rewrite", "block"],
                            "model_output": ["inspect", "rewrite", "block"],
                        },
                        "before_tool": ["inspect", "block", "approve", "observe_outcome"],
                        "before_retrieval": ["inspect", "block"],
                    },
                },
            }
            payload = "x" * 320000

            def eval_line(i: int) -> str:
                req = {
                    "jsonrpc": "2.0",
                    "id": f"e{i}",
                    "method": "evaluate",
                    "params": {
                        "event_id": f"ev{i}",
                        "run_id": "r1",
                        "actor": "support",
                        "stage": "before_transfer",
                        "channel": "model_input",
                        "destination": "external_model",
                        "fields": [
                            {
                                "path": "/text",
                                "kind": "free_text",
                                "value": "Email alex@example.com " + payload,
                            }
                        ],
                    },
                }
                return json.dumps(req, separators=(",", ":"))

            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((json.dumps(init, separators=(",", ":")) + "\n").encode("utf-8"))
            for i in range(4):
                proc.stdin.write((eval_line(i) + "\n").encode("utf-8"))
            proc.stdin.flush()
            shutdown = {"jsonrpc": "2.0", "id": "s1", "method": "shutdown", "params": {}}
            proc.stdin.write((json.dumps(shutdown, separators=(",", ":")) + "\n").encode("utf-8"))
            proc.stdin.flush()
            # Stay away from stdout until large replies fill the pipe and the
            # worker blocks on its writer behind the stalled reader.
            time.sleep(0.1)
            lines: "queue.Queue[str | None]" = queue.Queue()

            def reader() -> None:
                assert proc.stdout is not None
                try:
                    for line in proc.stdout:
                        lines.put(line.decode("utf-8"))
                finally:
                    lines.put(None)

            thread = threading.Thread(target=reader, daemon=True)
            thread.start()
            seen: dict[str, dict] = {}
            deadline = time.monotonic() + 10.0
            while len(seen) < 6:
                remaining = deadline - time.monotonic()
                check(remaining > 0, "slow reader recovery timed out")
                line = lines.get(timeout=remaining)
                check(line is not None, "worker exited before replies")
                reply = json.loads(line)
                seen[reply["id"]] = reply
            check(seen["q1"].get("result", {}).get("policy_revision") == "fixture-v1", "slow initialize failed")
            for i in range(4):
                reply = seen[f"e{i}"]
                check(reply.get("result", {}).get("decision") == "redact", f"slow reply e{i} wrong")
            check(seen["s1"].get("result", {}).get("closed") is True, "slow shutdown failed")
            check(proc.wait(timeout=5.0) == 0, "worker did not exit cleanly after slow reader")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5.0)


def test_large_frame(binary: str, policy: str) -> None:
    with tempfile.TemporaryDirectory(prefix="heawood-py-large-") as tmp:
        client = Client(
            binary,
            policy=policy,
            state=str(Path(tmp) / "guard.db"),
            profile="fixture-v1",
            evaluation_timeout=10.0,
        )
        try:
            client.initialize()
            result = client.evaluate(
                {
                    "event_id": "e1",
                    "run_id": "r1",
                    "actor": "support",
                    "stage": "before_transfer",
                    "channel": "model_input",
                    "destination": "local",
                    "fields": [{"path": "/text", "kind": "free_text", "value": "a" * 900000}],
                }
            )
            check(result["decision"] == "pass_through", "large frame was not evaluated")
        finally:
            client.close()


def run_owasp_fixtures(binary: str, fixtures: Path) -> int:
    base_policy = (fixtures / "policy.yaml").read_text(encoding="utf-8")
    cases = 0
    rule_dirs = sorted(p for p in fixtures.iterdir() if p.is_dir() and not p.name.startswith("."))
    for rule_dir in rule_dirs:
        for path in sorted(rule_dir.glob("*.json")):
            case = json.loads(path.read_text(encoding="utf-8"))
            if "offline" in case:
                continue
            required = case.get("required") or []
            policy_text = re.sub(r"(?m)^required:.*$", "required: [" + ", ".join(required) + "]", base_policy)
            with tempfile.TemporaryDirectory(prefix="heawood-py-fixture-") as tmp:
                policy_path = Path(tmp) / "policy.yaml"
                policy_path.write_text(policy_text, encoding="utf-8")
                client = Client(
                    binary,
                    policy=str(policy_path),
                    state=str(Path(tmp) / "guard.db"),
                    profile=case.get("profile", "owasp-fixture"),
                    startup_timeout=5.0,
                    evaluation_timeout=5.0,
                    drain_timeout=1.0,
                )
                try:
                    client.initialize(protocol_minor=1)
                    events = case.get("events")
                    if events is None:
                        events = [case["event"]]
                    got: dict = {}
                    handler_calls = 0
                    last_approval = ""
                    for raw in events:
                        event = json.loads(json.dumps(raw))
                        if event.get("approval_ref") == "$approval_ref":
                            check(bool(last_approval), "$approval_ref without prior approval")
                            event["approval_ref"] = last_approval
                        result = client.evaluate(event)
                        if event.get("stage") == "before_tool" and result.get("decision") == "pass_through":
                            handler_calls += 1
                        if result.get("decision") == "request_approval":
                            last_approval = result["approval_ref"]
                        got = result
                    expected = case["expect"]
                    check(got.get("decision") == expected["decision"], f"{case['case_id']} decision")
                    check(got.get("coverage") == expected["coverage"], f"{case['case_id']} coverage")
                    check(got.get("reason_code") == expected["reason_code"], f"{case['case_id']} reason_code")
                    check(handler_calls == expected["handler_calls"], f"{case['case_id']} handler_calls")
                    check(sorted(set(got.get("rule_ids", []))) == sorted(set(expected["rule_ids"])), f"{case['case_id']} rule_ids")
                    check(sorted(set(got.get("risk_ids", []))) == sorted(set(expected["risk_ids"])), f"{case['case_id']} risk_ids")
                    want_repl = expected.get("replacements")
                    got_repl = got.get("replacements")
                    if want_repl is not None:
                        got_map = {r["path"]: r["value"] for r in (got_repl or [])}
                        want_map = {r["path"]: r["value"] for r in want_repl}
                        check(got_map == want_map, f"{case['case_id']} replacements")
                    else:
                        check(not got_repl, f"{case['case_id']} unexpected replacements")
                finally:
                    client.close()
            cases += 1
    return cases


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--contracts", required=True)
    parser.add_argument("--fixtures", default="")
    args = parser.parse_args()

    scenarios = run_scenarios(args.binary, args.policy, Path(args.contracts))
    fixtures = Path(args.fixtures) if args.fixtures else Path(args.contracts).resolve().parent.parent / "fixtures" / "guard" / "owasp-llm-2026"
    fixture_cases = run_owasp_fixtures(os.path.abspath(args.binary), fixtures)
    test_out_of_order()
    test_mock_dispatcher()
    test_malformed()
    test_dead_worker()
    test_timeout()
    test_missing_capability()
    test_malformed_variants()
    test_launch_and_write_timeout()
    test_stubborn_cleanup()
    test_slow_reader(os.path.abspath(args.binary), args.policy)
    test_large_frame(os.path.abspath(args.binary), args.policy)
    print(f"python smoke: {scenarios} scenarios, {fixture_cases} runtime fixtures, lifecycle checks passed")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"python smoke failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
