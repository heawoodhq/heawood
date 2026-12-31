#!/usr/bin/env python3
"""Small fault-injection worker for client lifecycle smoke tests."""

from __future__ import annotations

import json
import sys
import time


def send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def init_result(request_id: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "protocol_major": 1,
            "protocol_minor": 0,
            "engine_version": "0.0.0",
            "policy_revision": "fake-v1",
            "effective_controls": [],
            "gaps": [],
        },
    }


def decision(req: dict, decision_value: str) -> dict:
    params = req.get("params", {})
    return {
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "event_id": params.get("event_id", ""),
            "decision": decision_value,
            "coverage": "checked",
            "rule_ids": [] if decision_value == "pass_through" else ["HW-TOOL-01"],
            "risk_ids": [] if decision_value == "pass_through" else ["LLM03:2026"],
            "reason_code": "NO_VIOLATION" if decision_value == "pass_through" else "TOOL_NOT_PERMITTED",
        },
    }


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "out-of-order"
    held: list[dict] = []
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        method = req.get("method")
        request_id = req.get("id")
        if method == "initialize":
            if mode == "missing-capability":
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {
                            "code": -32002,
                            "message": "CAPABILITY_MISSING",
                            "data": {"retryable": False, "rule_ids": ["HW-TOOL-01"]},
                        },
                    }
                )
                continue
            if mode == "duplicate-keys":
                sys.stdout.write(
                    '{"jsonrpc":"2.0","id":"'
                    + request_id
                    + '","result":{"protocol_major":1},"result":{"protocol_major":1}}\n'
                )
                sys.stdout.flush()
                continue
            if mode == "surrogate":
                sys.stdout.write(
                    '{"jsonrpc":"2.0","id":"'
                    + request_id
                    + '","result":{"protocol_major":1,"protocol_minor":0,"engine_version":"\\uD800","policy_revision":"fake-v1","effective_controls":[],"gaps":[]}}\n'
                )
                sys.stdout.flush()
                continue
            if mode == "too-deep":
                reply = init_result(request_id)
                deep = 0
                for _ in range(40):
                    deep = [deep]
                reply["result"]["extensions"] = {"example.com/x": deep}
                send(reply)
                continue
            if mode == "huge-number":
                reply = init_result(request_id)
                reply["result"]["extensions"] = {"example.com/x": 9007199254740992}
                send(reply)
                continue
            send(init_result(request_id))
            if mode == "stop-reading":
                while True:
                    time.sleep(60)
            continue
        if method == "outcome":
            send({"jsonrpc": "2.0", "id": request_id, "result": {"recorded": True}})
            continue
        if method == "shutdown":
            if mode == "stubborn":
                while True:
                    time.sleep(60)
            send({"jsonrpc": "2.0", "id": request_id, "result": {"closed": True}})
            return 0
        if method != "evaluate":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {
                        "code": -32601,
                        "message": "METHOD_NOT_FOUND",
                        "data": {"retryable": False, "rule_ids": []},
                    },
                }
            )
            continue
        if mode == "malformed":
            sys.stdout.write("this is not json\n")
            sys.stdout.flush()
            continue
        if mode == "wrong-id":
            reply = decision(req, "pass_through")
            reply["id"] = "unrelated-id"
            send(reply)
            continue
        if mode == "dead":
            return 1
        if mode == "silent":
            while True:
                time.sleep(60)
        if mode == "stubborn":
            send(decision(req, "pass_through"))
            continue
        if mode == "unknown-decision":
            outcome = decision(req, "pass_through")
            outcome["result"]["decision"] = "allow"
            send(outcome)
            continue
        if mode == "unsorted-ids":
            params = req.get("params", {})
            send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "event_id": params.get("event_id", ""),
                        "decision": "block",
                        "coverage": "checked",
                        "rule_ids": ["HW-TOOL-01", "HW-PII-01"],
                        "risk_ids": ["LLM03:2026"],
                        "reason_code": "TOOL_NOT_PERMITTED",
                    },
                }
            )
            continue
        if mode == "bad-replacement":
            params = req.get("params", {})
            send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "event_id": params.get("event_id", ""),
                        "decision": "redact",
                        "coverage": "checked",
                        "rule_ids": ["HW-PII-01"],
                        "risk_ids": ["LLM02:2026"],
                        "reason_code": "PII_EXTERNAL",
                        "replacements": [{"path": "/not-supplied", "value": "x"}],
                    },
                }
            )
            continue
        if mode == "out-of-order":
            held.append(req)
            if len(held) == 2:
                first, second = held
                first_decision = "block" if first.get("params", {}).get("tool") == "delete_record" else "pass_through"
                second_decision = "block" if second.get("params", {}).get("tool") == "delete_record" else "pass_through"
                # Reply to the later request first to exercise out-of-order routing.
                send(decision(second, second_decision))
                send(decision(first, first_decision))
                held.clear()
            continue
        if req.get("params", {}).get("tool") == "delete_record":
            send(decision(req, "block"))
        else:
            send(decision(req, "pass_through"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
