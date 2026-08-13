#!/usr/bin/env python3
"""Append-only JSONL audit log demo using only the Python standard library."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64
EVENTS_FILE = "audit-events.jsonl"
SENSITIVE_KEY = re.compile(r"token|cookie|password|secret|authorization", re.I)
ALLOWED_EVENTS = {
    "planned",
    "confirmation_recorded",
    "execution_started",
    "execution_succeeded",
    "execution_failed",
    "verification_succeeded",
    "verification_failed",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def target_hash(action: str, target: str) -> str:
    return hash_text(f"{action}\n{target}")


def event_hash(event_without_hash: dict[str, Any]) -> str:
    return hash_text(canonical_json(event_without_hash))


def reject_sensitive(value: Any, path: str = "event") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if SENSITIVE_KEY.search(str(key)):
                raise ValueError(f"sensitive field is forbidden: {path}.{key}")
            reject_sensitive(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            reject_sensitive(child, f"{path}[{index}]")


def read_events(log_path: Path, tolerate_partial_tail: bool = False) -> list[dict[str, Any]]:
    if not log_path.exists():
        return []
    raw = log_path.read_bytes()
    if not raw:
        return []
    lines = raw.splitlines(keepends=True)
    events: list[dict[str, Any]] = []
    for index, line in enumerate(lines, start=1):
        complete = line.endswith((b"\n", b"\r"))
        try:
            events.append(json.loads(line.decode("utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            is_tail = index == len(lines)
            if tolerate_partial_tail and is_tail and not complete:
                break
            raise ValueError(f"invalid JSONL at line {index}: {exc}") from exc
    return events


def verify_events(events: list[dict[str, Any]]) -> tuple[bool, str]:
    previous_hash = GENESIS_HASH
    expected_sequence = 1
    current_run: str | None = None
    for event in events:
        sequence = event.get("sequence")
        if sequence != expected_sequence:
            return False, f"sequence mismatch: expected {expected_sequence}, got {sequence}"
        if event.get("schema_version") != SCHEMA_VERSION:
            return False, f"unsupported schema at sequence {sequence}"
        if event.get("event_type") not in ALLOWED_EVENTS:
            return False, f"unknown event type at sequence {sequence}"
        if event.get("previous_hash") != previous_hash:
            return False, f"previous hash mismatch at sequence {sequence}"
        if current_run is None:
            current_run = event.get("run_id")
        elif event.get("run_id") != current_run:
            return False, f"run_id changed at sequence {sequence}"
        supplied_hash = event.get("event_hash")
        material = dict(event)
        material.pop("event_hash", None)
        calculated = event_hash(material)
        if supplied_hash != calculated:
            return False, f"event hash mismatch at sequence {sequence}"
        try:
            reject_sensitive(event)
        except ValueError as exc:
            return False, str(exc)
        previous_hash = supplied_hash
        expected_sequence += 1
    return True, f"verified {len(events)} events"


def atomic_append(log_path: Path, line: str) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(descriptor, line.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def append_event(
    log_path: Path,
    *,
    run_id: str,
    event_type: str,
    action: str,
    target: str,
    result: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if event_type not in ALLOWED_EVENTS:
        raise ValueError(f"unsupported event type: {event_type}")
    details = details or {}
    reject_sensitive(details, "details")
    events = read_events(log_path)
    valid, message = verify_events(events)
    if not valid:
        raise ValueError(f"refusing to append to invalid log: {message}")
    if events and events[-1]["run_id"] != run_id:
        raise ValueError("this demo log accepts one run; use a new directory for another run")
    event: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": str(uuid.uuid4()),
        "run_id": run_id,
        "sequence": len(events) + 1,
        "event_type": event_type,
        "action": action,
        "target_hash": target_hash(action, target),
        "occurred_at": utc_now(),
        "result": result,
        "details": details,
        "previous_hash": events[-1]["event_hash"] if events else GENESIS_HASH,
    }
    event["event_hash"] = event_hash(event)
    atomic_append(log_path, canonical_json(event) + "\n")
    return event


def derive_status(events: list[dict[str, Any]]) -> dict[str, Any]:
    if not events:
        return {
            "current_status": "NOT_STARTED",
            "last_successful_step": None,
            "safe_next_action": "run_demo",
        }
    event_type = events[-1]["event_type"]
    mapping = {
        "planned": ("PLANNED", "planned", "record_confirmation"),
        "confirmation_recorded": ("CONFIRMED", "confirmation_recorded", "execute"),
        "execution_started": ("EXECUTING", "confirmation_recorded", "inspect_or_retry"),
        "execution_succeeded": ("EXECUTED", "execution_succeeded", "verify"),
        "execution_failed": ("EXECUTION_FAILED", "confirmation_recorded", "retry_execute"),
        "verification_succeeded": ("VERIFIED", "verification_succeeded", "none"),
        "verification_failed": ("VERIFICATION_FAILED", "execution_succeeded", "retry_verify"),
    }
    current, successful, action = mapping[event_type]
    return {
        "run_id": events[-1]["run_id"],
        "current_status": current,
        "last_successful_step": successful,
        "safe_next_action": action,
        "event_count": len(events),
    }


def run_demo(directory: Path, fail_at: str | None) -> int:
    directory.mkdir(parents=True, exist_ok=True)
    log_path = directory / EVENTS_FILE
    if log_path.exists():
        log_path.unlink()
    run_id = f"run-{uuid.uuid4().hex[:8]}"
    action = "publish_release"
    target = "demo-package-v1.0.0"
    append_event(log_path, run_id=run_id, event_type="planned", action=action,
                 target=target, result="ready", details={"step": "plan"})
    append_event(log_path, run_id=run_id, event_type="confirmation_recorded", action=action,
                 target=target, result="confirmed", details={"scope": "current_run_only"})
    append_event(log_path, run_id=run_id, event_type="execution_started", action=action,
                 target=target, result="started")
    if fail_at == "execute":
        append_event(log_path, run_id=run_id, event_type="execution_failed", action=action,
                     target=target, result="failed", details={"error_code": "DEMO_EXECUTION_FAILURE"})
        print(f"demo failed safely; audit log: {log_path}")
        return 2
    append_event(log_path, run_id=run_id, event_type="execution_succeeded", action=action,
                 target=target, result="succeeded", details={"external_write": "simulated_only"})
    if fail_at == "verify":
        append_event(log_path, run_id=run_id, event_type="verification_failed", action=action,
                     target=target, result="failed", details={"error_code": "DEMO_VERIFY_FAILURE"})
        print(f"verification failed safely; audit log: {log_path}")
        return 3
    append_event(log_path, run_id=run_id, event_type="verification_succeeded", action=action,
                 target=target, result="verified", details={"check": "local_demo"})
    print(f"demo completed; audit log: {log_path}")
    return 0


def print_timeline(log_path: Path) -> int:
    events = read_events(log_path, tolerate_partial_tail=True)
    valid, message = verify_events(events)
    if not valid:
        print(f"FAILED: {message}")
        return 1
    for event in events:
        print(f"{event['sequence']:02d}  {event['event_type']:<26} {event['result']}")
    return 0


def print_status(log_path: Path) -> int:
    events = read_events(log_path, tolerate_partial_tail=True)
    valid, message = verify_events(events)
    if not valid:
        print(json.dumps({"status": "INVALID_LOG", "reason": message}, ensure_ascii=False, indent=2))
        return 1
    print(json.dumps(derive_status(events), ensure_ascii=False, indent=2))
    return 0


def verify_log(log_path: Path) -> int:
    events = read_events(log_path, tolerate_partial_tail=True)
    valid, message = verify_events(events)
    print(("PASSED: " if valid else "FAILED: ") + message)
    return 0 if valid else 1


def repair_tail(log_path: Path) -> int:
    events = read_events(log_path, tolerate_partial_tail=True)
    valid, message = verify_events(events)
    if not valid:
        print(f"FAILED: {message}")
        return 1
    content = "".join(canonical_json(event) + "\n" for event in events)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=log_path.parent, delete=False) as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
        temporary = Path(handle.name)
    temporary.replace(log_path)
    print(f"repaired partial tail; preserved {len(events)} verified events")
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run-demo", help="create a fresh local simulated run")
    run.add_argument("directory", type=Path)
    run.add_argument("--fail-at", choices=("execute", "verify"))
    for command in ("timeline", "status", "verify-log", "repair-tail"):
        child = sub.add_parser(command)
        child.add_argument("directory", type=Path)
    return root


def main() -> int:
    args = parser().parse_args()
    log_path = args.directory / EVENTS_FILE
    try:
        if args.command == "run-demo":
            return run_demo(args.directory, args.fail_at)
        if args.command == "timeline":
            return print_timeline(log_path)
        if args.command == "status":
            return print_status(log_path)
        if args.command == "verify-log":
            return verify_log(log_path)
        if args.command == "repair-tail":
            return repair_tail(log_path)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
