import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "audit-log-skill" / "scripts" / "audit_log.py"
SPEC = importlib.util.spec_from_file_location("audit_log", SCRIPT)
audit = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(audit)


class AuditLogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name) / "run"
        self.log = self.directory / audit.EVENTS_FILE

    def tearDown(self):
        self.temp.cleanup()

    def test_events_append_in_order_and_verify(self):
        self.assertEqual(audit.run_demo(self.directory, None), 0)
        events = audit.read_events(self.log)
        self.assertEqual([e["sequence"] for e in events], [1, 2, 3, 4, 5])
        self.assertEqual(audit.verify_events(events)[0], True)

    def test_replay_derives_verified_status(self):
        audit.run_demo(self.directory, None)
        status = audit.derive_status(audit.read_events(self.log))
        self.assertEqual(status["current_status"], "VERIFIED")
        self.assertEqual(status["safe_next_action"], "none")

    def test_failure_is_located_and_replayed(self):
        self.assertEqual(audit.run_demo(self.directory, "execute"), 2)
        events = audit.read_events(self.log)
        self.assertEqual(events[-1]["event_type"], "execution_failed")
        status = audit.derive_status(events)
        self.assertEqual(status["current_status"], "EXECUTION_FAILED")
        self.assertEqual(status["safe_next_action"], "retry_execute")

    def test_sensitive_fields_are_rejected(self):
        self.directory.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "sensitive field"):
            audit.append_event(
                self.log,
                run_id="run-safe",
                event_type="planned",
                action="demo",
                target="target",
                result="ready",
                details={"access_token": "do-not-store"},
            )

    def test_partial_tail_can_be_repaired(self):
        audit.run_demo(self.directory, None)
        with self.log.open("ab") as handle:
            handle.write(b'{"schema_version":1')
        events = audit.read_events(self.log, tolerate_partial_tail=True)
        self.assertEqual(len(events), 5)
        self.assertEqual(audit.repair_tail(self.log), 0)
        self.assertTrue(self.log.read_bytes().endswith(b"\n"))
        self.assertEqual(audit.verify_events(audit.read_events(self.log))[0], True)

    def test_tampering_breaks_hash_chain(self):
        audit.run_demo(self.directory, None)
        lines = self.log.read_text(encoding="utf-8").splitlines()
        second = json.loads(lines[1])
        second["result"] = "changed"
        lines[1] = json.dumps(second, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        valid, message = audit.verify_events(audit.read_events(self.log))
        self.assertFalse(valid)
        self.assertIn("event hash mismatch at sequence 2", message)


if __name__ == "__main__":
    unittest.main()
