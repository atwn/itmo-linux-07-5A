from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import mini_ids


class SecurityLogTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        watched = self.root / "watched"
        watched.mkdir()
        (watched / "sample.txt").write_text("sample", encoding="utf-8")
        self.log = self.root / "synthetic.log"
        self.log.touch()
        self.config = {
            "paths": [str(watched)], "log_source": "file", "log_file": str(self.log),
            "failed_login_threshold": 3, "failed_login_window_minutes": 5,
        }
        self.config_path = self.root / "config.json"
        mini_ids.write_json_atomic(self.config_path, self.config)
        for name, value in (("BASELINE", self.root / "baseline.json"),
                            ("EVENTS", self.root / "events.log"),
                            ("STATE", self.root / "state.json")):
            active = patch.object(mini_ids, name, value)
            active.start()
            self.addCleanup(active.stop)
        self.assertEqual(mini_ids.main(["--config", str(self.config_path), "init"]), 0)

    def run_check(self):
        return mini_ids.main(["--config", str(self.config_path), "check"])

    def events(self):
        if not mini_ids.EVENTS.exists():
            return []
        return [json.loads(line) for line in mini_ids.EVENTS.read_text(encoding="utf-8").splitlines()]

    def test_threshold_across_checks_and_no_repeat(self):
        now = datetime.now(timezone.utc)
        stamps = [(now - timedelta(seconds=n)).isoformat() for n in (30, 20, 10)]
        with self.log.open("w", encoding="utf-8") as output:
            for stamp in stamps[:2]:
                output.write(f"{stamp} TEST ONLY sshd: Failed password for demo from 203.0.113.7 port 1000\n")
        self.assertEqual(self.run_check(), 0)
        with self.log.open("a", encoding="utf-8") as output:
            output.write(f"{stamps[2]} TEST ONLY sshd: Failed password for demo from 203.0.113.7 port 1000\n")
        self.assertEqual(self.run_check(), 1)
        self.assertEqual([e["kind"] for e in self.events()],
                         ["failed_login", "failed_login", "failed_login", "brute_force"])
        self.assertEqual(self.run_check(), 0)
        self.assertEqual(len(self.events()), 4)

    def test_patterns_time_window_and_invalid_ip(self):
        now = datetime.now(timezone.utc)
        old = (now - timedelta(minutes=10)).isoformat()
        recent = (now - timedelta(seconds=10)).isoformat()
        self.log.write_text(
            f"{old} TEST ONLY sudo[1]: authentication failure\n"
            f"{recent} TEST ONLY sshd: Failed password for demo from 999.999.999.999 port 1000\n"
            f"{recent} TEST ONLY sudo[1]: authentication failure\n"
            f"{recent} TEST ONLY shell: auditctl -w /etc/passwd\n"
            f"{recent} TEST ONLY audit: type=USER_CMD COMMAND=demo\n",
            encoding="utf-8",
        )
        self.assertEqual(self.run_check(), 1)
        self.assertEqual([e["kind"] for e in self.events()],
                         ["sudo_error", "audit_rule_change", "audit_command"])
        self.assertEqual(self.run_check(), 0)

    def test_missing_log_is_error(self):
        self.log.unlink()
        self.assertEqual(self.run_check(), 2)

    def test_replaced_log_file_is_read_from_start(self):
        stamp = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        line = f"{stamp} TEST ONLY sudo[1]: authentication failure\n"
        self.log.write_text(line, encoding="utf-8")
        self.assertEqual(self.run_check(), 1)
        replacement = self.root / "replacement.log"
        replacement.write_text(line, encoding="utf-8")
        replacement.replace(self.log)
        self.assertEqual(self.run_check(), 1)
        self.assertEqual(len(self.events()), 2)

    def test_journal_cursor_is_used(self):
        now = datetime.now(timezone.utc)
        record = {"MESSAGE": "Failed password for demo from 203.0.113.7 port 1000",
                  "__REALTIME_TIMESTAMP": str(int(now.timestamp() * 1_000_000)),
                  "__CURSOR": "cursor-one"}
        first = "\n".join((json.dumps(record), "-- cursor: cursor-one", ""))
        responses = [type("Result", (), {"returncode": 0, "stdout": first, "stderr": ""})(),
                     type("Result", (), {"returncode": 0, "stdout": "-- cursor: cursor-one\n", "stderr": ""})()]
        state = {}
        with patch.object(mini_ids.subprocess, "run", side_effect=responses) as called:
            self.assertEqual(len(mini_ids.read_journal(self.config, state)), 1)
            self.assertEqual(mini_ids.read_journal(self.config, state), [])
        self.assertEqual(state["journal_cursor"], "cursor-one")
        self.assertIn("--after-cursor", called.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
