import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import mini_ids


class FileIntegrityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.watched = self.root / "watched"
        self.watched.mkdir()
        self.file = self.watched / "first.txt"
        self.file.write_text("first", encoding="utf-8")
        self.config = self.root / "config.json"
        mini_ids.write_json_atomic(self.config, {
            "paths": [str(self.watched)], "log_source": "file",
            "log_file": str(self.root / "test.log"),
            "failed_login_threshold": 3, "failed_login_window_minutes": 5,
        })
        (self.root / "test.log").touch()
        for name, value in (("BASELINE", self.root / "baseline.json"),
                            ("EVENTS", self.root / "events.log"),
                            ("STATE", self.root / "state.json")):
            active = patch.object(mini_ids, name, value)
            active.start()
            self.addCleanup(active.stop)

    def run_command(self, command):
        return mini_ids.main(["--config", str(self.config), command])

    def test_init_and_changes_without_repeat(self):
        self.assertEqual(self.run_command("init"), 0)
        baseline = mini_ids.read_json(mini_ids.BASELINE)["files"]
        item = baseline[str(self.file)]
        self.assertEqual(item["path"], str(self.file))
        self.assertEqual(len(item["sha256"]), 64)
        self.assertEqual(item["size"], 5)
        self.assertIn("mtime_ns", item)
        self.assertIn("owner", item)
        self.assertIn("mode", item)
        self.assertEqual(self.run_command("check"), 0)
        added = self.watched / "added.txt"
        added.write_text("new", encoding="utf-8")
        self.file.write_text("changed", encoding="utf-8")
        self.file.chmod(0o600)
        self.assertEqual(self.run_command("check"), 1)
        events = mini_ids.EVENTS.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(events), 2)
        self.assertEqual(self.run_command("check"), 0)
        self.assertEqual(len(mini_ids.EVENTS.read_text(encoding="utf-8").splitlines()), 2)
        added.unlink()
        self.file.unlink()
        self.assertEqual(self.run_command("check"), 1)

    def test_owner_and_group_comparison(self):
        before = mini_ids.scan([str(self.watched)])
        after = copy.deepcopy(before)
        after[str(self.file)]["uid"] += 1
        after[str(self.file)]["gid"] += 1
        events = mini_ids.compare(before, after)
        self.assertEqual(len(events), 1)
        self.assertEqual(set(events[0]["changes"]), {"владелец", "группа"})

    def test_missing_baseline_and_invalid_config(self):
        self.assertEqual(self.run_command("check"), 2)
        mini_ids.write_json_atomic(self.config, {"paths": ["relative/path"]})
        self.assertEqual(self.run_command("init"), 2)


if __name__ == "__main__":
    unittest.main()
