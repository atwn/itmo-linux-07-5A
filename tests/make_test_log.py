#!/usr/bin/env python3
"""Create explicitly synthetic security records for the file log source."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Использование: python3 tests/make_test_log.py PATH")
    path = Path(sys.argv[1])
    path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    old = (now - timedelta(minutes=10)).isoformat()
    recent = [(now - timedelta(seconds=n)).isoformat() for n in (30, 20, 10)]
    lines = [f"{old} TEST ONLY sshd: Failed password for demo from 203.0.113.7 port 1000"]
    lines += [f"{stamp} TEST ONLY sshd: Failed password for demo from 203.0.113.7 port 1000"
              for stamp in recent]
    lines += [f"{recent[-1]} TEST ONLY sshd: Failed password for demo from 999.999.999.999 port 1000",
              f"{recent[-1]} TEST ONLY sudo[123]: authentication failure",
              f"{recent[-1]} TEST ONLY shell: auditctl -w /etc/passwd",
              f"{recent[-1]} TEST ONLY audit: type=USER_CMD COMMAND=demo"]
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    temporary.replace(path)
    print(f"Создан тестовый журнал: {path} ({len(lines)} записей, TEST ONLY)")


if __name__ == "__main__":
    main()
