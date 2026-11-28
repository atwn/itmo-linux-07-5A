#!/usr/bin/env python3
"""Append one explicitly synthetic sudo failure for watch demonstration."""

from datetime import datetime, timezone
from pathlib import Path
import sys


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Использование: python3 tests/append_test_log.py PATH")
    path = Path(sys.argv[1])
    stamp = datetime.now(timezone.utc).isoformat()
    with path.open("a", encoding="utf-8") as output:
        output.write(f"{stamp} TEST ONLY sudo[321]: authentication failure\n")
    print(f"Добавлена тестовая запись sudo: {path} (TEST ONLY)")


if __name__ == "__main__":
    main()
