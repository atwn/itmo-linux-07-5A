#!/usr/bin/env python3
"""File integrity monitor for the mini-IDS exercise."""

import argparse
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import grp
import re
import stat
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parent
BASELINE = ROOT / "baseline.json"
EVENTS = ROOT / "events.log"
STATE = ROOT / "state.json"
FAILED = re.compile(r"\bFailed password\b.*?\bfrom\s+([0-9A-Fa-f:.]+)\b", re.I)
SUDO_ERROR = re.compile(
    r"\b(?:sudo(?:\[\d+\])?:|pam_unix\(sudo:auth\):).*?"
    r"(?:authentication failure|incorrect password|not in the sudoers|"
    r"command not allowed|permission denied|\bdenied\b)", re.I
)
AUDIT_RULE = re.compile(r"\bauditctl\s+-w(?:\s|$)", re.I)
AUDIT_COMMAND = re.compile(r"(?:\baudit(?:\[\d+\])?:|\btype=(?:SYSCALL|USER_CMD|EXECVE)\b).*?\bCOMMAND=", re.I)
ISO_TIME = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:\d\d)?)")
SYSLOG_TIME = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\b")


def read_json(path):
    with path.open(encoding="utf-8") as source:
        return json.load(source)


def write_json_atomic(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as output:
            json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
            output.write("\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def read_config(path):
    config = read_json(path)
    if not isinstance(config, dict):
        raise ValueError("config.json должен содержать объект")
    paths = config.get("paths")
    if not isinstance(paths, list) or not paths:
        raise ValueError("paths должен быть непустым списком")
    if any(not isinstance(p, str) or not Path(p).is_absolute() for p in paths):
        raise ValueError("Все paths должны быть абсолютными путями")
    if len(paths) != len(set(paths)):
        raise ValueError("paths содержит повторяющиеся пути")
    if config.get("log_source") not in ("journal", "file"):
        raise ValueError("log_source должен быть journal или file")
    if config["log_source"] == "file" and (not isinstance(config.get("log_file"), str) or not config["log_file"]):
        raise ValueError("log_file должен быть непустой строкой")
    for name in ("failed_login_threshold", "failed_login_window_minutes"):
        if type(config.get(name)) is not int or config[name] < 1:
            raise ValueError(f"{name} должен быть положительным целым числом")
    return config


def file_info(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError(f"Не обычный файл: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    after = path.lstat()
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
        raise OSError(f"Файл изменился при чтении: {path}")
    try:
        owner = pwd.getpwuid(after.st_uid).pw_name
    except KeyError:
        owner = str(after.st_uid)
    try:
        group = grp.getgrgid(after.st_gid).gr_name
    except KeyError:
        group = str(after.st_gid)
    return {"path": str(path), "sha256": digest.hexdigest(), "size": after.st_size,
            "mtime_ns": after.st_mtime_ns, "uid": after.st_uid, "owner": owner,
            "gid": after.st_gid, "group": group,
            "mode": f"{stat.S_IMODE(after.st_mode):04o}"}


def scan(paths, require_roots=False):
    found = {}
    for raw in paths:
        target = Path(raw)
        if target.is_symlink():
            raise ValueError(f"Символьная ссылка среди контролируемых путей: {target}")
        if not target.exists():
            if require_roots:
                raise FileNotFoundError(f"Не найден контролируемый путь: {target}")
            continue
        if target.is_file():
            found[str(target)] = file_info(target)
        elif target.is_dir():
            def walk_error(error):
                raise error
            for directory, dirs, names in os.walk(target, followlinks=False, onerror=walk_error):
                dirs[:] = sorted(name for name in dirs if not (Path(directory) / name).is_symlink())
                for name in sorted(names):
                    path = Path(directory) / name
                    if path.is_symlink():
                        continue
                    if path.is_file():
                        found[str(path)] = file_info(path)
        else:
            raise ValueError(f"Не файл и не каталог: {target}")
    return found


def make_event(kind, path, detail, **fields):
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "kind": kind,
            "critical": True, "path": path, "detail": detail, **fields}


def compare(baseline, current):
    output = []
    for path in sorted(current.keys() - baseline.keys()):
        output.append(make_event("file_added", path, f"Добавлен файл: {path}"))
    for path in sorted(baseline.keys() - current.keys()):
        output.append(make_event("file_removed", path, f"Удалён файл: {path}"))
    labels = {"sha256": "содержимое", "size": "размер", "mtime_ns": "mtime",
              "uid": "владелец", "gid": "группа", "mode": "права"}
    for path in sorted(baseline.keys() & current.keys()):
        changes = {labels[key]: {"before": baseline[path].get(key), "after": current[path].get(key)}
                   for key in labels if baseline[path].get(key) != current[path].get(key)}
        if changes:
            output.append(make_event("file_changed", path,
                                     f"Изменён файл: {path}; {', '.join(changes)}", changes=changes))
    return output


def send_alert(item):
    """Email placeholder: output only, without network transmission."""
    print(f"ALERT (email stub): {item['detail']}")


def log_events(items):
    if items:
        with EVENTS.open("a", encoding="utf-8") as output:
            for item in items:
                output.write(json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n")
    for item in items:
        print(item["detail"])
        if item["critical"]:
            send_alert(item)


def parse_log_time(line, now):
    match = ISO_TIME.match(line)
    if match:
        value = datetime.fromisoformat(match[1].replace("Z", "+00:00").replace(",", "."))
        return value.replace(tzinfo=now.astimezone().tzinfo) if value.tzinfo is None else value
    match = SYSLOG_TIME.match(line)
    if match:
        value = datetime.strptime(f"{now.astimezone().year} {match[1]}", "%Y %b %d %H:%M:%S")
        value = value.replace(tzinfo=now.astimezone().tzinfo)
        return value.replace(year=value.year - 1) if value > now + timedelta(days=1) else value
    return None


def read_log_file(config, state):
    path = Path(config["log_file"])
    if not path.is_absolute():
        path = ROOT / path
    info = path.stat()
    cursor = state.get("file_cursor", {})
    offset = cursor.get("offset", 0) if (
        cursor.get("path") == str(path) and cursor.get("device") == info.st_dev
        and cursor.get("inode") == info.st_ino and info.st_size >= cursor.get("offset", 0)
    ) else 0
    with path.open("rb") as source:
        source.seek(offset)
        data = source.read()
    complete_length = data.rfind(b"\n") + 1
    state["file_cursor"] = {"path": str(path), "device": info.st_dev,
                            "inode": info.st_ino, "offset": offset + complete_length}
    return [(line, None) for line in data[:complete_length].decode("utf-8", errors="replace").splitlines()]


def read_journal(config, state):
    command = ["journalctl", "--output=json", "--no-pager", "--show-cursor"]
    if state.get("journal_cursor"):
        command.extend(["--after-cursor", state["journal_cursor"]])
    else:
        command.extend(["--since", f"{config['failed_login_window_minutes']} minutes ago"])
    result = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=30)
    if result.returncode:
        raise OSError(result.stderr.strip() or "journalctl завершился с ошибкой")
    lines = []
    for raw in result.stdout.splitlines():
        if raw.startswith("-- cursor: "):
            state["journal_cursor"] = raw.removeprefix("-- cursor: ")
            continue
        record = json.loads(raw)
        stamp = datetime.fromtimestamp(int(record["__REALTIME_TIMESTAMP"]) / 1_000_000, timezone.utc)
        lines.append((str(record.get("MESSAGE", "")), stamp))
        state["journal_cursor"] = record.get("__CURSOR", state.get("journal_cursor"))
    return lines


def analyze_logs(lines, config, state, now):
    window = timedelta(minutes=config["failed_login_window_minutes"])
    threshold = config["failed_login_threshold"]
    failures = defaultdict(deque)
    for ip, raw_times in state.get("failures", {}).items():
        for raw in raw_times:
            stamp = datetime.fromisoformat(raw)
            if now - window <= stamp <= now:
                failures[ip].append(stamp)
    active = set(state.get("active_bruteforce", []))
    for ip in list(active):
        if len(failures[ip]) < threshold:
            active.discard(ip)
    records = []
    for line, journal_stamp in lines:
        stamp = journal_stamp or parse_log_time(line, now)
        if stamp is None:
            continue
        stamp = stamp.astimezone(timezone.utc)
        if now - window <= stamp <= now + timedelta(minutes=1):
            records.append((stamp, line))
    records.sort(key=lambda record: record[0])
    output = []
    for stamp, line in records:
        match = FAILED.search(line)
        if match:
            try:
                ip = str(ipaddress.ip_address(match[1]))
            except ValueError:
                ip = None
            if ip:
                output.append({"timestamp": datetime.now(timezone.utc).isoformat(),
                               "kind": "failed_login", "critical": False,
                               "detail": f"Неудачный вход с IP {ip}", "ip": ip,
                               "log_timestamp": stamp.isoformat(), "log_line": line})
                failures[ip].append(stamp)
                failures[ip] = deque(t for t in failures[ip] if stamp - window <= t <= stamp)
                if len(failures[ip]) >= threshold and ip not in active:
                    output.append({"timestamp": datetime.now(timezone.utc).isoformat(),
                                   "kind": "brute_force", "critical": True,
                                   "detail": f"Возможный brute-force с IP {ip}",
                                   "ip": ip, "count": len(failures[ip]),
                                   "window_minutes": config["failed_login_window_minutes"]})
                    active.add(ip)
        for pattern, kind, detail in (
            (SUDO_ERROR, "sudo_error", "Ошибка sudo"),
            (AUDIT_RULE, "audit_rule_change", "Запуск auditctl -w"),
            (AUDIT_COMMAND, "audit_command", "COMMAND= в журнале аудита"),
        ):
            if pattern.search(line):
                output.append({"timestamp": datetime.now(timezone.utc).isoformat(),
                               "kind": kind, "critical": True, "detail": detail,
                               "log_timestamp": stamp.isoformat(), "log_line": line})
    for ip in list(failures):
        failures[ip] = deque(t for t in failures[ip] if now - window <= t <= now)
        if len(failures[ip]) < threshold:
            active.discard(ip)
    state["failures"] = {ip: [stamp.isoformat() for stamp in stamps]
                         for ip, stamps in failures.items() if stamps}
    state["active_bruteforce"] = sorted(active)
    return output


def check(config):
    baseline = read_json(BASELINE)
    if not isinstance(baseline, dict) or not isinstance(baseline.get("files"), dict):
        raise ValueError("Неверный формат baseline.json")
    current = scan(config["paths"])
    state = read_json(STATE) if STATE.exists() else {}
    if not isinstance(state, dict):
        raise ValueError("Неверный формат state.json")
    if state.get("log_source") != config["log_source"]:
        for key in ("file_cursor", "journal_cursor", "failures", "active_bruteforce"):
            state.pop(key, None)
        state["log_source"] = config["log_source"]
    detected = compare(baseline["files"], current)
    fingerprints = {json.dumps({"kind": item["kind"], "path": item["path"],
                                "changes": item.get("changes")}, sort_keys=True): item
                    for item in detected}
    previous = set(state.get("fim_active", []))
    fresh = [item for key, item in fingerprints.items() if key not in previous]
    now = datetime.now(timezone.utc)
    lines = read_journal(config, state) if config["log_source"] == "journal" else read_log_file(config, state)
    fresh.extend(analyze_logs(lines, config, state, now))
    log_events(fresh)
    state["fim_active"] = sorted(fingerprints)
    write_json_atomic(STATE, state)
    if not fresh:
        print("Новых событий нет")
    return 1 if any(item["critical"] for item in fresh) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="создать эталон")
    commands.add_parser("check", help="сравнить файлы с эталоном")
    watcher = commands.add_parser("watch", help="периодически сравнивать файлы")
    watcher.add_argument("--interval", type=int, default=10)
    args = parser.parse_args(argv)
    if args.command == "watch" and args.interval < 1:
        parser.error("--interval должен быть положительным числом")
    watch_status = 0
    try:
        config = read_config(args.config)
        if args.command == "init":
            files = scan(config["paths"], require_roots=True)
            write_json_atomic(BASELINE, {"created_at": datetime.now(timezone.utc).isoformat(), "files": files})
            STATE.unlink(missing_ok=True)
            print(f"Создан baseline.json: {len(files)} файлов")
            return 0
        if args.command == "check":
            return check(config)
        print(f"Наблюдение каждые {args.interval} с; Ctrl+C для остановки", flush=True)
        while True:
            try:
                watch_status = max(watch_status, check(config))
            except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
                print(f"mini_ids: {error}", file=sys.stderr, flush=True)
                watch_status = 2
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("Наблюдение остановлено")
        return watch_status
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print(f"mini_ids: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
