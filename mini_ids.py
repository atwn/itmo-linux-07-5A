#!/usr/bin/env python3
"""File integrity monitor for the mini-IDS exercise."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import pwd
import grp
import stat
import sys
import time


ROOT = Path(__file__).resolve().parent
BASELINE = ROOT / "baseline.json"
EVENTS = ROOT / "events.log"
STATE = ROOT / "state.json"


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


def check(config):
    baseline = read_json(BASELINE)
    if not isinstance(baseline, dict) or not isinstance(baseline.get("files"), dict):
        raise ValueError("Неверный формат baseline.json")
    current = scan(config["paths"])
    state = read_json(STATE) if STATE.exists() else {}
    if not isinstance(state, dict):
        raise ValueError("Неверный формат state.json")
    detected = compare(baseline["files"], current)
    fingerprints = {json.dumps({"kind": item["kind"], "path": item["path"],
                                "changes": item.get("changes")}, sort_keys=True): item
                    for item in detected}
    previous = set(state.get("fim_active", []))
    fresh = [item for key, item in fingerprints.items() if key not in previous]
    log_events(fresh)
    state["fim_active"] = sorted(fingerprints)
    write_json_atomic(STATE, state)
    if not fresh:
        print("Новых событий нет")
    return 1 if fresh else 0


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
            except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
                print(f"mini_ids: {error}", file=sys.stderr, flush=True)
                watch_status = 2
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("Наблюдение остановлено")
        return watch_status
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"mini_ids: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
