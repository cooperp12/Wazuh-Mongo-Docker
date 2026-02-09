#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# logger.py — UniFi → Wazuh “spool + restart” loop runner
#
# This script runs a repeating loop to keep UniFi → Wazuh ingestion reliable in
# environments where Wazuh logcollector file-shipping can be sticky or appear to
# “miss” historical content.
#
# What it does (one loop):
# 1) Runs `mongo-get.py` (with your chosen flags) to export UniFi MongoDB events,
#    transform them into Wazuh-friendly JSON, and write NDJSON to the fixed spool
#    file (e.g. /home/coope/logs/inbox/unifi_spool.ndjson).
# 2) Sleeps briefly (default: 30s).
# 3) Restarts ONLY the Wazuh agent container that watches/ships the spool file
#    (default container name: wazuh-agent-unifi-snapshots).
# 4) Verifies the container exists in `docker ps` after restart (fail-fast if not).
# 5) Sleeps briefly (default: 30s).
# 6) Runs `mongo-get.py` again (same flags) to re-spool after the restart.
# 7) Sleeps until the next loop start, repeating every N minutes (-t / --loop-minutes).
#
# Why the restart step exists:
# - Wazuh tracks per-file read state (inode/path + last offset). In some cases,
#   shipping can look “stuck” until the agent is restarted. This loop provides a
#   simple, repeatable nudge while relying on `mongo-get.py` de-dupe (hash/Mongo ID)
#   so a restart doesn’t cause continuous re-ingestion.
#
# Docker Compose service name vs container name (the “no such service” issue):
# - `docker compose restart` expects a *service name* from compose.yaml, which may
#   not match the *container name* shown in `docker ps`.
# - This script:
#   - attempts to auto-detect the correct Compose service by parsing
#     `docker compose -f compose.yaml config` and matching `container_name:`,
#   - uses `docker compose restart <service>` when found,
#   - falls back to `docker restart <container_name>` if Compose restart fails.
#
# Logging:
# - Writes to screen AND two files:
#   - Per-run file (new each loop):  runs/run+YYYYmmdd-HHMMSSZ.txt
#   - Rolling file (truncated once on start, then appended): runs/output.txt
#
# How to run (from your logs directory):
#   python3 logger.py
#   python3 logger.py -t 10     # run every 10 minutes
#   python3 logger.py -t 2      # run every 2 minutes
#
# Failure behaviour:
# - Fail-fast by design:
#   - if `mongo-get.py` fails, exit,
#   - if restart fails (compose + fallback), exit,
#   - if the target container is missing before/after restart, exit.
# - Stop with Ctrl+C (clean exit).
# -----------------------------------------------------------------------------


from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple


# -----------------------------------------------------------------------------
# Defaults (can be overridden by CLI)
# -----------------------------------------------------------------------------
DEFAULT_LOGS_DIR = Path("/home/coope/logs")
DEFAULT_COMPOSE_DIR = Path("/opt/stacks/wazuh-agent-unifi-2")
DEFAULT_COMPOSE_FILE = "compose.yaml"

DEFAULT_CONTAINER_NAME = "wazuh-agent-unifi-snapshots"

DEFAULT_SLEEP_AFTER_FIRST_MONGO = 30
DEFAULT_SLEEP_AFTER_RESTART = 30
DEFAULT_LOOP_MINUTES = 10.0  # -t / --loop-minutes


DEFAULT_MONGO_CMD: List[str] = [
    "python3",
    "mongo-get.py",
    "--clean-old-outputs",
    "--mode", "all",
    "--lookback-hours", "2",
    "--no-keypaths",
    "--emit-wazuh-syslog",
    "--ship-to-spool",
    "--dedupe-against-wazuh",
    "--ca-cert", "/var/ossec/etc/root-ca.pem",
    "--exclude-target", "local.startup_log",
    "--exclude-target", "ace_stat.*",
    "--insecure",
]


# -----------------------------------------------------------------------------
# Time helpers
# -----------------------------------------------------------------------------
def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%SZ")


def local_stamp() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


# -----------------------------------------------------------------------------
# Logging / tee helpers
# -----------------------------------------------------------------------------
def ensure_dirs(runs_dir: Path) -> None:
    runs_dir.mkdir(parents=True, exist_ok=True)


def write_tee(run_fp, out_fp, text: str) -> None:
    run_fp.write(text)
    run_fp.flush()
    out_fp.write(text)
    out_fp.flush()
    print(text, end="", flush=True)


def banner(run_fp, out_fp, msg: str) -> None:
    write_tee(run_fp, out_fp, f"\n=== [{local_stamp()}] {msg} ===\n")


def run_command_stream(
    run_fp,
    out_fp,
    cmd: List[str],
    cwd: Optional[Path] = None,
    env: Optional[dict] = None,
    label: Optional[str] = None,
) -> int:
    """
    Run a command and stream combined stdout/stderr to:
      - screen
      - per-run file (run+...txt)
      - shared output file (output.txt; truncated only at program start)
    """
    if label:
        banner(run_fp, out_fp, label)

    cmd_str = " ".join(cmd)
    write_tee(run_fp, out_fp, f"[{local_stamp()}] $ {cmd_str}\n")

    try:
        p = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except FileNotFoundError as e:
        write_tee(run_fp, out_fp, f"[{local_stamp()}] ERROR: {e}\n")
        return 127

    assert p.stdout is not None
    for line in p.stdout:
        write_tee(run_fp, out_fp, line)

    rc = p.wait()
    write_tee(run_fp, out_fp, f"[{local_stamp()}] -> exit_code={rc}\n")
    return rc


def run_command_capture(
    cmd: List[str],
    cwd: Optional[Path] = None,
) -> Tuple[int, str]:
    """
    Run and capture stdout+stderr as text (non-streaming).
    Used for parsing docker compose config.
    """
    try:
        p = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    except FileNotFoundError:
        return 127, ""
    out, _ = p.communicate()
    return p.returncode, out or ""


# -----------------------------------------------------------------------------
# Docker / Compose helpers
# -----------------------------------------------------------------------------
def require_prereqs_or_exit(run_fp, out_fp, logs_dir: Path, compose_dir: Path, compose_file: Path) -> None:
    for tool in ("docker", "python3"):
        if shutil.which(tool) is None:
            banner(run_fp, out_fp, f"FATAL: required tool not found in PATH: {tool}")
            sys.exit(2)

    if not logs_dir.exists():
        banner(run_fp, out_fp, f"FATAL: logs directory does not exist: {logs_dir}")
        sys.exit(2)

    mongo_script = logs_dir / "mongo-get.py"
    if not mongo_script.exists():
        banner(run_fp, out_fp, f"FATAL: mongo-get.py not found at: {mongo_script}")
        sys.exit(2)

    if not compose_dir.exists():
        banner(run_fp, out_fp, f"FATAL: compose directory does not exist: {compose_dir}")
        sys.exit(2)

    if not compose_file.exists():
        banner(run_fp, out_fp, f"FATAL: compose file not found at: {compose_file}")
        sys.exit(2)

    rc = run_command_stream(run_fp, out_fp, ["docker", "compose", "version"], label="Check docker compose")
    if rc != 0:
        banner(run_fp, out_fp, "FATAL: 'docker compose' not working (compose plugin missing/broken).")
        sys.exit(2)

    rc = run_command_stream(run_fp, out_fp, ["docker", "ps"], label="Check docker ps")
    if rc != 0:
        banner(run_fp, out_fp, "FATAL: docker ps not working (permissions/daemon).")
        sys.exit(2)


def docker_ps_names(run_fp, out_fp) -> List[str]:
    cmd = ["docker", "ps", "--format", "{{.Names}}"]
    rc = run_command_stream(run_fp, out_fp, cmd, label="docker ps (names)")
    if rc != 0:
        raise RuntimeError("docker ps failed; cannot continue safely.")
    rc2, out = run_command_capture(cmd)
    if rc2 != 0:
        raise RuntimeError("docker ps capture failed; cannot continue safely.")
    return [x.strip() for x in out.splitlines() if x.strip()]


def compose_base(compose_file: Path) -> List[str]:
    return ["docker", "compose", "-f", str(compose_file)]


def list_compose_services(run_fp, out_fp, compose_dir: Path, compose_file: Path) -> List[str]:
    cmd = compose_base(compose_file) + ["config", "--services"]
    rc = run_command_stream(run_fp, out_fp, cmd, cwd=compose_dir, label="docker compose config --services")
    if rc != 0:
        return []
    rc2, out = run_command_capture(cmd, cwd=compose_dir)
    if rc2 != 0:
        return []
    return [x.strip() for x in out.splitlines() if x.strip()]


def detect_service_by_container_name(
    run_fp,
    out_fp,
    compose_dir: Path,
    compose_file: Path,
    container_name: str,
) -> Optional[str]:
    """
    Parse `docker compose config` output to find the service whose `container_name:` matches.
    """
    cmd = compose_base(compose_file) + ["config"]
    rc, out = run_command_capture(cmd, cwd=compose_dir)
    if rc != 0 or not out:
        banner(run_fp, out_fp, "WARN: unable to run 'docker compose config' to auto-detect service name.")
        return None

    in_services = False
    current_service: Optional[str] = None

    for raw in out.splitlines():
        line = raw.rstrip("\n")

        if line.strip() == "services:":
            in_services = True
            current_service = None
            continue

        if not in_services:
            continue

        # service header lines: "  servicename:"
        if line.startswith("  ") and not line.startswith("    ") and line.strip().endswith(":"):
            current_service = line.strip()[:-1]
            continue

        if current_service and "container_name:" in line:
            val = line.split("container_name:", 1)[1].strip().strip("'\"")
            if val == container_name:
                return current_service

    return None


def restart_target(
    run_fp,
    out_fp,
    compose_dir: Path,
    compose_file: Path,
    container_name: str,
    service_override: Optional[str] = None,
) -> bool:
    """
    1) Prefer docker compose restart <service> (service auto-detected by container_name)
    2) Fallback: docker restart <container_name>
    """
    service_name = service_override

    if service_name:
        banner(run_fp, out_fp, f"Using user-provided compose service name: {service_name}")
    else:
        banner(run_fp, out_fp, f"Auto-detecting compose service for container_name='{container_name}' ...")
        service_name = detect_service_by_container_name(run_fp, out_fp, compose_dir, compose_file, container_name)
        if service_name:
            banner(run_fp, out_fp, f"Detected compose service: {service_name}")
        else:
            banner(run_fp, out_fp, "WARN: Could not detect compose service from container_name.")

    if service_name:
        rc = run_command_stream(
            run_fp,
            out_fp,
            compose_base(compose_file) + ["restart", service_name],
            cwd=compose_dir,
            label=f"docker compose restart {service_name}",
        )
        if rc == 0:
            return True
        banner(run_fp, out_fp, "WARN: docker compose restart failed; will attempt fallback docker restart.")

    rc2 = run_command_stream(
        run_fp,
        out_fp,
        ["docker", "restart", container_name],
        label=f"docker restart {container_name} (fallback)",
    )
    return rc2 == 0


# -----------------------------------------------------------------------------
# Main loop
# -----------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Runs mongo-get.py, waits, restarts snapshots agent, waits, runs mongo-get.py again; repeats every -t minutes."
    )
    p.add_argument(
        "-t",
        "--loop-minutes",
        type=float,
        default=DEFAULT_LOOP_MINUTES,
        help="Minutes between loop starts (default: 10).",
    )
    p.add_argument(
        "--sleep-after-first",
        type=int,
        default=DEFAULT_SLEEP_AFTER_FIRST_MONGO,
        help="Seconds to sleep after first mongo-get.py (default: 30).",
    )
    p.add_argument(
        "--sleep-after-restart",
        type=int,
        default=DEFAULT_SLEEP_AFTER_RESTART,
        help="Seconds to sleep after restart before second mongo-get.py (default: 30).",
    )
    p.add_argument(
        "--logs-dir",
        type=str,
        default=str(DEFAULT_LOGS_DIR),
        help="Directory containing mongo-get.py and where runs/ will be created (default: /home/coope/logs).",
    )
    p.add_argument(
        "--compose-dir",
        type=str,
        default=str(DEFAULT_COMPOSE_DIR),
        help="Directory containing compose.yaml (default: /opt/stacks/wazuh-agent-unifi-2).",
    )
    p.add_argument(
        "--compose-file",
        type=str,
        default=DEFAULT_COMPOSE_FILE,
        help="Compose file name inside compose-dir (default: compose.yaml).",
    )
    p.add_argument(
        "--container-name",
        type=str,
        default=DEFAULT_CONTAINER_NAME,
        help="Target docker container name to restart/verify (default: wazuh-agent-unifi-snapshots).",
    )
    p.add_argument(
        "--service-name",
        type=str,
        default="",
        help="Optional override: docker compose *service* name to restart (if you know it).",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()

    logs_dir = Path(args.logs_dir).resolve()
    runs_dir = logs_dir / "runs"

    compose_dir = Path(args.compose_dir).resolve()
    compose_file = (compose_dir / args.compose_file).resolve()

    container_name = args.container_name
    service_override = args.service_name.strip() or None

    loop_seconds = max(1, int(args.loop_minutes * 60))

    ensure_dirs(runs_dir)

    output_file = runs_dir / "output.txt"

    # Truncate output.txt ONCE at program start, then append forever
    with output_file.open("w", encoding="utf-8") as fp:
        fp.write(f"=== [{local_stamp()}] logger.py started (output.txt truncated on start) ===\n")
        fp.write(f"=== loop_minutes={args.loop_minutes} sleep_after_first={args.sleep_after_first}s sleep_after_restart={args.sleep_after_restart}s ===\n")
        fp.write(f"=== logs_dir={logs_dir} compose_dir={compose_dir} compose_file={compose_file} container_name={container_name} ===\n")
        if service_override:
            fp.write(f"=== service_override={service_override} ===\n")
        fp.flush()

    while True:
        loop_start = time.time()
        stamp = utc_stamp()
        run_file = runs_dir / f"run+{stamp}.txt"

        with run_file.open("w", encoding="utf-8") as run_fp, output_file.open("a", encoding="utf-8") as out_fp:
            banner(run_fp, out_fp, f"NEW LOOP START (run file: {run_file.name})")

            require_prereqs_or_exit(run_fp, out_fp, logs_dir, compose_dir, compose_file)

            services = list_compose_services(run_fp, out_fp, compose_dir, compose_file)
            if services:
                write_tee(run_fp, out_fp, f"[{local_stamp()}] compose services: {services}\n")
            else:
                write_tee(run_fp, out_fp, f"[{local_stamp()}] compose services: (unable to list)\n")

            banner(run_fp, out_fp, "Checking target container exists in docker ps before proceeding")
            names_before = docker_ps_names(run_fp, out_fp)
            if container_name not in names_before:
                banner(run_fp, out_fp, f"FATAL: '{container_name}' NOT FOUND in docker ps; exiting.")
                write_tee(run_fp, out_fp, f"docker ps names seen: {names_before}\n")
                sys.exit(5)

            rc = run_command_stream(
                run_fp,
                out_fp,
                DEFAULT_MONGO_CMD,
                cwd=logs_dir,
                label="Run mongo-get.py (first pass)",
            )
            if rc != 0:
                banner(run_fp, out_fp, "FATAL: mongo-get.py failed on first pass; exiting.")
                sys.exit(rc)

            banner(run_fp, out_fp, f"Sleeping {args.sleep_after_first}s after first mongo-get.py")
            time.sleep(args.sleep_after_first)

            ok = restart_target(
                run_fp,
                out_fp,
                compose_dir=compose_dir,
                compose_file=compose_file,
                container_name=container_name,
                service_override=service_override,
            )
            if not ok:
                banner(run_fp, out_fp, "FATAL: restart failed (compose + fallback docker restart). Exiting.")
                sys.exit(6)

            banner(run_fp, out_fp, "Confirming container is present in docker ps after restart; if not, exit.")
            names_after = docker_ps_names(run_fp, out_fp)
            if container_name not in names_after:
                banner(run_fp, out_fp, f"FATAL: '{container_name}' NOT FOUND in docker ps after restart; exiting.")
                write_tee(run_fp, out_fp, f"docker ps names seen: {names_after}\n")
                sys.exit(7)

            banner(run_fp, out_fp, f"Container '{container_name}' is alive after restart.")

            banner(run_fp, out_fp, f"Sleeping {args.sleep_after_restart}s after restart")
            time.sleep(args.sleep_after_restart)

            rc2 = run_command_stream(
                run_fp,
                out_fp,
                DEFAULT_MONGO_CMD,
                cwd=logs_dir,
                label="Run mongo-get.py (second pass after restart)",
            )
            if rc2 != 0:
                banner(run_fp, out_fp, "FATAL: mongo-get.py failed on second pass; exiting.")
                sys.exit(rc2)

            banner(run_fp, out_fp, "LOOP COMPLETE")

        elapsed = time.time() - loop_start
        remaining = loop_seconds - elapsed
        if remaining > 0:
            with output_file.open("a", encoding="utf-8") as out_fp:
                msg = f"\n=== [{local_stamp()}] Sleeping {int(remaining)}s until next loop (period={args.loop_minutes}m) ===\n"
                out_fp.write(msg)
                out_fp.flush()
                print(msg, end="", flush=True)
            time.sleep(remaining)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n[{local_stamp()}] Stopped by user (Ctrl+C).", flush=True)
        sys.exit(0)
