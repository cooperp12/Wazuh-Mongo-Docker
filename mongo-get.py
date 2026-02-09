#!/usr/bin/env python3
from __future__ import annotations

# -----------------------------------------------------------------------------
# UniFi Mongo Exporter → Wazuh NDJSON spool (with optional hash de-dupe)
#
# This script pulls security/telemetry events directly from the UniFi Controller’s
# MongoDB (inside the controller Docker container via `docker exec ... mongo`),
# transforms them into Wazuh-friendly JSON, and writes them as NDJSON (one JSON
# object per line) for reliable ingestion by Wazuh logcollector.
#
# Why MongoDB:
# - UniFi controller side-car .log files can be incomplete, inconsistent, and
#   difficult to deduplicate or replay reliably. MongoDB is a higher-fidelity
#   source of truth for controller events.
#
# What it does:
# - Exports MongoDB documents from selected DB/collections.
# - Filters noise (WiFi noise excluded by default) and supports allowlists via
#   `--mode` (unless `--mode all`).
# - Normalises Mongo shell / BSON oddities (Mongo 3.6-style Long/Binary/UUID/etc)
#   into plain JSON-friendly types (strings/numbers), avoiding empty `{}` blobs.
# - Attaches reliable timestamps to every included document:
#     unifi_event_time_utc
#     unifi_event_time_sydney
#     unifi_objectid_time_utc      (if _id is an ObjectId)
#     unifi_objectid_time_sydney   (if _id is an ObjectId)
#     unifi_event_time_source
#     unifi_event_time_epoch_ms
#   and also:
#     @timestamp        (Australia/Sydney ISO-8601 with offset)
#     @timestamp_utc    (UTC ISO-8601 Z)
# - Computes a stable per-document fingerprint:
#     unifi_doc_sha256 = sha256(canonical_json({unifi_db, unifi_collection, doc_without_unifi_*}))
#
# Reliable shipping (“fixed spool file” approach):
# - Wazuh tracks per-file state (inode/path + last offset). If a *new* file is
#   discovered already “full”, logcollector can start at EOF and only ship future
#   appends — which looks like “valid JSON/rules but nothing ingests”.
# - To make replays reliable, this script can write to a *fixed* spool file:
#     inbox/unifi_spool.ndjson
#   using: truncate first → stream JSON-per-line. That creates “new bytes” every
#   run, which logcollector reliably ships.
# - Optional “probe” begin/end markers can be included so you can prove shipping
#   occurred end-to-end.
#
# Optional: Wazuh “exists-by-hash” gate (prevents continuous duplicate re-ingest):
# - When `--dedupe-against-wazuh` is enabled, the script queries the Wazuh Indexer
#   via `_msearch` for each `unifi_doc_sha256` and ONLY ships documents that are
#   NOT already indexed.
# - Important safety behaviour:
#   - The Wazuh preflight happens BEFORE any spool file is truncated/overwritten.
#   - If the Wazuh check fails (auth/TLS/index unreachable), the script prints the
#     error and DOES NOT modify the spool file (avoids losing a known-good spool).
# - Any “missing” documents may also be written to a `to-add+...` file alongside
#   the spool/output, preserving NDJSON format for later replay.
#
# Wazuh Indexer config (read from .env; script directory preferred):
#   WAZUH_INDEXER_URL=https://192.168.x.x:9200
#   WAZUH_INDEXER_USER=...
#   WAZUH_INDEXER_PASS=...
# Optional:
#   WAZUH_INDEX=wazuh-archives-*                (or alerts + archives)
#   WAZUH_HASH_FIELD=data.unifi_doc_sha256.keyword
#   WAZUH_CA_CERT=/path/to/root-ca.pem
#   WAZUH_AGENT_NAME=<optional restrict to one agent>
#   WAZUH_AGENT_ID=<optional restrict to one agent>
#
# TLS options for the Wazuh existence check:
# - Default: verify TLS using system trust store (verify=True)
# - --ca-cert <path> : verify using provided CA bundle
# - --insecure       : disable TLS verification (verify=False)  ⚠️ not recommended
# - --allow-insecure-fallback : if --ca-cert is missing, warn and fall back to insecure
#
# Wazuh mapping conflict guard (data.data):
# - Wazuh stores decoded JSON under alert field `data`.
# - If UniFi documents also have a top-level `data` key that is an object/array,
#   the ingested shape can become `data.data = {...}` which may conflict with an
#   index template expecting a keyword, causing mapper_parsing_exception.
# - This script avoids that by moving doc["data"] (if dict/list) to doc["unifi_data"]
#   (or unifi_data_2), preserving content while avoiding clashes.
#
# Optional flattening (reduces ingest failures on large/variable Mongo docs):
# - Flattening removes deep nesting / arrays-of-objects into derived top-level
#   fields so Wazuh JSON decoding and index templates are less likely to hit
#   “too many fields” / complexity limits.
# - Flattened fields are computed AFTER `unifi_doc_sha256` so fingerprints remain
#   stable across flattening tweaks.
# - By default originals are dropped to reduce payload (configurable if enabled).
#
# Example (recommended: reliable replay + hash de-dupe, safe TLS):
#   python3 mongo-get.py --clean-old-outputs --mode all --no-keypaths -a \
#     --emit-wazuh-syslog \
#     --ship-to-spool \
#     --dedupe-against-wazuh \
#     --ca-cert /var/ossec/etc/root-ca.pem \
#     --exclude-target local.startup_log \
#     --exclude-target ace_stat.*
#
# Wazuh ingestion tip:
# - Because output lines are raw JSON, configure the agent localfile with:
#     <log_format>json</log_format>
#   and avoid watching the same spool file via both an explicit path and a wildcard.
# -----------------------------------------------------------------------------

import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
import warnings
from collections import Counter
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:
    from dotenv import load_dotenv  # pip install python-dotenv
except ImportError:
    load_dotenv = None

try:
    import requests
except ImportError:
    requests = None  # type: ignore

try:
    from urllib3.exceptions import InsecureRequestWarning
except Exception:
    InsecureRequestWarning = None

try:
    from zoneinfo import ZoneInfo  # py3.9+
    SYD_TZ = ZoneInfo("Australia/Sydney")
    SYD_TZ_NAME = "Australia/Sydney"
except Exception:
    SYD_TZ = dt.timezone(dt.timedelta(hours=11))
    SYD_TZ_NAME = "fixed:+11:00"


# ------------------------- utilities -------------------------


def eprint(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def load_env_file() -> None:
    if load_dotenv is None:
        return
    script_dir = Path(__file__).resolve().parent
    env_path = script_dir / ".env"
    if env_path.exists():
        load_dotenv(dotenv_path=env_path)
        print(f"Loaded .env from {env_path}", flush=True)
    else:
        load_dotenv()


def _ts_utc_compact(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y%m%d-%H%M%SZ")


def _iso_z(t: dt.datetime) -> str:
    t = t.astimezone(dt.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _iso_local(t: dt.datetime) -> str:
    t = t.astimezone(SYD_TZ)
    return t.isoformat(timespec="milliseconds")


def _canonical_json_bytes(obj: Any) -> bytes:
    s = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return s.encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_print_json_snippet(obj: Any, max_chars: int = 1800) -> str:
    try:
        s = json.dumps(obj, ensure_ascii=False, indent=2)
    except Exception:
        s = str(obj)
    if len(s) > max_chars:
        return s[:max_chars] + "\n... (truncated)"
    return s


def chunks(lst: List[Any], n: int) -> Iterable[List[Any]]:
    for i in range(0, len(lst), n):
        yield lst[i : i + n]


# ------------------------- selection config -------------------------

WIFI_NOISE_WILDCARDS: List[str] = [
    "*WIFI*",
    "*WLAN*",
    "*WIRELESS*",
    "*SSID*",
    "*ROAM*",
    "*RADIO*",
    "*CHANNEL*",
    "*AP_*",
    "*STA_*",
    "*ASSOC*",
    "*DISASSOC*",
    "*CLIENT_ASSOC*",
    "*CLIENT_DISCONNECT*",
    "*WIRELESS_CLIENT*",
]

SECURITY_KEY_WILDCARDS: List[str] = [
    "*SECURITY*",
    "*THREAT*",
    "*INTRUSION*",
    "*IPS*",
    "*IDS*",
    "*MALWARE*",
    "*BOTNET*",
    "*C2*",
    "*EXPLOIT*",
    "*VULN*",
    "*FIREWALL*",
    "*FW_*",
    "*BLOCK*",
    "*PORT*SCAN*",
    "*BRUTE*FORCE*",
    "*AUTH*FAIL*",
    "*LOGIN*FAIL*",
    "*DENY*",
]

ADMIN_KEY_WILDCARDS: List[str] = [
    "ACCESSED_NETWORK_WEB",
    "*ACCESSED_*",
    "*ADMIN*",
    "*USER_*",
    "*LOGIN*",
    "*LOGOUT*",
    "*MFA*",
    "*PASSWORD*",
    "*CREDENTIAL*",
    "*SETTINGS*",
    "*CONFIG*",
]

TARGETS_ALL: Dict[str, list[str]] = {
    "ace": [
        "admin_activity_log",
        "event",
        "systemevent",
        "trigger_log",
        "ipsalert",
        "threat_log_view",
        "firewallrule",
        "firewall_policy",
        "traffic_rule",
        "nat_rule",
        "routing",
        "wan_sla",
        "admin",
        "user",
        "usergroup",
        "task",
        "version_history",
        "crashlog",
        "appstate_log",
    ],
    "ace_audit": ["traffic_flow"],
    "ace_stat": [
        "wifi_connection_event",
        "stat_minute",
        "stat_5minutes",
        "stat_hourly",
        "stat_daily",
        "pingtest",
        "downtime",
    ],
    "local": ["startup_log"],
    "config": ["system.sessions"],
    "admin": ["system.version"],
}

TARGETS_SECURITY_ADMIN: Dict[str, list[str]] = {
    "ace": [
        "admin_activity_log",
        "event",
        "systemevent",
        "trigger_log",
        "ipsalert",
        "threat_log_view",
        "firewallrule",
        "firewall_policy",
        "traffic_rule",
        "nat_rule",
        "routing",
        "wan_sla",
    ],
    "ace_audit": ["traffic_flow"],
    "config": ["system.sessions"],
}

TARGETS_SECURITY_ONLY: Dict[str, list[str]] = {
    "ace": [
        "event",
        "systemevent",
        "trigger_log",
        "ipsalert",
        "threat_log_view",
        "firewallrule",
        "firewall_policy",
        "traffic_rule",
        "nat_rule",
        "routing",
        "wan_sla",
    ],
    "ace_audit": ["traffic_flow"],
}

TARGETS_ADMIN_ONLY: Dict[str, list[str]] = {
    "ace": [
        "admin_activity_log",
        "admin",
        "user",
        "usergroup",
        "task",
        "version_history",
        "appstate_log",
    ],
    "config": ["system.sessions"],
}

BYPASS_ALLOWLIST: set[tuple[str, str]] = {
    ("ace", "firewall_policy"),
    ("ace", "firewallrule"),
    ("ace", "nat_rule"),
    ("ace", "routing"),
    ("ace", "traffic_rule"),
    ("ace", "version_history"),
    ("ace", "wan_sla"),
    ("ace_audit", "traffic_flow"),
}

OBJID_RE = re.compile(r"^[0-9a-fA-F]{24}$")
ID_SUFFIX_EPOCH_RE = re.compile(r"-(\d{10,13})$")

DEFAULT_CLEAN_GLOBS = ["output+*.json", "output+*.ndjson", "output+*.wazuh.log"]


# ------------------------- helpers -------------------------


def _compute_doc_fingerprint(unifi_db: str, unifi_collection: str, doc: Dict[str, Any]) -> str:
    doc_for_hash = dict(doc)
    for k in list(doc_for_hash.keys()):
        if k.startswith("unifi_") or k.startswith("@"):
            doc_for_hash.pop(k, None)
    doc_for_hash.pop("key_paths", None)
    payload = {"unifi_db": unifi_db, "unifi_collection": unifi_collection, "doc": doc_for_hash}
    return _sha256_hex(_canonical_json_bytes(payload))


def iter_keypaths(obj: Any, prefix: str = "") -> Iterable[str]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            kp = f"{prefix}.{k}" if prefix else str(k)
            yield kp
            yield from iter_keypaths(v, kp)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            kp = f"{prefix}[{i}]"
            yield kp
            yield from iter_keypaths(v, kp)


def iter_string_values(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_string_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_string_values(v)


def matches_any_pattern(value: str, patterns: List[str]) -> bool:
    v = value.upper()
    for pat in patterns:
        if fnmatchcase(v, pat.upper()):
            return True
    return False


def doc_has_wifi_noise(doc: Dict[str, Any]) -> bool:
    for s in iter_string_values(doc):
        if matches_any_pattern(s, WIFI_NOISE_WILDCARDS):
            return True
    return False


def doc_matches_allowlist(doc: Dict[str, Any], allow_patterns: List[str]) -> bool:
    common_fields = ("key", "event_type", "msg", "message", "subtype", "type", "category", "name")
    for f in common_fields:
        v = doc.get(f)
        if isinstance(v, str) and matches_any_pattern(v, allow_patterns):
            return True
    for s in iter_string_values(doc):
        if matches_any_pattern(s, allow_patterns):
            return True
    return False


def _dt_from_epoch(value: int) -> Optional[dt.datetime]:
    try:
        v = int(value)
    except Exception:
        return None
    if v <= 0:
        return None
    if v >= 1_000_000_000_000:
        sec = v / 1000.0
    else:
        sec = float(v)
    try:
        return dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc)
    except Exception:
        return None


def _try_parse_iso(s: str) -> Optional[dt.datetime]:
    s = (s or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s2 = s[:-1] + "+00:00"
    else:
        s2 = s
    try:
        d = dt.datetime.fromisoformat(s2)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc)
    except Exception:
        return None


def _objectid_time_utc(oid: Any) -> Optional[dt.datetime]:
    if not isinstance(oid, str):
        return None
    if not OBJID_RE.match(oid):
        return None
    try:
        sec = int(oid[0:8], 16)
        return dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc)
    except Exception:
        return None


def _derive_time_from_id_suffix(doc_id: Any) -> Optional[dt.datetime]:
    if not isinstance(doc_id, str):
        return None
    m = ID_SUFFIX_EPOCH_RE.search(doc_id)
    if not m:
        return None
    try:
        val = int(m.group(1))
    except Exception:
        return None
    return _dt_from_epoch(val)


def _extract_time_value(v: Any) -> Optional[dt.datetime]:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return _dt_from_epoch(int(v))
    if isinstance(v, str):
        s = v.strip()
        if not s:
            return None
        if s.isdigit():
            return _dt_from_epoch(int(s))
        return _try_parse_iso(s)
    if isinstance(v, dict):
        if "$numberLong" in v and isinstance(v["$numberLong"], str) and v["$numberLong"].strip().lstrip("-").isdigit():
            return _dt_from_epoch(int(v["$numberLong"]))
        if "$date" in v:
            if isinstance(v["$date"], str):
                return _try_parse_iso(v["$date"])
            if isinstance(v["$date"], (int, float)):
                return _dt_from_epoch(int(v["$date"]))
        return None
    return None


_TIME_KEY_PRIORITIES: List[Tuple[int, Tuple[str, ...]]] = [
    (0, ("time", "datetime", "creation_timestamp", "timestamp", "ts")),
    (1, ("event_time", "eventTime", "event_timestamp", "eventTimestamp")),
    (2, ("created", "created_at", "createdAt", "created_time", "create_time")),
    (3, ("start", "start_time", "startTime", "login_time", "loginTime")),
    (4, ("last_seen", "lastSeen", "last_activity", "lastActivity", "updated", "updated_at", "updatedAt")),
    (5, ("expire", "expires", "expires_at", "expiry", "expiration", "exp")),
]


def _time_key_priority(key: str) -> int:
    k = key.lower()
    for prio, names in _TIME_KEY_PRIORITIES:
        for n in names:
            if k == n.lower():
                return prio
    if "timestamp" in k or k.endswith("_ts"):
        return 6
    if "time" in k:
        return 7
    if "date" in k:
        return 8
    return 99


def _walk_time_candidates(obj: Any, path: str = "") -> Iterable[Tuple[int, str, dt.datetime]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else k
            dtx = _extract_time_value(v)
            if dtx is not None:
                yield (_time_key_priority(k), p, dtx)
            yield from _walk_time_candidates(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            p = f"{path}[{i}]"
            yield from _walk_time_candidates(v, p)


def _choose_best_time(doc: Dict[str, Any], export_dt: dt.datetime) -> Tuple[dt.datetime, str]:
    now = export_dt.astimezone(dt.timezone.utc)
    min_ok = dt.datetime(2000, 1, 1, tzinfo=dt.timezone.utc)
    max_ok = now + dt.timedelta(days=2)

    best: Optional[Tuple[int, str, dt.datetime]] = None
    for prio, pth, dtx in _walk_time_candidates(doc, ""):
        if dtx < min_ok or dtx > max_ok:
            continue
        cand = (prio, pth, dtx)
        if best is None:
            best = cand
        else:
            if cand[0] < best[0] or (cand[0] == best[0] and cand[2] > best[2]):
                best = cand

    if best is not None:
        return best[2], f"path:{best[1]}"

    return now, "export_time_fallback"


def attach_unifi_timestamps(doc: Dict[str, Any], export_dt: dt.datetime) -> None:
    oid = doc.get("_id")
    oid_dt = _objectid_time_utc(oid)
    if oid_dt is not None:
        doc["unifi_objectid_time_utc"] = _iso_z(oid_dt)
        doc["unifi_objectid_time_sydney"] = _iso_local(oid_dt)

    for src, val in (
        ("time", doc.get("time")),
        ("datetime", doc.get("datetime")),
        ("creation_timestamp", doc.get("creation_timestamp")),
    ):
        dtx = _extract_time_value(val)
        if dtx is not None:
            doc["unifi_event_time_utc"] = _iso_z(dtx)
            doc["unifi_event_time_sydney"] = _iso_local(dtx)
            doc["unifi_event_time_source"] = src
            doc["unifi_event_time_epoch_ms"] = int(dtx.timestamp() * 1000)
            doc["@timestamp"] = doc["unifi_event_time_sydney"]
            doc["@timestamp_utc"] = doc["unifi_event_time_utc"]
            return

    id_dt = _derive_time_from_id_suffix(oid)
    if id_dt is not None:
        doc["unifi_event_time_utc"] = _iso_z(id_dt)
        doc["unifi_event_time_sydney"] = _iso_local(id_dt)
        doc["unifi_event_time_source"] = "id_suffix_epoch"
        doc["unifi_event_time_epoch_ms"] = int(id_dt.timestamp() * 1000)
        doc["@timestamp"] = doc["unifi_event_time_sydney"]
        doc["@timestamp_utc"] = doc["unifi_event_time_utc"]
        return

    best_dt, best_src = _choose_best_time(doc, export_dt)
    doc["unifi_event_time_utc"] = _iso_z(best_dt)
    doc["unifi_event_time_sydney"] = _iso_local(best_dt)
    doc["unifi_event_time_source"] = best_src
    doc["unifi_event_time_epoch_ms"] = int(best_dt.timestamp() * 1000)
    doc["@timestamp"] = doc["unifi_event_time_sydney"]
    doc["@timestamp_utc"] = doc["unifi_event_time_utc"]


def _apply_exclude_targets(targets: Dict[str, list[str]], exclude: List[str]) -> Dict[str, list[str]]:
    if not exclude:
        return targets
    out: Dict[str, list[str]] = {}
    pats = [p.strip().lower() for p in exclude if (p or "").strip()]
    for db_name, colls in targets.items():
        kept: list[str] = []
        for coll in colls:
            key = f"{db_name}.{coll}".lower()
            excluded = False
            for pat in pats:
                if "." in pat:
                    if fnmatchcase(key, pat):
                        excluded = True
                        break
                else:
                    if fnmatchcase(coll.lower(), pat):
                        excluded = True
                        break
            if not excluded:
                kept.append(coll)
        if kept:
            out[db_name] = kept
    return out


def _cleanup_old_outputs(dirs: List[Path], globs: List[str], dry_run: bool = False) -> int:
    deleted = 0
    seen: set[Path] = set()
    for d in dirs:
        if not d.exists() or not d.is_dir():
            continue
        for g in globs:
            for p in d.glob(g):
                try:
                    rp = p.resolve()
                except Exception:
                    rp = p
                if rp in seen:
                    continue
                seen.add(rp)
                if not p.is_file():
                    continue
                if dry_run:
                    print(f"[mongo-get] CLEAN(dry-run): would delete {p}", file=sys.stderr)
                    continue
                try:
                    p.unlink()
                    deleted += 1
                except Exception as e:
                    print(f"[mongo-get] CLEAN WARN: could not delete {p}: {e}", file=sys.stderr)
    return deleted


def fix_unifi_data_field_for_wazuh(doc: Dict[str, Any]) -> None:
    v = doc.get("data")
    if not isinstance(v, (dict, list)):
        return

    if isinstance(v, dict):
        for k in ("bytes_rx", "packets_rx", "bytes_tx", "packets_tx"):
            if k in v and k not in doc:
                doc[k] = v[k]

    if "unifi_data" not in doc:
        doc["unifi_data"] = v
    else:
        doc["unifi_data_2"] = v

    doc.pop("data", None)


def compute_unifi_mongo_id_obj_from_raw_id(raw_id: Any) -> str:
    if isinstance(raw_id, (dict, list)):
        return _sha256_hex(_canonical_json_bytes(raw_id))
    if raw_id is None:
        return ""
    return str(raw_id)


def normalize_id_to_unifi_mongo_id_obj(doc: Dict[str, Any]) -> None:
    if "_id" not in doc:
        return
    doc["unifi_mongo_id_obj"] = compute_unifi_mongo_id_obj_from_raw_id(doc.get("_id"))
    doc.pop("_id", None)


def _sanitize_flat_key(raw: str, sep: str) -> str:
    s = str(raw).strip()
    s = s.replace(".", sep).replace("/", sep).replace("\\", sep).replace(":", sep)
    s = re.sub(r"\s+", "_", s)
    s = re.sub(rf"[^A-Za-z0-9_@\-\{re.escape(sep)}]", sep, s)
    s = re.sub(rf"{re.escape(sep)}+", sep, s).strip(sep)
    return s or "field"


def _to_flat_scalar(v: Any, *, max_chars: int) -> Optional[str]:
    if v is None:
        return None
    if isinstance(v, bool):
        s = "true" if v else "false"
    elif isinstance(v, (int, float)):
        s = str(v)
    elif isinstance(v, str):
        s = v
    else:
        try:
            s = str(v)
        except Exception:
            return None
    if max_chars > 0 and len(s) > max_chars:
        return s[:max_chars] + "...(truncated)"
    return s


def flatten_document_all(
    doc: Dict[str, Any],
    *,
    sep: str = "-",
    max_depth: int = 12,
    max_list_elems: int = 50,
    max_fields: int = 1200,
    max_value_chars: int = 4096,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    truncated = False

    def add(key: str, val: Any) -> None:
        nonlocal truncated
        if val is None:
            return
        if len(out) >= max_fields:
            truncated = True
            return
        k = _sanitize_flat_key(key, sep)
        if k in out:
            i = 2
            while f"{k}_{i}" in out:
                i += 1
            k = f"{k}_{i}"
        out[k] = val

    def add_json(prefix: str, v: Any) -> None:
        try:
            s = json.dumps(v, ensure_ascii=False, separators=(",", ":"), default=str)
        except Exception:
            s = str(v)
        add(prefix, _to_flat_scalar(s, max_chars=max_value_chars))

    def walk(prefix: str, v: Any, depth: int) -> None:
        nonlocal truncated
        if truncated:
            return
        if v is None:
            return

        if isinstance(v, (str, int, float, bool)):
            add(prefix, _to_flat_scalar(v, max_chars=max_value_chars))
            return

        if depth >= max_depth:
            add_json(prefix, v)
            return

        if isinstance(v, dict):
            if not v:
                add(prefix, "{}")
                return
            for k, vv in v.items():
                p = f"{prefix}{sep}{k}" if prefix else str(k)
                walk(p, vv, depth + 1)
            return

        if isinstance(v, list):
            if not v:
                add(prefix, "[]")
                return

            scalars = []
            all_scalar = True
            for x in v:
                if x is None:
                    continue
                if isinstance(x, (str, int, float, bool)):
                    scalars.append(_to_flat_scalar(x, max_chars=max_value_chars) or "")
                else:
                    all_scalar = False
                    break

            if all_scalar:
                vals = [s for s in scalars[:max_list_elems] if s]
                add(prefix, "|".join(vals) if vals else "")
                if len(v) > max_list_elems:
                    add(f"{prefix}{sep}count", str(len(v)))
                return

            if all(isinstance(x, dict) for x in v[:max_list_elems]):
                agg: Dict[str, Set[str]] = {}
                n = min(len(v), max_list_elems)

                def collect(ep: str, ev: Any, ed: int, tmp: Dict[str, str]) -> None:
                    if ev is None:
                        return
                    if isinstance(ev, (str, int, float, bool)):
                        s = _to_flat_scalar(ev, max_chars=max_value_chars)
                        if s is not None:
                            tmp[ep] = s
                        return
                    if ed >= max_depth:
                        s = _to_flat_scalar(
                            json.dumps(ev, ensure_ascii=False, separators=(",", ":"), default=str),
                            max_chars=max_value_chars,
                        )
                        if s is not None:
                            tmp[ep] = s
                        return
                    if isinstance(ev, dict):
                        for kk, vvv in ev.items():
                            collect(f"{ep}{sep}{kk}" if ep else str(kk), vvv, ed + 1, tmp)
                        return
                    if isinstance(ev, list):
                        s = _to_flat_scalar(
                            json.dumps(ev, ensure_ascii=False, separators=(",", ":"), default=str),
                            max_chars=max_value_chars,
                        )
                        if s is not None:
                            tmp[ep] = s
                        return
                    s = _to_flat_scalar(str(ev), max_chars=max_value_chars)
                    if s is not None:
                        tmp[ep] = s

                for elem in v[:n]:
                    tmp: Dict[str, str] = {}
                    collect("", elem, depth + 1, tmp)
                    for leaf_k, leaf_v in tmp.items():
                        if not leaf_k:
                            continue
                        agg.setdefault(leaf_k, set()).add(str(leaf_v))

                add(f"{prefix}{sep}count", str(len(v)))
                for leaf_k, vals in agg.items():
                    full_key = f"{prefix}{sep}{leaf_k}" if leaf_k else prefix
                    joined = "|".join(sorted(list(vals))[:200])
                    add(full_key, _to_flat_scalar(joined, max_chars=max_value_chars))
                return

            add_json(prefix, v)
            return

        add_json(prefix, v)

    for k, v in doc.items():
        walk(str(k), v, 0)

    if truncated:
        add("unifi_flatten_truncated", "true")
    return out


def _audit_walk(v: Any, path: str, null_counts: Counter, empty_obj_counts: Counter) -> None:
    if v is None:
        null_counts[path] += 1
        return
    if isinstance(v, dict):
        if len(v) == 0:
            empty_obj_counts[path] += 1
            return
        for k, vv in v.items():
            p = f"{path}.{k}" if path else str(k)
            _audit_walk(vv, p, null_counts, empty_obj_counts)
        return
    if isinstance(v, list):
        for vv in v:
            p = f"{path}[]" if path else "[]"
            _audit_walk(vv, p, null_counts, empty_obj_counts)
        return


def _top_counter(counter: Counter, n: int) -> List[Dict[str, Any]]:
    return [{"path": p, "count": int(c)} for p, c in counter.most_common(n)]


# ------------------------- mongo shell builder -------------------------


def _wildcards_to_regex_fragments(wildcards: List[str]) -> List[str]:
    out = []
    for w in wildcards:
        esc = ""
        for ch in w:
            if ch == "*":
                esc += ".*"
            elif ch in r"\.^$|?+()[]{}":
                esc += "\\" + ch
            else:
                esc += ch
        out.append(esc)
    return out


def _build_mongo_js(
    *,
    targets: Dict[str, list[str]],
    mode: str,
    all_events: bool,
    lookback_ms: int,
    fallback_newest: int,
    batch_size: int,
    max_depth: int,
    max_array_elems: int,
    include_wifi_noise: bool,
    keep_binary: bool,
) -> str:
    targets_json = json.dumps(targets, ensure_ascii=False)

    allow: List[str] = []
    if mode in ("security", "security-admin"):
        allow.extend(SECURITY_KEY_WILDCARDS)
    if mode in ("admin", "security-admin"):
        allow.extend(ADMIN_KEY_WILDCARDS)

    allow_regex = _wildcards_to_regex_fragments(allow) if allow else []
    wifi_regex = _wildcards_to_regex_fragments(WIFI_NOISE_WILDCARDS)

    allow_regex_json = json.dumps(allow_regex, ensure_ascii=False)
    wifi_regex_json = json.dumps(wifi_regex, ensure_ascii=False)

    return f"""\
var MODE = "{mode}";
var ALL_EVENTS = {str(bool(all_events)).lower()};
var LOOKBACK_MS = NumberLong({int(lookback_ms)});
var FALLBACK_NEWEST = {int(fallback_newest)};
var BATCH_SIZE = {int(batch_size)};
var MAX_DEPTH = {int(max_depth)};
var MAX_ARRAY_ELEMS = {int(max_array_elems)};
var INCLUDE_WIFI_NOISE = {str(bool(include_wifi_noise)).lower()};
var KEEP_BINARY = {str(bool(keep_binary)).lower()};

var TARGETS = {targets_json};

var ALLOW_REGEX_FRAGMENTS = {allow_regex_json};
var WIFI_REGEX_FRAGMENTS = {wifi_regex_json};

function isUnlimited(n) {{
  return (n === null || n === undefined || Number(n) <= 0);
}}

function isObjectId(v) {{
  return v && typeof v === "object" && (
    v._bsontype === "ObjectID" ||
    (v.constructor && (v.constructor.name === "ObjectId" || v.constructor.name === "ObjectID"))
  );
}}

function isBinary(v) {{
  try {{
    var cname = (v && v.constructor && v.constructor.name) ? v.constructor.name : "";
    return v && typeof v === "object" && (
      v._bsontype === "Binary" ||
      v._bsontype === "BinData" ||
      cname === "BinData" ||
      cname === "Binary"
    );
  }} catch(e) {{
    return false;
  }}
}}

function binaryRedacted(v) {{
  var cname = (v && v.constructor && v.constructor.name) ? v.constructor.name : "";
  var subtype = null;
  var len = null;

  try {{
    if (v && typeof v.subtype === "function") subtype = v.subtype();
    else if (v && v.subtype !== undefined) subtype = v.subtype;
  }} catch(e) {{}}

  try {{
    if (v && typeof v.length === "function") len = v.length();
    else if (v && v.buffer && v.buffer.length !== undefined) len = v.buffer.length;
  }} catch(e2) {{}}

  var o = {{ "_binary_redacted": true }};
  if (cname) o["_type"] = cname;
  if (subtype !== null && subtype !== undefined) o["subtype"] = subtype;
  if (len !== null && len !== undefined) o["len"] = len;
  return o;
}}

function tryNumberLongToValue(v) {{
  try {{
    var cname = (v && v.constructor && v.constructor.name) ? v.constructor.name : "";
    if (cname === "NumberLong" || cname === "Long") {{
      var s = v.toString ? v.toString() : ("" + v);
      var m = /-?\\d+/.exec(s);
      if (m && m[0]) {{
        if (m[0].length > 16) return m[0];
        var n = Number(m[0]);
        if (isNaN(n)) return m[0];
        return n;
      }}
      return s;
    }}
  }} catch(e) {{}}
  return null;
}}

function safeToString(v) {{
  try {{
    if (v && v.toString) {{
      var s = v.toString();
      if (s && s !== "[object Object]") return s;
    }}
  }} catch(e) {{}}
  return null;
}}

function sanitize(v, depth) {{
  if (v === null || v === undefined) return null;

  var t = typeof v;
  if (t === "string" || t === "number" || t === "boolean") return v;

  if (t === "object" && isBinary(v)) {{
    if (KEEP_BINARY) {{
      var st = safeToString(v);
      return st !== null ? st : "[binary]";
    }}
    return binaryRedacted(v);
  }}

  if (t === "object") {{
    var nlv = tryNumberLongToValue(v);
    if (nlv !== null) return nlv;
  }}

  if (v instanceof Date) return v.toISOString ? v.toISOString() : ("" + v);

  if (isObjectId(v)) {{
    try {{
      if (v.str) return v.str;
      var s = "" + v;
      return s.replace(/^ObjectId\\("?(.*?)"?\\)$/, "$1");
    }} catch(e) {{
      return "" + v;
    }}
  }}

  if (t === "object") {{
    var cname = (v && v.constructor && v.constructor.name) ? v.constructor.name : "";
    if (cname && cname !== "Object" && cname !== "Array" && cname !== "Date") {{
      var st2 = safeToString(v);
      if (st2 !== null) return st2;
    }}
    try {{
      if (Object.keys(v).length === 0) {{
        var st3 = safeToString(v);
        if (st3 !== null) return st3;
      }}
    }} catch(e2) {{}}
  }}

  if (Array.isArray(v)) {{
    if (!isUnlimited(MAX_DEPTH) && depth >= MAX_DEPTH) return ["[max_depth]"];
    var outA = [];
    var lim = isUnlimited(MAX_ARRAY_ELEMS) ? v.length : Math.min(v.length, MAX_ARRAY_ELEMS);
    for (var i=0; i<lim; i++) outA.push(sanitize(v[i], depth+1));
    if (!isUnlimited(MAX_ARRAY_ELEMS) && v.length > lim) outA.push("[+" + (v.length - lim) + " more]");
    return outA;
  }}

  if (t === "object") {{
    if (!isUnlimited(MAX_DEPTH) && depth >= MAX_DEPTH) return {{"_truncated": true}};
    var outO = {{}};
    for (var k in v) {{
      if (!v.hasOwnProperty(k)) continue;
      outO[k] = sanitize(v[k], depth+1);
    }}
    return outO;
  }}

  try {{ return "" + v; }} catch (e3) {{ return null; }}
}}

function buildTimeQuery(c) {{
  if (ALL_EVENTS) return null;

  var since = NumberLong(Date.now() - LOOKBACK_MS);
  var sinceDate = new Date(Number(since));

  try {{
    var d = c.find({{}}).sort({{_id:-1}}).limit(1).toArray();
    if (!d || !d.length) return null;
    var doc = d[0];

    if (doc.hasOwnProperty("time")) {{
      return {{ time: {{ $gte: since }} }};
    }}
    if (doc.hasOwnProperty("datetime")) {{
      return {{ datetime: {{ $gte: sinceDate }} }};
    }}
    if (doc.hasOwnProperty("creation_timestamp")) {{
      return {{ creation_timestamp: {{ $gte: sinceDate }} }};
    }}
  }} catch(e) {{
    return null;
  }}
  return null;
}}

function makeRegexOr(fieldName, fragments) {{
  var out = [];
  for (var i=0; i<fragments.length; i++) {{
    try {{
      out.push({{}});
      out[out.length-1][fieldName] = new RegExp(fragments[i], "i");
    }} catch(e) {{}}
  }}
  return out;
}}

function buildContentQuery() {{
  var commonFields = ["key", "event_type", "msg", "message", "subtype", "type", "category", "name"];
  var allowOr = [];
  var wifiNor = [];

  for (var f=0; f<commonFields.length; f++) {{
    var field = commonFields[f];
    if (ALLOW_REGEX_FRAGMENTS && ALLOW_REGEX_FRAGMENTS.length) {{
      allowOr = allowOr.concat(makeRegexOr(field, ALLOW_REGEX_FRAGMENTS));
    }}
    if (!INCLUDE_WIFI_NOISE && WIFI_REGEX_FRAGMENTS && WIFI_REGEX_FRAGMENTS.length) {{
      wifiNor = wifiNor.concat(makeRegexOr(field, WIFI_REGEX_FRAGMENTS));
    }}
  }}

  var andParts = [];

  if (MODE !== "all" && allowOr.length) {{
    andParts.push({{ $or: allowOr }});
  }}

  if (!INCLUDE_WIFI_NOISE && wifiNor.length) {{
    andParts.push({{ $nor: wifiNor }});
  }}

  if (!andParts.length) return null;
  if (andParts.length === 1) return andParts[0];
  return {{ $and: andParts }};
}}

Object.keys(TARGETS).forEach(function(dbName) {{
  var dbh = db.getSiblingDB(dbName);

  TARGETS[dbName].forEach(function(collName) {{
    var c = dbh.getCollection(collName);

    var tq = buildTimeQuery(c);
    var cq = buildContentQuery();

    var q = null;
    if (tq && cq) {{
      q = {{ $and: [tq, cq] }};
    }} else {{
      q = tq || cq || null;
    }}

    var cur;

    if (!ALL_EVENTS && !tq && FALLBACK_NEWEST > 0) {{
      cur = c.find(q || {{}}).sort({{_id:-1}}).limit(FALLBACK_NEWEST);
    }} else {{
      cur = c.find(q || {{}}).sort({{_id: 1}});
    }}

    try {{
      if (cur && cur.batchSize) cur = cur.batchSize(BATCH_SIZE);
    }} catch(e) {{}}

    while (cur.hasNext()) {{
      var d = cur.next();
      var sdoc = sanitize(d, 0);
      sdoc.unifi_db = dbName;
      sdoc.unifi_collection = collName;
      print(JSON.stringify(sdoc));
    }}
  }});
}});
"""


# ------------------------- Wazuh deduper (sha OR mongo_id) -------------------------


def parse_field_list(raw: str, defaults: List[str]) -> List[str]:
    raw = (raw or "").strip()
    base_fields: List[str] = []
    if raw:
        for part in raw.split(","):
            f = part.strip()
            if f:
                base_fields.append(f)
    for d in defaults:
        base_fields.append(d)

    expanded: List[str] = []
    for f in base_fields:
        expanded.append(f)
        if not f.endswith(".keyword"):
            expanded.append(f + ".keyword")

    out: List[str] = []
    seen: Set[str] = set()
    for f in expanded:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


def normalize_index_patterns(raw: str) -> str:
    raw = (raw or "").strip()
    parts = [p.strip() for p in raw.split(",") if p.strip()] if raw else []
    # ensure both archives + alerts included (per user request)
    have_arch = any("wazuh-archives" in p for p in parts)
    have_alerts = any("wazuh-alerts" in p for p in parts)
    if not have_arch:
        parts.append("wazuh-archives-*")
    if not have_alerts:
        parts.append("wazuh-alerts-*")

    # de-dupe while preserving order
    out: List[str] = []
    seen: Set[str] = set()
    for p in parts:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return ",".join(out) if out else "wazuh-archives-*,wazuh-alerts-*"


def indexer_post_json(
    session: "requests.Session",
    url: str,
    payload: Dict[str, Any],
    verify: Any,
    timeout_s: int,
) -> Dict[str, Any]:
    r = session.post(url, json=payload, verify=verify, timeout=timeout_s)
    if r.status_code >= 400:
        try:
            body = r.json()
        except Exception:
            body = {"text": r.text[:2000]}
        raise RuntimeError(
            f"Indexer HTTP {r.status_code} error.\nURL: {url}\nResponse snippet:\n{safe_print_json_snippet(body)}"
        )
    return r.json()


def indexer_post_ndjson(
    session: "requests.Session",
    url: str,
    ndjson_body: str,
    verify: Any,
    timeout_s: int,
) -> Dict[str, Any]:
    headers = {"Content-Type": "application/x-ndjson"}
    r = session.post(url, data=ndjson_body.encode("utf-8"), headers=headers, verify=verify, timeout=timeout_s)
    if r.status_code >= 400:
        try:
            body = r.json()
        except Exception:
            body = {"text": r.text[:2000]}
        raise RuntimeError(
            f"Indexer HTTP {r.status_code} error.\nURL: {url}\nResponse snippet:\n{safe_print_json_snippet(body)}"
        )
    return r.json()


def indexer_get_json(
    session: "requests.Session",
    url: str,
    params: Dict[str, Any],
    verify: Any,
    timeout_s: int,
) -> Dict[str, Any]:
    r = session.get(url, params=params, verify=verify, timeout=timeout_s)
    if r.status_code >= 400:
        try:
            body = r.json()
        except Exception:
            body = {"text": r.text[:2000]}
        raise RuntimeError(
            f"Indexer HTTP {r.status_code} error.\nURL: {url}\nResponse snippet:\n{safe_print_json_snippet(body)}"
        )
    return r.json()


def preflight_or_exit(
    indexer_url: str,
    index_pattern: str,
    session: "requests.Session",
    verify: Any,
    timeout_s: int,
) -> None:
    url = f"{indexer_url}/{index_pattern}/_search"
    now = dt.datetime.now(dt.timezone.utc)
    start = now - dt.timedelta(hours=1)
    q = {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": _iso_z(start), "lt": _iso_z(now)}}}]}},
    }
    _ = indexer_post_json(session, url, q, verify=verify, timeout_s=timeout_s)


def build_single_exists_query(
    *,
    sha_fields: List[str],
    mongo_id_fields: List[str],
    sha: str,
    mongo_id: str,
    start: Optional[dt.datetime],
    end: Optional[dt.datetime],
    agent_name: str = "",
    agent_id: str = "",
) -> Dict[str, Any]:
    should: List[Dict[str, Any]] = []
    sha = (sha or "").strip()
    mongo_id = (mongo_id or "").strip()

    if sha:
        should.extend([{"term": {f: sha}} for f in sha_fields])
    if mongo_id:
        should.extend([{"term": {f: mongo_id}} for f in mongo_id_fields])

    filters: List[Dict[str, Any]] = []
    if start is not None and end is not None:
        filters.append({"range": {"timestamp": {"gte": _iso_z(start), "lt": _iso_z(end)}}})

    if agent_name.strip():
        an = agent_name.strip()
        filters.append(
            {
                "bool": {
                    "should": [
                        {"term": {"agent.name.keyword": an}},
                        {"term": {"agent.name": an}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )

    if agent_id.strip():
        aid = agent_id.strip()
        filters.append(
            {
                "bool": {
                    "should": [
                        {"term": {"agent.id.keyword": aid}},
                        {"term": {"agent.id": aid}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )

    # If neither sha nor mongo_id is available, force no matches
    if not should:
        filters.append({"term": {"__never_match__": "1"}})
        return {"size": 0, "track_total_hits": 1, "query": {"bool": {"filter": filters}}}

    filters.append({"bool": {"should": should, "minimum_should_match": 1}})
    return {"size": 0, "track_total_hits": 1, "query": {"bool": {"filter": filters}}}


def choose_tls_verify_wazuh(args: argparse.Namespace) -> Any:
    if getattr(args, "wazuh_insecure", False):
        return False

    ca = (getattr(args, "wazuh_ca_cert", "") or "").strip()
    if ca:
        ca_path = Path(ca)
        if ca_path.exists():
            return str(ca_path)

        eprint(f"WARNING: Wazuh CA cert path does not exist: {ca}")
        if getattr(args, "wazuh_allow_insecure_fallback", False):
            eprint("         Falling back to insecure TLS (verify=False) because --allow-insecure-fallback was set.")
            return False

        eprint("ERROR: Wazuh CA cert path missing and insecure fallback not allowed.")
        eprint("Fix: provide a valid --ca-cert path, OR use --insecure, OR add --allow-insecure-fallback.")
        raise SystemExit(6)

    return True


class WazuhDeduper:
    """
    Checks for existence in Wazuh indexer across BOTH wazuh-archives-* AND wazuh-alerts-*,
    considering a document ingested if EITHER:
      - unifi_doc_sha256 matches in any sha field, OR
      - unifi_mongo_id_obj matches in any mongo-id field.
    """

    def __init__(
        self,
        *,
        indexer_url: str,
        index_pattern: str,
        user: str,
        password: str,
        verify: Any,
        timeout_s: int,
        search_days: int,
        sha_fields: List[str],
        mongo_id_fields: List[str],
        msearch_batch: int,
        field_caps: bool = False,
        agent_name: str = "",
        agent_id: str = "",
    ) -> None:
        if requests is None:
            raise RuntimeError("requests is not installed, but --wazuh-dedupe was enabled. Install: pip install requests")

        self.indexer_url = indexer_url.rstrip("/")
        self.index_pattern = normalize_index_patterns(index_pattern)
        self.verify = verify
        self.timeout_s = int(timeout_s)
        self.search_days = int(search_days)
        self.sha_fields = sha_fields
        self.mongo_id_fields = mongo_id_fields
        self.msearch_batch = int(msearch_batch)
        self.field_caps = bool(field_caps)

        self.agent_name = agent_name or ""
        self.agent_id = agent_id or ""

        self.session: "requests.Session" = requests.Session()
        self.session.auth = (user, password)
        self.session.headers.update({"Accept": "application/json"})

        self.cache_found: Set[str] = set()
        self.cache_missing: Set[str] = set()

        self.total_checked = 0
        self.total_found = 0

    def preflight(self) -> None:
        preflight_or_exit(self.indexer_url, self.index_pattern, self.session, self.verify, self.timeout_s)
        print("[wazuh-dedupe] Preflight OK (auth/TLS/index reachable).", flush=True)

        if self.agent_name.strip() or self.agent_id.strip():
            print(
                "[wazuh-dedupe] Agent scope:",
                f"name={self.agent_name.strip() or '(none)'}",
                f"id={self.agent_id.strip() or '(none)'}",
                flush=True,
            )

        if self.field_caps:
            try:
                url = f"{self.indexer_url}/{self.index_pattern}/_field_caps"
                fields = list(dict.fromkeys(self.sha_fields[:12] + self.mongo_id_fields[:12]))
                resp = indexer_get_json(
                    self.session,
                    url,
                    params={"fields": ",".join(fields)},
                    verify=self.verify,
                    timeout_s=self.timeout_s,
                )
                fmap = resp.get("fields", {}) or {}
                if isinstance(fmap, dict) and fmap:
                    print("[wazuh-dedupe] Field caps (first few):", flush=True)
                    shown = 0
                    for f, info in fmap.items():
                        if not isinstance(info, dict):
                            continue
                        types = ",".join(sorted(info.keys()))
                        print(f"  {f}: {types}", flush=True)
                        shown += 1
                        if shown >= 12:
                            break
            except Exception as e:
                print(f"[wazuh-dedupe] Field caps query failed (continuing): {e}", flush=True)

    @staticmethod
    def make_key(sha: str, mongo_id: str) -> str:
        sha = (sha or "").strip()
        mongo_id = (mongo_id or "").strip()
        if sha and mongo_id:
            return f"{sha}|{mongo_id}"
        if sha:
            return sha
        if mongo_id:
            return f"id:{mongo_id}"
        return ""

    def msearch_existing(self, items: List[Tuple[str, str, str]]) -> Set[str]:
        # items: (key, sha, mongo_id)
        todo = [it for it in items if it[0] and it[0] not in self.cache_found and it[0] not in self.cache_missing]
        if not todo:
            return set([k for (k, _, _) in items if k in self.cache_found])

        end = dt.datetime.now(dt.timezone.utc)
        start: Optional[dt.datetime]
        if int(self.search_days) <= 0:
            start = None
        else:
            start = end - dt.timedelta(days=int(self.search_days))

        url = f"{self.indexer_url}/{self.index_pattern}/_msearch"

        total_batches = (len(todo) + self.msearch_batch - 1) // self.msearch_batch
        for batch_i, batch in enumerate(chunks(todo, self.msearch_batch), start=1):
            lines: List[str] = []
            for key, sha, mid in batch:
                lines.append("{}")
                q = build_single_exists_query(
                    sha_fields=self.sha_fields,
                    mongo_id_fields=self.mongo_id_fields,
                    sha=sha,
                    mongo_id=mid,
                    start=start,
                    end=end if start is not None else None,
                    agent_name=self.agent_name,
                    agent_id=self.agent_id,
                )
                lines.append(json.dumps(q, ensure_ascii=False))
            ndjson_body = "\n".join(lines) + "\n"

            resp = indexer_post_ndjson(self.session, url, ndjson_body, verify=self.verify, timeout_s=self.timeout_s)
            responses = resp.get("responses", [])
            if not isinstance(responses, list) or len(responses) != len(batch):
                raise RuntimeError(
                    "Unexpected _msearch response shape.\n"
                    f"Expected {len(batch)} responses, got {len(responses) if isinstance(responses, list) else 'non-list'}.\n"
                    f"Response snippet:\n{safe_print_json_snippet(resp)}"
                )

            for (key, _, _), r in zip(batch, responses):
                if not isinstance(r, dict):
                    continue
                if "error" in r:
                    raise RuntimeError(f"_msearch sub-query error for key {key}:\n{safe_print_json_snippet(r.get('error'))}")

                hits = (r.get("hits", {}) or {})
                total = hits.get("total", 0)
                if isinstance(total, dict):
                    val = int(total.get("value", 0) or 0)
                else:
                    val = int(total or 0)

                self.total_checked += 1
                if val > 0:
                    self.cache_found.add(key)
                    self.total_found += 1
                else:
                    self.cache_missing.add(key)

            print(
                f"[wazuh-dedupe] Checked batch {batch_i}/{total_batches} | found so far: {len(self.cache_found)}",
                flush=True,
            )

        return set([k for (k, _, _) in items if k in self.cache_found])


# ------------------------- agent validation helpers -------------------------


def _run(cmd: List[str]) -> Tuple[int, str, str]:
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, (p.stdout or ""), (p.stderr or "")


def _read_agentd_state(agent_container: str) -> Dict[str, int]:
    rc, out, _ = _run(
        ["docker", "exec", agent_container, "sh", "-lc", "cat /var/ossec/var/run/wazuh-agentd.state 2>/dev/null || true"]
    )
    if rc != 0:
        return {}
    vals: Dict[str, int] = {}
    for line in out.splitlines():
        line = line.strip()
        for k in ("msg_sent", "msg_count", "msg_buffer"):
            m = re.search(rf"^{re.escape(k)}='?(\d+)'?$", line)
            if m:
                vals[k] = int(m.group(1))
                break
    return vals


def _wait_for_agent_send_bump(agent_container: str, before: Dict[str, int], *, wait_s: int = 20, poll_s: float = 1.0) -> Tuple[bool, Dict[str, int]]:
    deadline = time.time() + max(1, int(wait_s))
    last: Dict[str, int] = {}
    while time.time() < deadline:
        last = _read_agentd_state(agent_container)
        if before.get("msg_sent") is not None and last.get("msg_sent") is not None:
            if last["msg_sent"] > before["msg_sent"]:
                return True, last
        time.sleep(poll_s)
    return False, last


# ------------------------- export pipeline -------------------------


def export_and_filter(
    *,
    out_dir: str,
    mode: str,
    all_events: bool,
    lookback_hours: int,
    include_wifi_noise: bool,
    container: str,
    mongo_shell: str,
    mongo_host: str,
    mongo_port: int,
    fallback_newest: int,
    batch_size: int,
    max_depth: int,
    max_array_elems: int,
    docker_timeout_s: int,
    include_keypaths: bool,
    audit_top: int,
    audit_strict: bool,
    emit_ndjson: bool,
    emit_wazuh_syslog: bool,
    ship_subdir: str,
    keep_binary: bool,
    clean_old_outputs: bool,
    clean_dry_run: bool,
    exclude_targets: List[str],
    ship_to_spool: bool,
    spool_path: str,
    agent_container_validate: str,
    validate_wait_seconds: int,
    # Flatten-all controls
    flat_sep: str,
    flat_max_depth: int,
    flat_max_list_elems: int,
    flat_max_fields: int,
    flat_max_value_chars: int,
    # Wazuh dedupe
    wazuh_dedupe: bool,
    wazuh_indexer_url: str,
    wazuh_index_pattern: str,
    wazuh_user: str,
    wazuh_pass: str,
    wazuh_verify: Any,
    wazuh_timeout_s: int,
    wazuh_search_days: int,
    wazuh_hash_field_raw: str,
    wazuh_id_field_raw: str,
    wazuh_msearch_batch: int,
    wazuh_field_caps: bool,
    wazuh_agent_name: str,
    wazuh_agent_id: str,
) -> Tuple[str, int]:
    out_dir_p = Path(out_dir).expanduser().resolve()
    out_dir_p.mkdir(parents=True, exist_ok=True)
    export_dt = dt.datetime.now(dt.timezone.utc)
    ship_dir_p = out_dir_p / (ship_subdir or "inbox")

    if clean_old_outputs:
        cleanup_dirs = [Path.cwd(), out_dir_p, ship_dir_p]
        deleted = _cleanup_old_outputs(cleanup_dirs, DEFAULT_CLEAN_GLOBS, dry_run=clean_dry_run)
        if clean_dry_run:
            print(f"[mongo-get] CLEAN(dry-run): matched {deleted} file(s).", file=sys.stderr)
        else:
            print(f"[mongo-get] CLEAN: deleted {deleted} old output file(s).", file=sys.stderr)

    deduper: Optional[WazuhDeduper] = None
    if wazuh_dedupe:
        if not wazuh_indexer_url:
            raise RuntimeError("Wazuh dedupe enabled but WAZUH_INDEXER_URL/--wazuh-indexer-url is empty.")
        if not wazuh_user:
            raise RuntimeError("Wazuh dedupe enabled but WAZUH_INDEXER_USER/--wazuh-user is empty.")
        if not wazuh_pass:
            raise RuntimeError("Wazuh dedupe enabled but WAZUH_INDEXER_PASS is empty (prompt should have filled it).")

        sha_fields = parse_field_list(
            wazuh_hash_field_raw,
            defaults=[
                "data.unifi_doc_sha256.keyword",
                "data.unifi_doc_sha256",
                "unifi_doc_sha256.keyword",
                "unifi_doc_sha256",
            ],
        )
        mongo_id_fields = parse_field_list(
            wazuh_id_field_raw,
            defaults=[
                "data.unifi_mongo_id_obj.keyword",
                "data.unifi_mongo_id_obj",
                "unifi_mongo_id_obj.keyword",
                "unifi_mongo_id_obj",
            ],
        )

        print("[wazuh-dedupe] Candidate SHA fields (no wildcards):", flush=True)
        for f in sha_fields[:12]:
            print(f"  - {f}", flush=True)
        if len(sha_fields) > 12:
            print(f"  ... (+{len(sha_fields) - 12} more)", flush=True)

        print("[wazuh-dedupe] Candidate Mongo-ID fields (no wildcards):", flush=True)
        for f in mongo_id_fields[:12]:
            print(f"  - {f}", flush=True)
        if len(mongo_id_fields) > 12:
            print(f"  ... (+{len(mongo_id_fields) - 12} more)", flush=True)

        deduper = WazuhDeduper(
            indexer_url=wazuh_indexer_url,
            index_pattern=wazuh_index_pattern,
            user=wazuh_user,
            password=wazuh_pass,
            verify=wazuh_verify,
            timeout_s=wazuh_timeout_s,
            search_days=wazuh_search_days,
            sha_fields=sha_fields,
            mongo_id_fields=mongo_id_fields,
            msearch_batch=wazuh_msearch_batch,
            field_caps=wazuh_field_caps,
            agent_name=wazuh_agent_name,
            agent_id=wazuh_agent_id,
        )
        deduper.preflight()

    if mode == "security-admin":
        targets = TARGETS_SECURITY_ADMIN
    elif mode == "security":
        targets = TARGETS_SECURITY_ONLY
    elif mode == "admin":
        targets = TARGETS_ADMIN_ONLY
    elif mode == "all":
        targets = TARGETS_ALL
    else:
        raise ValueError(f"Invalid mode: {mode}")

    targets = _apply_exclude_targets(targets, exclude_targets)
    lookback_ms = int(lookback_hours * 60 * 60 * 1000)

    js = _build_mongo_js(
        targets=targets,
        mode=mode,
        all_events=all_events,
        lookback_ms=lookback_ms,
        fallback_newest=fallback_newest,
        batch_size=batch_size,
        max_depth=max_depth,
        max_array_elems=max_array_elems,
        include_wifi_noise=include_wifi_noise,
        keep_binary=keep_binary,
    )

    cmd = ["docker", "exec", "-i", "-e", "HOME=/tmp", container, mongo_shell, "--quiet", "--host", mongo_host, "--port", str(mongo_port)]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    assert p.stdin and p.stdout and p.stderr
    p.stdin.write(js)
    p.stdin.close()

    allow_patterns: List[str] = []
    if mode in ("security", "security-admin"):
        allow_patterns.extend(SECURITY_KEY_WILDCARDS)
    if mode in ("admin", "security-admin"):
        allow_patterns.extend(ADMIN_KEY_WILDCARDS)

    out_path = out_dir_p / f"output+{_ts_utc_compact(export_dt)}.json"

    if emit_ndjson or emit_wazuh_syslog or ship_to_spool:
        ship_dir_p.mkdir(parents=True, exist_ok=True)

    ndjson_path = ship_dir_p / f"output+{_ts_utc_compact(export_dt)}.ndjson"
    wazuhlog_path = ship_dir_p / f"output+{_ts_utc_compact(export_dt)}.wazuh.log"

    nd_fh = None
    wazuh_fh = None

    if emit_ndjson:
        try:
            nd_fh = ndjson_path.open("w", encoding="utf-8")
        except Exception as e:
            print(f"[mongo-get] WARN: could not create NDJSON ship file {ndjson_path}: {e}", file=sys.stderr)
            nd_fh = None

    if emit_wazuh_syslog:
        try:
            wazuh_fh = wazuhlog_path.open("w", encoding="utf-8")
        except Exception as e:
            print(f"[mongo-get] WARN: could not create Wazuh ship file {wazuhlog_path}: {e}", file=sys.stderr)
            wazuh_fh = None

    spool_file_p: Optional[Path] = None
    spool_tmp_path: Optional[Path] = None
    spool_tmp_fh = None
    spool_token = None
    agent_before: Dict[str, int] = {}

    if ship_to_spool:
        spool_file_p = Path(spool_path).expanduser().resolve() if (spool_path or "").strip() else (ship_dir_p / "unifi_spool.ndjson").resolve()
        spool_file_p.parent.mkdir(parents=True, exist_ok=True)

        if wazuh_dedupe:
            spool_tmp_path = spool_file_p.with_name(f".{spool_file_p.name}.tmp-{uuid.uuid4()}")
            spool_tmp_fh = spool_tmp_path.open("w", encoding="utf-8")
        else:
            try:
                if not spool_file_p.exists():
                    spool_file_p.touch(exist_ok=True)
                    time.sleep(0.2)
            except Exception:
                pass

            if agent_container_validate.strip():
                agent_before = _read_agentd_state(agent_container_validate.strip())

            spool_token = f"unifi-spool-{_ts_utc_compact(export_dt)}-{uuid.uuid4()}"
            spool_fh_direct = spool_file_p.open("w", encoding="utf-8")
            spool_fh_direct.write(
                json.dumps(
                    {
                        "probe": spool_token,
                        "phase": "begin",
                        "generated_utc": _iso_z(export_dt),
                        "generated_sydney": _iso_local(export_dt),
                        "note": "spool replay begin",
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                + "\n"
            )
            spool_fh_direct.flush()
            os.fsync(spool_fh_direct.fileno())
            spool_tmp_fh = spool_fh_direct

    stats: Dict[str, Any] = {
        "generated_utc": _iso_z(export_dt),
        "generated_sydney": _iso_local(export_dt),
        "sydney_tz": SYD_TZ_NAME,
        "mode": mode,
        "export_all_events": bool(all_events),
        "lookback_hours": int(lookback_hours),
        "include_wifi_noise": bool(include_wifi_noise),
        "container": container,
        "mongo_shell": mongo_shell,
        "mongo_host": mongo_host,
        "mongo_port": int(mongo_port),
        "targets_used": targets,
        "exclude_targets": list(exclude_targets or []),
        "scanned_lines": 0,
        "parsed_docs": 0,
        "included_docs": 0,
        "excluded_wifi_noise": 0,
        "excluded_not_allowed": 0,
        "bad_lines": 0,
        "binary_policy": {"keep_binary": bool(keep_binary)},
        "flatten_all": {
            "enabled": True,
            "sep": flat_sep,
            "max_depth": int(flat_max_depth),
            "max_list_elems": int(flat_max_list_elems),
            "max_fields": int(flat_max_fields),
            "max_value_chars": int(flat_max_value_chars),
        },
        "wazuh_mapping_guard": {"enabled": True},
        "ship_outputs": {
            "emit_ndjson": bool(emit_ndjson),
            "emit_wazuh_syslog": bool(emit_wazuh_syslog),
            "ship_dir": str(ship_dir_p),
            "ndjson_path": str(ndjson_path) if nd_fh else None,
            "wazuh_log_path": str(wazuhlog_path) if wazuh_fh else None,
            "ship_to_spool": bool(ship_to_spool),
            "spool_path": str(spool_file_p) if spool_file_p else None,
        },
        "wazuh_dedupe": {
            "enabled": bool(wazuh_dedupe),
            "index": normalize_index_patterns(wazuh_index_pattern) if wazuh_dedupe else None,
            "search_days": int(wazuh_search_days) if wazuh_dedupe else None,
            "agent_scope": {"name": wazuh_agent_name or None, "id": wazuh_agent_id or None} if wazuh_dedupe else None,
            "sha_fields": None,
            "mongo_id_fields": None,
            "msearch_batch": int(wazuh_msearch_batch) if wazuh_dedupe else None,
            "keys_checked": 0,
            "keys_found": 0,
            "docs_skipped_exists": 0,
            "docs_written_missing": 0,
        },
    }

    missing_time_docs = 0
    export_time_fallback_docs = 0
    null_counts = Counter()
    empty_obj_counts = Counter()

    started = dt.datetime.now(dt.timezone.utc)

    pending_items: List[Tuple[str, str, str]] = []  # (key, sha, mongo_id)
    pending_docs_by_key: Dict[str, List[Dict[str, Any]]] = {}

    first = True

    def finalize_doc_for_shipping(obj: Dict[str, Any]) -> Dict[str, Any]:
        fix_unifi_data_field_for_wazuh(obj)
        normalize_id_to_unifi_mongo_id_obj(obj)

        if include_keypaths:
            try:
                kp = sorted(set(iter_keypaths(obj)))
                obj["key_paths"] = "|".join(kp)
            except Exception:
                obj["key_paths"] = ""

        flat = flatten_document_all(
            obj,
            sep=flat_sep,
            max_depth=int(flat_max_depth),
            max_list_elems=int(flat_max_list_elems),
            max_fields=int(flat_max_fields),
            max_value_chars=int(flat_max_value_chars),
        )
        return flat

    def write_included_doc(obj: Dict[str, Any], *, already_flattened: bool = False) -> None:
        nonlocal first, missing_time_docs, export_time_fallback_docs, nd_fh, wazuh_fh, spool_tmp_fh

        flat = obj if already_flattened else finalize_doc_for_shipping(obj)

        _audit_walk(flat, "", null_counts, empty_obj_counts)

        if flat.get("unifi_event_time_source") == "export_time_fallback":
            export_time_fallback_docs += 1

        if not flat.get("unifi_event_time_utc") and not flat.get("unifi_objectid_time_utc"):
            missing_time_docs += 1

        if nd_fh is not None:
            try:
                nd_fh.write(json.dumps(flat, ensure_ascii=False, separators=(",", ":")) + "\n")
            except Exception as e:
                print(f"[mongo-get] WARN: NDJSON write failed: {e}", file=sys.stderr)
                nd_fh = None

        if wazuh_fh is not None:
            try:
                wazuh_fh.write(json.dumps(flat, ensure_ascii=False, separators=(",", ":")) + "\n")
            except Exception as e:
                print(f"[mongo-get] WARN: Wazuh JSON write failed: {e}", file=sys.stderr)
                wazuh_fh = None

        if ship_to_spool and spool_tmp_fh is not None:
            try:
                spool_tmp_fh.write(json.dumps(flat, ensure_ascii=False, separators=(",", ":")) + "\n")
            except Exception as e:
                print(f"[mongo-get] WARN: spool temp write failed: {e}", file=sys.stderr)
                try:
                    spool_tmp_fh.close()
                except Exception:
                    pass
                spool_tmp_fh = None

        if first:
            first = False
        else:
            fh.write(",\n")
        fh.write(json.dumps(flat, ensure_ascii=False, separators=(",", ":")))

        stats["included_docs"] += 1
        stats["wazuh_dedupe"]["docs_written_missing"] += 1

    def flush_pending() -> None:
        nonlocal pending_items, pending_docs_by_key
        if not pending_items:
            return
        assert deduper is not None

        existing = deduper.msearch_existing(pending_items)

        stats["wazuh_dedupe"]["keys_checked"] = deduper.total_checked
        stats["wazuh_dedupe"]["keys_found"] = deduper.total_found
        stats["wazuh_dedupe"]["sha_fields"] = deduper.sha_fields
        stats["wazuh_dedupe"]["mongo_id_fields"] = deduper.mongo_id_fields

        for key, _sha, _mid in pending_items:
            docs_list = pending_docs_by_key.get(key, [])
            if key in existing:
                stats["wazuh_dedupe"]["docs_skipped_exists"] += len(docs_list)
                continue
            for d in docs_list:
                write_included_doc(d)

        pending_items = []
        pending_docs_by_key = {}

    with out_path.open("w", encoding="utf-8") as fh:
        meta = {
            "generated_utc": _iso_z(export_dt),
            "generated_sydney": _iso_local(export_dt),
            "sydney_tz": SYD_TZ_NAME,
            "mode": mode,
            "wifi_noise_wildcards": WIFI_NOISE_WILDCARDS,
            "security_key_wildcards": SECURITY_KEY_WILDCARDS,
            "admin_key_wildcards": ADMIN_KEY_WILDCARDS,
            "targets_used": targets,
            "exclude_targets": list(exclude_targets or []),
            "include_wifi_noise": bool(include_wifi_noise),
            "fingerprint": {
                "algo": "sha256",
                "field": "unifi_doc_sha256",
                "computed_by": "python",
                "canonical_payload": "sha256(canonical_json({unifi_db, unifi_collection, doc_without_unifi_fields}))",
            },
            "flatten_all": stats["flatten_all"],
            "wazuh_dedupe": {
                "enabled": bool(wazuh_dedupe),
                "index": normalize_index_patterns(wazuh_index_pattern) if wazuh_dedupe else None,
                "search_days": int(wazuh_search_days) if wazuh_dedupe else None,
                "agent_scope": {"name": wazuh_agent_name or None, "id": wazuh_agent_id or None} if wazuh_dedupe else None,
                "msearch_batch": int(wazuh_msearch_batch) if wazuh_dedupe else None,
                "match_rule": "EXISTS if (sha OR mongo_id) matches in (archives OR alerts)",
            },
        }

        fh.write('{"meta":')
        fh.write(json.dumps(meta, ensure_ascii=False, separators=(",", ":")))
        fh.write(',"docs":[\n')

        for raw_line in p.stdout:
            stats["scanned_lines"] += 1

            if docker_timeout_s and docker_timeout_s > 0:
                if (dt.datetime.now(dt.timezone.utc) - started).total_seconds() > docker_timeout_s:
                    try:
                        p.kill()
                    except Exception:
                        pass
                    raise RuntimeError(f"docker exec mongo timed out after {docker_timeout_s}s")

            line = (raw_line or "").strip()
            if not line:
                continue
            if not line.startswith("{"):
                stats["bad_lines"] += 1
                continue

            try:
                obj = json.loads(line)
            except Exception:
                stats["bad_lines"] += 1
                continue
            if not isinstance(obj, dict):
                stats["bad_lines"] += 1
                continue

            db_name = str(obj.get("unifi_db") or "")
            coll_name = str(obj.get("unifi_collection") or "")
            if not db_name or not coll_name:
                stats["bad_lines"] += 1
                continue

            stats["parsed_docs"] += 1

            if not include_wifi_noise and doc_has_wifi_noise(obj):
                stats["excluded_wifi_noise"] += 1
                continue

            if mode != "all" and allow_patterns:
                if (db_name, coll_name) not in BYPASS_ALLOWLIST:
                    if not doc_matches_allowlist(obj, allow_patterns):
                        stats["excluded_not_allowed"] += 1
                        continue

            attach_unifi_timestamps(obj, export_dt)

            try:
                obj["unifi_doc_sha256"] = _compute_doc_fingerprint(db_name, coll_name, obj)
            except Exception:
                obj["unifi_doc_sha256"] = None

            # compute mongo id early (without removing _id) so we can dedupe on it too
            obj["unifi_mongo_id_obj"] = compute_unifi_mongo_id_obj_from_raw_id(obj.get("_id"))

            if wazuh_dedupe:
                sha = obj.get("unifi_doc_sha256") if isinstance(obj.get("unifi_doc_sha256"), str) else ""
                mid = obj.get("unifi_mongo_id_obj") if isinstance(obj.get("unifi_mongo_id_obj"), str) else ""
                key = WazuhDeduper.make_key(sha, mid)

                if not key:
                    write_included_doc(obj)
                    continue

                assert deduper is not None
                if key in deduper.cache_found:
                    stats["wazuh_dedupe"]["docs_skipped_exists"] += 1
                    continue
                if key in deduper.cache_missing:
                    write_included_doc(obj)
                    continue

                if key not in pending_docs_by_key:
                    pending_items.append((key, sha, mid))
                    pending_docs_by_key[key] = []
                pending_docs_by_key[key].append(obj)

                if len(pending_items) >= int(wazuh_msearch_batch):
                    flush_pending()
                continue

            write_included_doc(obj)

        if wazuh_dedupe:
            flush_pending()

        fh.write('\n],"stats":')
        stats["audit"] = {
            "missing_time_docs": int(missing_time_docs),
            "export_time_fallback_docs": int(export_time_fallback_docs),
            "top_null_paths": _top_counter(null_counts, audit_top),
            "top_empty_object_paths": _top_counter(empty_obj_counts, audit_top),
        }
        fh.write(json.dumps(stats, ensure_ascii=False, separators=(",", ":")))
        fh.write("}\n")

    try:
        if nd_fh is not None:
            nd_fh.close()
    except Exception:
        pass
    try:
        if wazuh_fh is not None:
            wazuh_fh.close()
    except Exception:
        pass

    rc = p.wait(timeout=10)
    stderr_tail = (p.stderr.read() or "")[-2000:]
    if rc != 0:
        raise RuntimeError(f"docker exec mongo failed rc={rc}\n{stderr_tail}")

    if stats["bad_lines"]:
        print(f"[mongo-get] NOTE: skipped {stats['bad_lines']} non-JSON/invalid lines.", file=sys.stderr)

    if ship_to_spool and spool_file_p is not None:
        included_docs = int(stats["included_docs"])
        if included_docs <= 0:
            if spool_tmp_fh is not None:
                try:
                    spool_tmp_fh.close()
                except Exception:
                    pass
            if spool_tmp_path is not None:
                try:
                    spool_tmp_path.unlink(missing_ok=True)  # type: ignore[arg-type]
                except Exception:
                    try:
                        if spool_tmp_path.exists():
                            spool_tmp_path.unlink()
                    except Exception:
                        pass
            print("[mongo-get] SPOOL: no missing docs to ship; spool not modified.", file=sys.stderr)
        else:
            if wazuh_dedupe:
                assert spool_tmp_path is not None
                if spool_tmp_fh is not None:
                    try:
                        spool_tmp_fh.flush()
                        spool_tmp_fh.close()
                    except Exception:
                        pass

                if agent_container_validate.strip():
                    agent_before = _read_agentd_state(agent_container_validate.strip())

                spool_token = f"unifi-spool-{_ts_utc_compact(export_dt)}-{uuid.uuid4()}"

                try:
                    if not spool_file_p.exists():
                        spool_file_p.touch(exist_ok=True)
                        time.sleep(0.2)
                except Exception:
                    pass

                with spool_file_p.open("w", encoding="utf-8") as sf:
                    sf.write(
                        json.dumps(
                            {
                                "probe": spool_token,
                                "phase": "begin",
                                "generated_utc": _iso_z(export_dt),
                                "generated_sydney": _iso_local(export_dt),
                                "note": "spool replay begin",
                            },
                            ensure_ascii=False,
                            separators=(",", ":"),
                        )
                        + "\n"
                    )

                    with spool_tmp_path.open("r", encoding="utf-8", errors="replace") as tf:
                        shutil.copyfileobj(tf, sf)

                    sf.write(
                        json.dumps(
                            {
                                "probe": spool_token,
                                "phase": "end",
                                "included_docs": included_docs,
                                "note": "spool replay end",
                            },
                            ensure_ascii=False,
                            separators=(",", ":"),
                        )
                        + "\n"
                    )
                    sf.flush()
                    os.fsync(sf.fileno())

                print(f"[mongo-get] SPOOL: wrote {included_docs} docs to {spool_file_p}", file=sys.stderr)
                print(f"[mongo-get] SPOOL PROBE: {spool_token}", file=sys.stderr)

                to_add_path = spool_file_p.parent / f"to-add+{spool_file_p.name}"
                if to_add_path.suffix.lower() not in (".ndjson", ".jsonl"):
                    to_add_path = to_add_path.with_suffix(to_add_path.suffix + ".ndjson")
                shutil.copyfile(spool_tmp_path, to_add_path)

                meta_path = to_add_path.with_suffix(to_add_path.suffix + ".meta.json")
                meta_obj = {
                    "meta": {
                        "generated_utc": _iso_z(export_dt),
                        "generated_sydney": _iso_local(export_dt),
                        "sydney_tz": SYD_TZ_NAME,
                        "note": "Docs missing in Wazuh (sha OR mongo_id, in archives OR alerts) produced by mongo-get.py",
                    },
                    "wazuh_dedupe": stats.get("wazuh_dedupe"),
                    "output": {"format": "ndjson", "path": str(to_add_path), "docs": included_docs},
                    "spool_commit": {"spool_path": str(spool_file_p), "probe": spool_token},
                }
                meta_path.write_text(json.dumps(meta_obj, ensure_ascii=False, indent=2), encoding="utf-8")

                try:
                    spool_tmp_path.unlink()
                except Exception:
                    pass

                if agent_container_validate.strip():
                    ok, after = _wait_for_agent_send_bump(
                        agent_container_validate.strip(),
                        agent_before,
                        wait_s=int(validate_wait_seconds),
                        poll_s=1.0,
                    )
                    if ok:
                        print(
                            f"[mongo-get] VALIDATION: agent msg_sent increased (before={agent_before.get('msg_sent')}, after={after.get('msg_sent')}).",
                            file=sys.stderr,
                        )
                    else:
                        print(
                            f"[mongo-get] VALIDATION WARNING: agent msg_sent did not bump within {validate_wait_seconds}s (before={agent_before.get('msg_sent')}, after={after.get('msg_sent')}).",
                            file=sys.stderr,
                        )
                        print(f"[mongo-get] For definitive proof, grep manager archives for probe token:", file=sys.stderr)
                        print(
                            f"  sudo grep -F '\"probe\":\"{spool_token}\"' /var/ossec/logs/archives/archives.json | tail -n 5",
                            file=sys.stderr,
                        )
            else:
                try:
                    assert spool_tmp_fh is not None
                    spool_tmp_fh.write(
                        json.dumps(
                            {
                                "probe": spool_token,
                                "phase": "end",
                                "included_docs": included_docs,
                                "note": "spool replay end",
                            },
                            ensure_ascii=False,
                            separators=(",", ":"),
                        )
                        + "\n"
                    )
                    spool_tmp_fh.flush()
                    os.fsync(spool_tmp_fh.fileno())
                    spool_tmp_fh.close()
                    print(f"[mongo-get] SPOOL: wrote {included_docs} docs to {spool_file_p}", file=sys.stderr)
                    print(f"[mongo-get] SPOOL PROBE: {spool_token}", file=sys.stderr)
                except Exception as e:
                    print(f"[mongo-get] WARN: spool finalize failed: {e}", file=sys.stderr)

                if agent_container_validate.strip():
                    ok, after = _wait_for_agent_send_bump(
                        agent_container_validate.strip(),
                        agent_before,
                        wait_s=int(validate_wait_seconds),
                        poll_s=1.0,
                    )
                    if ok:
                        print(
                            f"[mongo-get] VALIDATION: agent msg_sent increased (before={agent_before.get('msg_sent')}, after={after.get('msg_sent')}).",
                            file=sys.stderr,
                        )
                    else:
                        print(
                            f"[mongo-get] VALIDATION WARNING: agent msg_sent did not bump within {validate_wait_seconds}s (before={agent_before.get('msg_sent')}, after={after.get('msg_sent')}).",
                            file=sys.stderr,
                        )

    if audit_strict and missing_time_docs:
        print(f"[mongo-get] AUDIT STRICT FAILED: missing_time_docs={missing_time_docs}", file=sys.stderr)
        return str(out_path), 3

    return str(out_path), 0


# ------------------------- CLI -------------------------


def _parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Export UniFi Mongo docs, filter, attach timestamps, flatten ALL fields, optional Wazuh sha/mongo-id dedupe."
    )

    ap.add_argument("-o", "--out-dir", default="/home/coope/logs", help="Output directory")
    ap.add_argument("-a", "--all", action="store_true", help="Export ALL docs (no lookback filter).")
    ap.add_argument("--lookback-hours", type=int, default=48, help="Lookback hours when not using -a (default 48)")

    ap.add_argument("--mode", choices=["security-admin", "security", "admin", "all"], default="security-admin", help="Event mode (default security-admin).")
    ap.add_argument("--include-wifi-noise", action="store_true", help="Include WiFi/wireless noise events.")
    ap.add_argument("--no-keypaths", action="store_true", help="Do not compute/attach key_paths.")

    ap.add_argument("--container", default="unifi-controller", help="Docker container name")
    ap.add_argument("--mongo-shell", default="mongo", help="Mongo shell binary")
    ap.add_argument("--mongo-host", default="127.0.0.1", help="Mongo host inside container")
    ap.add_argument("--mongo-port", type=int, default=27117, help="Mongo port inside container")

    ap.add_argument("--fallback-newest", type=int, default=5, help="If no time field detected, export newest N docs (default 5).")
    ap.add_argument("--batch-size", type=int, default=1000, help="Mongo cursor batch size (default 1000)")

    ap.add_argument("--max-depth", type=int, default=0, help="Sanitize max depth (0=unlimited)")
    ap.add_argument("--max-array-elems", type=int, default=0, help="Sanitize max array elements (0=unlimited)")
    ap.add_argument("--timeout", type=int, default=0, help="Timeout seconds for docker exec (0=no timeout)")

    ap.add_argument("--audit-top", type=int, default=30, help="Top N null/empty paths to report (default 30)")
    ap.add_argument("--audit-strict", action="store_true", help="Exit non-zero if any included doc has no timestamp fields.")

    ap.add_argument("--emit-ndjson", action="store_true", help="Also write inbox/output+...ndjson (one JSON per line).")
    ap.add_argument("--emit-wazuh-syslog", action="store_true", help="Also write inbox/output+...wazuh.log as raw JSON-per-line.")
    ap.add_argument("--ship-subdir", default="inbox", help="Subdirectory under out-dir for ship outputs (default: inbox).")

    ap.add_argument("--ship-to-spool", action="store_true", help="Write included docs to a fixed spool file.")
    ap.add_argument("--spool-path", default="", help="Override spool path. Default: <out-dir>/<ship-subdir>/unifi_spool.ndjson")
    ap.add_argument("--agent-container-validate", default="", help="If set, validation by reading wazuh-agentd.state from this container.")
    ap.add_argument("--validate-wait-seconds", type=int, default=20, help="Wait for agent msg_sent bump (default 20).")

    ap.add_argument("--keep-binary", action="store_true", help="KEEP Binary/BinData fields as full strings (can be huge). Default: redact.")
    ap.add_argument("--clean-old-outputs", action="store_true", help="Delete old output+*.{json,ndjson,wazuh.log} before writing.")
    ap.add_argument("--clean-dry-run", action="store_true", help="Show what cleanup would delete, but do not delete.")

    ap.add_argument("--exclude-target", action="append", default=[], help="Exclude targets by pattern, e.g. local.startup_log or ace_stat.*")

    # Flatten ALL controls
    ap.add_argument("--flatten-sep", default="-", help="Separator for flattened keys (default '-')")
    ap.add_argument("--flatten-max-depth", type=int, default=12, help="Max depth when flattening (default 12)")
    ap.add_argument("--flatten-max-list-elems", type=int, default=50, help="Max list elements to inspect/aggregate (default 50)")
    ap.add_argument("--flatten-max-fields", type=int, default=1200, help="Max flattened fields per doc (default 1200)")
    ap.add_argument("--flatten-max-value-chars", type=int, default=4096, help="Max chars per flattened value (default 4096)")

    ap.add_argument(
        "--wazuh-dedupe",
        "--dedupe-against-wazuh",
        dest="wazuh_dedupe",
        action="store_true",
        help="Enable existence check in Wazuh; skip docs already present if (sha OR mongo_id) matches in (archives OR alerts).",
    )

    ap.add_argument("--wazuh-indexer-url", default=os.environ.get("WAZUH_INDEXER_URL", "").rstrip("/"), help="Wazuh indexer URL")

    ap.add_argument(
        "--wazuh-index",
        "--wazuh-index-pattern",
        default=os.environ.get("WAZUH_INDEX", "wazuh-archives-*,wazuh-alerts-*"),
        help="Index patterns (comma-separated). Script always ensures archives+alerts are included when dedupe is enabled.",
    )

    ap.add_argument("--wazuh-user", default=os.environ.get("WAZUH_INDEXER_USER", ""), help="Indexer user")
    ap.add_argument("--wazuh-timeout", type=int, default=int(os.environ.get("WAZUH_TIMEOUT", "30")), help="HTTP timeout seconds (default 30)")

    ap.add_argument(
        "--wazuh-search-days",
        type=int,
        default=int(os.environ.get("WAZUH_SEARCH_DAYS", "365")),
        help="How far back to search (0=all time, default 365)",
    )

    ap.add_argument("--wazuh-hash-field", default=os.environ.get("WAZUH_HASH_FIELD", "data.unifi_doc_sha256.keyword"), help="Comma-separated SHA field(s)")
    ap.add_argument("--wazuh-id-field", default=os.environ.get("WAZUH_ID_FIELD", "data.unifi_mongo_id_obj.keyword"), help="Comma-separated mongo-id field(s)")
    ap.add_argument(
        "--wazuh-msearch-batch",
        type=int,
        default=int(os.environ.get("WAZUH_MSEARCH_BATCH", "250")),
        help="Docs per _msearch request (default 250)",
    )
    ap.add_argument("--wazuh-field-caps", action="store_true", help="Also query _field_caps (debug).")

    ap.add_argument("--wazuh-agent-name", default=os.environ.get("WAZUH_AGENT_NAME", ""), help="Optional: restrict dedupe to this agent.name")
    ap.add_argument("--wazuh-agent-id", default=os.environ.get("WAZUH_AGENT_ID", ""), help="Optional: restrict dedupe to this agent.id")

    ap.add_argument(
        "--wazuh-ca-cert",
        "--ca-cert",
        dest="wazuh_ca_cert",
        type=str,
        default=os.environ.get("WAZUH_CA_CERT", ""),
        help="Path to root-ca.pem for TLS verification.",
    )
    ap.add_argument(
        "--wazuh-insecure",
        "--insecure",
        dest="wazuh_insecure",
        action="store_true",
        help="Disable TLS verification for Wazuh indexer (verify=False).",
    )
    ap.add_argument(
        "--wazuh-allow-insecure-fallback",
        "--allow-insecure-fallback",
        dest="wazuh_allow_insecure_fallback",
        action="store_true",
        help="If --ca-cert missing, allow fallback to insecure TLS.",
    )

    return ap.parse_args()


def main() -> int:
    load_env_file()
    args = _parse_args()

    wazuh_pass = os.environ.get("WAZUH_INDEXER_PASS", "") or ""
    if args.wazuh_dedupe and not wazuh_pass:
        wazuh_pass = getpass.getpass("WAZUH_INDEXER_PASS: ")

    wazuh_verify: Any = True
    if args.wazuh_dedupe:
        wazuh_verify = choose_tls_verify_wazuh(args)
        if wazuh_verify is False:
            eprint("WARNING: Wazuh TLS verification is DISABLED (verify=False). Prefer --ca-cert <root-ca.pem>.")
            if InsecureRequestWarning is not None:
                warnings.simplefilter("ignore", InsecureRequestWarning)

    try:
        out_path, code = export_and_filter(
            out_dir=args.out_dir,
            mode=args.mode,
            all_events=args.all,
            lookback_hours=args.lookback_hours,
            include_wifi_noise=args.include_wifi_noise,
            container=args.container,
            mongo_shell=args.mongo_shell,
            mongo_host=args.mongo_host,
            mongo_port=args.mongo_port,
            fallback_newest=args.fallback_newest,
            batch_size=args.batch_size,
            max_depth=args.max_depth,
            max_array_elems=args.max_array_elems,
            docker_timeout_s=args.timeout,
            include_keypaths=not args.no_keypaths,
            audit_top=args.audit_top,
            audit_strict=args.audit_strict,
            emit_ndjson=args.emit_ndjson,
            emit_wazuh_syslog=args.emit_wazuh_syslog,
            ship_subdir=args.ship_subdir,
            keep_binary=args.keep_binary,
            clean_old_outputs=args.clean_old_outputs,
            clean_dry_run=args.clean_dry_run,
            exclude_targets=args.exclude_target,
            ship_to_spool=args.ship_to_spool,
            spool_path=args.spool_path,
            agent_container_validate=args.agent_container_validate,
            validate_wait_seconds=args.validate_wait_seconds,
            flat_sep=args.flatten_sep,
            flat_max_depth=args.flatten_max_depth,
            flat_max_list_elems=args.flatten_max_list_elems,
            flat_max_fields=args.flatten_max_fields,
            flat_max_value_chars=args.flatten_max_value_chars,
            wazuh_dedupe=args.wazuh_dedupe,
            wazuh_indexer_url=args.wazuh_indexer_url,
            wazuh_index_pattern=args.wazuh_index,
            wazuh_user=args.wazuh_user,
            wazuh_pass=wazuh_pass,
            wazuh_verify=wazuh_verify,
            wazuh_timeout_s=args.wazuh_timeout,
            wazuh_search_days=args.wazuh_search_days,
            wazuh_hash_field_raw=args.wazuh_hash_field,
            wazuh_id_field_raw=args.wazuh_id_field,
            wazuh_msearch_batch=args.wazuh_msearch_batch,
            wazuh_field_caps=args.wazuh_field_caps,
            wazuh_agent_name=args.wazuh_agent_name,
            wazuh_agent_id=args.wazuh_agent_id,
        )
    except SystemExit:
        raise
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    print(f"\nWrote: {out_path}")
    if args.emit_ndjson:
        print(f"Wrote NDJSON ship output under: {Path(args.out_dir).expanduser().resolve() / args.ship_subdir}")
    if args.emit_wazuh_syslog:
        print(f"Wrote Wazuh raw-JSON ship output under: {Path(args.out_dir).expanduser().resolve() / args.ship_subdir}")
    if args.ship_to_spool:
        spool_p = (
            Path(args.spool_path).expanduser().resolve()
            if (args.spool_path or "").strip()
            else (Path(args.out_dir).expanduser().resolve() / args.ship_subdir / "unifi_spool.ndjson")
        )
        print(f"SPOOL path: {spool_p}")
        if args.wazuh_dedupe:
            to_add = spool_p.parent / f"to-add+{spool_p.name}"
            if to_add.suffix.lower() not in (".ndjson", ".jsonl"):
                to_add = to_add.with_suffix(to_add.suffix + ".ndjson")
            print(f"to-add file (missing-only): {to_add}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
