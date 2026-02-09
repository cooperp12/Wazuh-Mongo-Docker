# UniFi → Wazuh (MongoDB export → NDJSON spool → alert rules)

A practical pipeline for getting **high-fidelity UniFi security events** into **Wazuh**, without relying on controller side-car `.log` files that can be incomplete, inconsistent, or hard to deduplicate reliably.

This repo pulls events straight from the UniFi Controller’s **MongoDB** (inside the UniFi controller Docker container — **jacobalberty/unifi**, which bundles the controller + its MongoDB), **normalises and flattens** them into Wazuh-friendly JSON, writes them to a **fixed spool file**, and uses a **dedupe gate** (by hash / Mongo ObjectId) so replays don’t continuously re-ingest the same documents.

> Why this exists: I couldn’t find a clear “MongoDB → Wazuh” reference implementation for UniFi that handled Wazuh’s file shipping behaviour, JSON field limitations, and mapping collisions cleanly. This was a solid learning project and I’m sharing it so others can reuse it, improve it, or take it further.

---

## What this repo does

### The goal

- Keep UniFi as the source of truth (events still exist in the UniFi console), **and**
- Maintain a second copy of the important security telemetry in Wazuh for alerting, searching, correlation, dashboards, and longer-term analysis.

### The approach (high level)

1. **Export from MongoDB (inside UniFi container)**  
   `mongo-get.py` runs `docker exec ... mongo` against the UniFi controller container (**jacobalberty/unifi**) and emits NDJSON (one JSON object per line).

2. **Transform for Wazuh ingestion**
   - Attaches reliable timestamps (UTC + Australia/Sydney).
   - Computes stable fingerprints:
     - `unifi_doc_sha256` (content-based)
     - `unifi_mongo_id_obj` (id-based)
   - Guards against mapping collisions (`data.data`) by moving top-level `data` to `unifi_data` when required.
   - Flattens documents to avoid ingest failures from deeply nested Mongo structures.

3. **Spool to a fixed NDJSON file**
   - Writes to `inbox/unifi_spool.ndjson` by truncating then streaming JSON-per-line.
   - Includes “probe” begin/end markers to verify shipping.

4. **Ship via a dedicated Wazuh agent container**
   - Agent mounts host logs directory and watches:
     - the spool file, and optionally  
     - `*.wazuh.log` JSON lines.

5. **Generate alerts via Wazuh rules**
   - Wazuh decodes JSON automatically, but rules are still required to produce alerts.

---

## Why MongoDB instead of UniFi log side-cars?

Side-car `.log` files are:

- incomplete,
- inconsistent across versions,
- missing fields,
- difficult to dedupe reliably.

MongoDB event export provides:

- higher fidelity,
- better consistency,
- deterministic dedupe strategies.

---

## Important Wazuh behaviours (and the workaround)

### 1) File shipping edge cases

Wazuh may treat rewritten files as “already consumed” if inode/offset doesn’t change.

**Solution:** use a **single fixed spool file**, always truncated then rewritten.

### 2) Agent restarts sometimes needed

In some environments the agent does not ship new events until restarted.

This repo includes `logger.py` which:

- spools,
- restarts agent,
- spools again while maintaining dedupe.

---

## Repo layout

- `mongo-get.py` — Mongo export + flatten + transform  
- `logger.py` — scheduled spool/restart loop  
- `inbox/` — spool output directory  
- `runs/` — log runs  
- `unifi_rules.xml` — Wazuh custom rules for UniFi  
- `ossec.conf` — agent configuration  

---

## Configure secrets and local settings

### `.env` (ignored by git)

Example:

    WAZUH_INDEXER_URL=https://192.168.X.X:9200
    WAZUH_INDEXER_USER=your-service-account
    WAZUH_INDEXER_PASS=your-password
    WAZUH_INDEX=wazuh-alerts-*,wazuh-archives-*
    WAZUH_CA_CERT=/path/to/root-ca.pem
    # WAZUH_INSECURE=true

---

## Quick start

### Prerequisites

- Docker + Docker Compose installed  
- UniFi Controller container (`jacobalberty/unifi`) running  
- Wazuh Manager + Indexer reachable  

---

## Start the snapshots agent stack

    docker compose up -d
    docker ps

---

## Running mongo-get.py (examples)

### 1) Export everything (heavy)

    python3 mongo-get.py -a --mode all --emit-wazuh-syslog --ship-to-spool

### 2) Export last 2 hours

    python3 mongo-get.py --mode all --lookback-hours 2 --emit-wazuh-syslog --ship-to-spool

### 3) Export + dedupe

    python3 mongo-get.py --mode all --lookback-hours 2 \
      --emit-wazuh-syslog \
      --ship-to-spool \
      --dedupe-against-wazuh \
      --ca-cert /var/ossec/etc/root-ca.pem \
      --exclude-target local.startup_log \
      --exclude-target ace_stat.*

### Insecure mode (testing only)

    python3 mongo-get.py --mode all --lookback-hours 2 \
      --emit-wazuh-syslog \
      --ship-to-spool \
      --dedupe-against-wazuh \
      --insecure

---

## Running logger.py

Every 10 minutes:

    python3 logger.py -t 10

Every 2 minutes:

    python3 logger.py -t 2

---

## Testing Wazuh decoding + rules

### Validate config

    sudo /var/ossec/bin/wazuh-analysisd -t
    sudo systemctl restart wazuh-manager
    sudo systemctl status wazuh-manager --no-pager -l

### Interactive testing

    /var/ossec/bin/wazuh-logtest

Paste one JSON line per test.

---

## Security notes

- Never commit secrets  
- Never commit raw telemetry  
- Use a read-only Indexer account for dedupe  

---

## Lessons learned

MongoDB → Wazuh requires:

- flattening  
- dedupe  
- careful timestamp handling  
- avoiding mapping conflicts  
- working around file-shipping quirks  

---

## Licence

**Creative Commons Attribution 4.0 (CC BY 4.0)**.

---

## A note on authorship

AI-assisted development, but design, testing, and validation came from real behaviour analysis.  
Contributions welcome!