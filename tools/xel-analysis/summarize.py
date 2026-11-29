"""Static, EOF-validated aggregation of trusted XEL reader protocol JSONL.

Never evaluates SQL/XML/scripts or resolves addresses. SQL text is represented
by SHA-256 only; raw values remain in the reader's original output.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

SQL_PIVOTS = {
    key: re.compile(pattern, re.I)
    for key, pattern in {
        "xp_cmdshell": r"\bxp_cmdshell\b",
        "sp_configure": r"\bsp_configure\b",
        "ole_automation": r"\bsp_oa(?:create|method|setproperty)\b|ole automation",
        "powershell": r"powershell|pwsh",
        "download_tools": r"\b(?:certutil|bitsadmin|curl|wget)\b",
        "login_or_role_change": r"\b(?:create|alter|drop)\s+(?:login|server\s+role)\b",
        "backup_restore": r"\b(?:backup|restore)\s+(?:database|log)\b",
        "sql_agent_jobs": r"\bsp_(?:add|update|start)_job(?:step)?\b",
    }.items()
}


DIMENSIONS = {
    "security_error_ring_buffer_recorded": ("api_name", "calling_api_name", "error_code"),
    "connectivity_ring_buffer_recorded": ("remote_host", "local_host", "type", "source", "os_error", "sni_consumer_error", "state", "tds_flags"),
    "error_reported": ("error_number", "severity", "state", "message"),
    "component_health_result": ("component", "state_desc", "node_name", "instance_name"),
    "sp_server_diagnostics_component_result": ("component", "state"),
    "availability_group_state_change": ("availability_group_name", "target_state", "failure_condition_level"),
    "wait_info": ("wait_type",),
    "wait_info_external": ("wait_type",),
    "loggerEvent": ("message", "specificData"),
    "info_message": ("data",),
}


def scan_protocol(stream, expected_sha256):
    digest = hashlib.sha256()
    nbytes = count = sql_count = 0
    header = final = None
    names, days, dimensions, sql_hashes = Counter(), Counter(), {}, Counter()
    representatives = {}
    sql_pivots, sql_refs = Counter(), {}
    first = last = None
    for line in stream:
        digest.update(line)
        nbytes += len(line)
        row = json.loads(line)
        if final is not None:
            raise ValueError("row after final")
        kind = row.get("kind")
        if header is None:
            if kind != "header" or row.get("source_sha256") != expected_sha256:
                raise ValueError("source header does not match manifest")
            header = row
            continue
        if kind == "final":
            if row.get("status") != "complete" or int(row.get("records", -1)) != count:
                raise ValueError("invalid final count/status")
            final = row
            continue
        if kind != "event" or int(row.get("ordinal", -1)) != count + 1:
            raise ValueError("invalid event kind/ordinal")
        count += 1
        name, stamp = row["name"], row["timestamp"]
        names[name] += 1
        days[stamp[:10]] += 1
        first = stamp if first is None or stamp < first else first
        last = stamp if last is None or stamp > last else last
        fields = {k: v.get("value") for k, v in row.get("fields", {}).items()}
        actions = {k: v.get("value") for k, v in row.get("actions", {}).items()}
        ref = {k: row[k] for k in ("ordinal", "timestamp", "start_offset", "end_offset")}
        representative = representatives.setdefault(name, {"first": ref})
        representative["last"] = ref
        for key in DIMENSIONS.get(name, ()):
            if key in fields:
                label = name + "." + key
                dimensions.setdefault(label, Counter())[str(fields[key])] += 1
        text = actions.get("sql_text")
        if text is not None and str(text).strip("\x00 \r\n\t"):
            sql_count += 1
            sql_hashes[hashlib.sha256(str(text).encode("utf-8")).hexdigest()] += 1
            for key, pattern in SQL_PIVOTS.items():
                if pattern.search(str(text)):
                    sql_pivots[key] += 1
                    sql_refs.setdefault(key, {"first": ref})["last"] = ref
    if header is None or final is None:
        raise ValueError("missing complete final row")
    return {
        "events": count, "event_types": dict(names), "days_utc": dict(days),
        "first_utc": first, "last_utc": last, "protocol_bytes": nbytes,
        "protocol_sha256": digest.hexdigest(), "reader_header": header,
        "reader_final": final, "dimensions": {k: dict(v) for k, v in dimensions.items()},
        "sql_text_present": sql_count, "sql_text_sha256_counts": dict(sql_hashes),
        "sql_keyword_pivots": dict(sql_pivots), "sql_keyword_representatives": sql_refs,
        "representatives": representatives,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    items = [json.loads(line) for line in args.manifest.open()]
    args.output.mkdir(parents=True, exist_ok=True)
    results = []
    hosts = {}
    for item in items:
        h = hashlib.sha256()
        with open(item["bin"], "rb") as binary:
            for chunk in iter(lambda: binary.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != item["sha256"]:
            raise ValueError("evidence copy SHA-256 mismatch: " + item["bin"])
        with open(item["gt"], "rb") as protocol:
            result = {"source": item, **scan_protocol(protocol, item["sha256"])}
        results.append(result)
        host = hosts.setdefault(item["host"], {"files": 0, "events": 0, "event_types": Counter(), "days_utc": Counter(), "sql_keyword_pivots": Counter(), "first_utc": None, "last_utc": None, "sql_text_present": 0, "dimensions": {}})
        host["files"] += 1
        host["events"] += result["events"]
        host["sql_text_present"] += result["sql_text_present"]
        for key in ("event_types", "days_utc", "sql_keyword_pivots"):
            host[key].update(result[key])
        for key, values in result["dimensions"].items():
            host["dimensions"].setdefault(key, Counter()).update(values)
        for key, op in (("first_utc", min), ("last_utc", max)):
            value = result[key]
            if value:
                host[key] = op(host[key], value) if host[key] else value
        print(item["host"], Path(item["bin"]).name, result["events"], flush=True)
    summary = {"files": len(results), "events": sum(r["events"] for r in results), "hosts": hosts}
    (args.output / "files.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    print("COMPLETE", summary["files"], summary["events"])


if __name__ == "__main__":
    main()
