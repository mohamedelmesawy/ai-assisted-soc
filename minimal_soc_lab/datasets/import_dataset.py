"""Verify, normalize and optionally load one pinned public event recording."""

# 1. Imports
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import re
import secrets
import sys
from urllib.request import urlopen
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ARCHIVE_READER_ENV, DATASETS, RECORDED_READER_ENV, RECORDED_WRITER_ENV, ROOT, indexer_client
from connectors.event_search_server import ARCHIVES, ARCHIVE_FIELDS, PUBLIC_FIELDS, utc_timestamp
from infrastructure.bootstrap import lab_request, settings


# 2. Map recorded fields without rewriting the originals
FIELDS = {
    "host": ("Hostname",), "channel": ("Channel",), "event_id": ("EventID",),
    "record_number": ("RecordNumber",), "process_guid": ("SourceProcessGUID", "ProcessGuid"),
    "parent_process_guid": ("ParentProcessGuid",), "process_id": ("SourceProcessId", "ProcessId"),
    "parent_process_id": ("ParentProcessId",), "executable": ("SourceImage", "Image", "Application"),
    "parent_executable": ("ParentImage",), "target_executable": ("TargetImage",),
    "username": ("User", "TargetUserName", "SubjectUserName"), "source_ip": ("SourceIp", "SourceAddress"),
    "destination_ip": ("DestinationIp", "DestAddress"), "destination_port": ("DestinationPort", "DestPort"),
    "query_name": ("QueryName",), "access_mask": ("GrantedAccess",), "protocol": ("Protocol",),
}
NUMBERS = {"event_id", "record_number", "process_id", "parent_process_id", "destination_port"}
KINDS = {
    ("sysmon", 1): "process_create", ("sysmon", 3): "network", ("sysmon", 10): "process_access",
    ("sysmon", 22): "dns", ("Security", 4624): "logon", ("Security", 4625): "logon",
    ("Security", 5156): "network", ("Security", 5158): "network_bind",
}


def normalize(raw, number, dataset):
    utc = raw.get("UtcTime")
    timestamp = datetime.fromisoformat(utc).isoformat() + "Z" if utc else raw["@timestamp"]
    result = {"id": f"EVT-{number:06}", "dataset": dataset, "timestamp": timestamp,
              "ingest_timestamp": raw["@timestamp"], "provenance": "recorded_lab_telemetry"}
    for field, names in FIELDS.items():
        value = next((raw[name] for name in names if raw.get(name) not in (None, "", "-")), None)
        if value is None:
            continue
        if field in NUMBERS:
            try:
                value = int(value)
            except (TypeError, ValueError):
                continue
        if field.endswith("_ip"):
            try:
                value = str(ip_address(value))
            except ValueError:
                continue
        result[field] = value
    hashes = str(raw.get("Hashes", "")).split(",")
    if values := [part.split("=", 1)[-1] for part in hashes if "=" in part]:
        result["file_hash"] = values
    channel = "sysmon" if "Sysmon" in result.get("channel", "") else result.get("channel")
    result["kind"] = KINDS.get((channel, result.get("event_id")), "other")
    return {**result, "raw": raw}


# 3. Verify the pinned archive and write a local JSONL copy
def prepare(dataset, spec, download):
    archive = ROOT / "datasets" / "raw" / f"{dataset}.zip"
    if download and not archive.exists():
        with urlopen(spec["url"], timeout=30) as response:
            blob = response.read(spec["bytes"] + 1)
        if sha256(blob).hexdigest() != spec["sha256"]:
            raise ValueError("Download does not match the pinned checksum.")
        archive.parent.mkdir(parents=True, exist_ok=True)
        archive.write_bytes(blob)
    if sha256(archive.read_bytes()).hexdigest() != spec["sha256"]:
        raise ValueError("Local archive does not match the pinned checksum.")

    output = ROOT / "datasets" / "normalized" / f"{dataset}.jsonl"
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(".tmp")
    channels, times, fields, count = Counter(), [], Counter(), 0
    with ZipFile(archive) as zip_file:
        members = [item for item in zip_file.infolist() if item.filename.endswith(".json") and not item.is_dir()]
        if len(members) != 1 or members[0].file_size > 60_000_000:
            raise ValueError("Unexpected recording archive layout.")
        with zip_file.open(members[0]) as events, temporary.open("w", encoding="utf-8", newline="\n") as sink:
            for line in events:
                if not line.strip():
                    continue
                count += 1
                row = normalize(json.loads(line), count, dataset)
                times.append(datetime.fromisoformat(row["timestamp"]))
                channels[row.get("channel", "unknown")] += 1
                fields.update(row.keys())
                sink.write(json.dumps(row, ensure_ascii=False) + "\n")
    temporary.replace(output)
    manifest = {"dataset": dataset, "version": spec["version"], "url": spec["url"], "license": spec["license"],
                "sha256": spec["sha256"], "records": count, "channels": dict(channels), "fields": dict(fields),
                "start": min(times).isoformat(), "end": max(times).isoformat()}
    output.with_suffix(".manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return output


# 4. Provision distinct operator and reader permissions
def provision(archives=False):
    config = settings()
    identities = ([(ARCHIVE_READER_ENV, "archive-reader")] if archives else
                  [(RECORDED_READER_ENV, "recorded-reader"), (RECORDED_WRITER_ENV, "recorded-writer")])
    new = {}
    for (user_key, pass_key), user in identities:
        if user_key in config and config[user_key] != user:
            raise ValueError(f"Unexpected account for {user_key}.")
        for key, value in ((user_key, user), (pass_key, "Aa9-" + secrets.token_hex(18))):
            if key not in config:
                new[key] = config[key] = value
    if not archives and config[RECORDED_READER_ENV[1]] == config[RECORDED_WRITER_ENV[1]]:
        raise ValueError("Recorded reader and writer need distinct credentials.")
    if new:
        with (ROOT / ".env").open("a", encoding="utf-8") as file:
            file.write("\n" + "\n".join(f"{key}={value}" for key, value in new.items()) + "\n")

    admin = "admin:" + config["INDEXER_ADMIN_PASSWORD"]
    api = "/_plugins/_security/api/"
    indexes = [ARCHIVES] if archives else sorted({entry["index"] for entry in DATASETS.values()})
    for credentials, user in identities:
        reader = credentials != RECORDED_WRITER_ENV
        role = user.replace("-", "_")
        index_permissions = {"index_patterns": indexes, "allowed_actions": ["get", "search"] if reader
                             else ["index", "create_index"]}
        if reader:
            index_permissions["fls"] = list(ARCHIVE_FIELDS if archives else PUBLIC_FIELDS)
        lab_request(api + "roles/" + role, "PUT", basic=admin, indexer=True, body={
            "cluster_permissions": [] if reader else ["indices:data/write/bulk"],
            "index_permissions": [index_permissions], "tenant_permissions": [],
        })
        lab_request(api + "internalusers/" + user, "PUT", basic=admin, indexer=True,
                    body={"password": config[credentials[1]]})
        lab_request(api + "rolesmapping/" + role, "PUT", basic=admin, indexer=True, body={"users": [user]})
    print("Provisioned dedicated archive reader." if archives else
          "Provisioned dedicated recorded replay identities and restricted the reader's source fields.")


# 5. Bulk-load only the registry's dedicated index
def validate_normalized(dataset, spec, path):
    if spec.get("format") != "normalized_jsonl" or not re.fullmatch(r"soc-recorded-[a-z0-9-]+-v\d+", spec["index"]):
        raise ValueError("Use a registered normalized JSONL dataset with its own dedicated index.")
    if any(name != dataset and other["index"] == spec["index"] for name, other in DATASETS.items()):
        raise ValueError("The normalized dataset index is shared with another registered dataset.")
    if path.stat().st_size > 60_000_000:
        raise ValueError("Normalized input exceeds 60 MB.")
    start, end = (utc_timestamp(spec[name]) for name in ("start", "end"))
    required = {"id", "dataset", "provenance", "timestamp", "kind", "host"}
    allowed_kinds = {*KINDS.values(), "other"}
    identifiers = set()
    with path.open(encoding="utf-8") as source:
        for number, line in enumerate(source, 1):
            row = json.loads(line)
            if not isinstance(row, dict) or not required <= row.keys() or set(row) - {*PUBLIC_FIELDS, "raw"}:
                raise ValueError(f"Invalid normalized fields on line {number}.")
            if (row["dataset"] != dataset or row["provenance"] != spec["provenance"]
                    or not isinstance(row["id"], str) or not re.fullmatch(r"EVT-\d{6}", row["id"])
                    or row["id"] in identifiers or not start <= utc_timestamp(row["timestamp"]) <= end
                    or row["kind"] not in allowed_kinds):
                raise ValueError(f"Invalid normalized identity, time or kind on line {number}.")
            for key, value in row.items():
                valid = (type(value) is int and value >= 0 if key in NUMBERS else
                         isinstance(value, dict) if key == "raw" else
                         isinstance(value, list) and all(isinstance(item, str) for item in value) if key == "file_hash" else
                         isinstance(value, str) and bool(value.strip()))
                if not valid:
                    raise ValueError(f"Invalid {key} type on line {number}.")
            identifiers.add(row["id"])
    if spec["seed"] not in identifiers:
        raise ValueError("The registered seed ID must exist in the input file.")
    print(f"Validated {len(identifiers)} normalized records for {dataset}.")
    return path


def index_records(dataset, spec, output):
    index = spec["index"]
    folded = {"host", "username", "process_guid", "parent_process_guid", "executable", "file_hash"}
    properties = {key: ({"type": "long"} if key in NUMBERS else {"type": "keyword"})
                  for key in {*FIELDS, "id", "dataset", "kind", "file_hash", "provenance"}}
    for key in folded:
        properties[key]["normalizer"] = "folded"
    properties.update(timestamp={"type": "date"}, ingest_timestamp={"type": "date"}, raw={"type": "object", "enabled": False})
    with indexer_client(RECORDED_WRITER_ENV) as client:
        create = client.put(f"/{index}", json={
            "settings": {"number_of_replicas": 0, "analysis": {"normalizer": {
                "folded": {"type": "custom", "filter": ["lowercase"]}}}},
            "mappings": {"dynamic": False, "properties": properties},
        })
        if create.status_code != 400 or create.json().get("error", {}).get("type") != "resource_already_exists_exception":
            create.raise_for_status()
        with output.open(encoding="utf-8") as source:
            batch, count = [], 0
            for line in source:
                row = json.loads(line)
                if row["dataset"] != dataset:
                    raise ValueError("Normalized row belongs to another dataset.")
                batch.extend((json.dumps({"index": {"_id": row["id"]}}) + "\n", line.rstrip("\r\n") + "\n"))
                count += 1
                if len(batch) >= 300:
                    send_bulk(client, index, batch)
                    batch.clear()
            if batch:
                send_bulk(client, index, batch)
    print(f"Indexed {count} records into {index}.")


def send_bulk(client, index, batch):
    response = client.post(f"/{index}/_bulk", params={"refresh": "wait_for"},
                           content="".join(batch).encode("utf-8"), headers={"Content-Type": "application/x-ndjson"})
    response.raise_for_status()
    if response.json()["errors"]:
        failed = next(item["index"] for item in response.json()["items"] if "error" in item["index"])
        raise ValueError(f"Indexing failed for {failed['_id']} ({failed['error']['type']}). Reseeding uses stable IDs.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dataset", choices=DATASETS, default="case_001")
    cli.add_argument("--download", action="store_true")
    cli.add_argument("--index", action="store_true")
    cli.add_argument("--normalized", type=Path, help="Use a registered compatible normalized JSONL input")
    cli.add_argument("--provision", action="store_true", help="Add scoped roles to the authorized standalone Indexer")
    cli.add_argument("--provision-archives", action="store_true", help="Add a read-only standalone archive identity")
    args = cli.parse_args()
    if args.normalized and args.download:
        cli.error("Choose a normalized input or the pinned download.")
    if args.provision:
        provision()
    if args.provision_archives:
        provision(archives=True)
    spec = DATASETS[args.dataset]
    if args.normalized or args.download or args.index or not (args.provision or args.provision_archives):
        if spec.get("format") == "normalized_jsonl" and not args.normalized:
            cli.error("This dataset requires --normalized PATH.")
        path = validate_normalized(args.dataset, spec, args.normalized) if args.normalized else prepare(args.dataset, spec, args.download)
        if args.index:
            index_records(args.dataset, spec, path)
