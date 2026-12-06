"""Operator-only seed for the two dedicated Wazuh Indexer replay indexes."""

# 1. Imports
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ROOT, REPLAY_ALERTS, REPLAY_EVENTS, WRITER_ENV, indexer_client


# 2. Build the replay batch
def documents(case_name):
    folder = ROOT / "data" / case_name
    case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (folder / "evidence.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]
    for row in rows:
        seed = row["id"] in case["initial_evidence_ids"]
        index = REPLAY_ALERTS if seed else REPLAY_EVENTS
        record = {**row, "case_id": case["incident_id"], "provenance": "indexed_synthetic",
                  "record_type": "alert" if seed else "event"}
        if seed:
            record["task"] = case["task"]
        yield {"index": {"_index": index, "_id": row["id"]}}, record


# 3. Preview or index the case
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cases = sorted(path.parent.name for path in (ROOT / "data").glob("*/case.json"))
    parser.add_argument("--case", choices=cases, default="authentication")
    parser.add_argument("--preview", action="store_true")
    args = parser.parse_args()
    batch = list(documents(args.case))
    if not args.preview:
        ndjson = "".join(json.dumps(item) + "\n" for pair in batch for item in pair)
        with indexer_client(WRITER_ENV) as indexer:
            response = indexer.post("/_bulk", params={"refresh": "wait_for"}, content=ndjson,
                                    headers={"Content-Type": "application/x-ndjson"})
            response.raise_for_status()
        if response.json()["errors"]:
            failed = [item["index"]["_id"] for item in response.json()["items"] if item["index"].get("error")]
            raise SystemExit(f"Bulk indexing had failures for {', '.join(failed)}. Successful IDs are safe to reseed.")
    for action, document in batch:
        print(("Preview" if args.preview else "Indexed"), action["index"]["_index"], document["id"])


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit(f"Replay seed unavailable: {error}")
