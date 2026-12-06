"""Verified offline Enterprise ATT&CK reference lookups."""

# 1. Pinned bundle and projected technique records
from functools import cache
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Annotated
from urllib.request import urlopen

from mcp.server.fastmcp import FastMCP
from pydantic import Field

ROOT = Path(__file__).resolve().parents[1] / "knowledge/mitre"
BUNDLE = ROOT / "enterprise-attack.json"
SOURCE = json.loads((ROOT / "source.json").read_text(encoding="utf-8"))
IDENTIFIER = re.compile(r"T\d{4}(?:\.\d{3})?")


def verified_bytes(blob):
    if len(blob) != SOURCE["bytes"] or sha256(blob).hexdigest() != SOURCE["sha256"]:
        raise ValueError("Enterprise ATT&CK data failed the pinned integrity check.")
    return blob


@cache
def techniques():
    if not BUNDLE.is_file():
        raise ValueError("Offline Enterprise ATT&CK is unavailable. Run connectors/mitre_server.py --download.")
    if BUNDLE.stat().st_size != SOURCE["bytes"]:
        raise ValueError("Enterprise ATT&CK bundle length does not match the pinned release.")
    bundle = json.loads(verified_bytes(BUNDLE.read_bytes()))
    records = {}
    for item in bundle["objects"]:
        if item["type"] != "attack-pattern":
            continue
        ref = next((ref for ref in item.get("external_references", [])
                    if ref["source_name"] == "mitre-attack" and IDENTIFIER.fullmatch(ref.get("external_id", ""))), None)
        if ref is None:
            continue
        technique_id = ref["external_id"]
        summary = item.get("description", "").split("\n\n", 1)[0]
        summary = re.sub(r"<code>.*?</code>|`[^`]*`|\(Citation:[^)]*\)", "", summary, flags=re.S)
        summary = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", summary)
        records[technique_id] = {"technique_id": technique_id, "technique_name": item["name"],
                                 "tactics": [p["phase_name"] for p in item.get("kill_chain_phases", [])],
                                 "description": " ".join(summary.split())[:480], "platforms": item.get("x_mitre_platforms", []),
                                 "reference": ref["url"], "dataset_version": SOURCE["version"],
                                 "parent_technique": technique_id.split(".")[0] if "." in technique_id else None,
                                 "status": "revoked" if item.get("revoked") else "deprecated" if item.get("x_mitre_deprecated") else "active"}
    return records


# 2. Bounded read-only reference tools
server = FastMCP("Enterprise ATT&CK")


@server.tool()
def get_technique(technique_id: str) -> dict:
    """Read one official technique including its status. A catalog entry provides reference, not incident evidence."""
    technique_id = technique_id.strip().upper()
    if not IDENTIFIER.fullmatch(technique_id):
        raise ValueError("Use an ATT&CK technique identifier such as T1059 or T1059.001.")
    row = techniques().get(technique_id)
    return {"status": "ok" if row else "unknown", "technique": row, "dataset_version": SOURCE["version"],
            "provenance": "official_enterprise_attack"}


@server.tool()
def search_techniques(query: Annotated[str, Field(min_length=2, max_length=120)],
                      limit: Annotated[int, Field(ge=1, le=10)] = 5) -> dict:
    """Find active official techniques by behavior or technique name. Results provide context."""
    words = set(re.findall(r"[a-z0-9.-]+", query.casefold()))
    if not words:
        raise ValueError("Supply at least one search word.")
    ranked = []
    candidates = [(query, words)]
    if ("authentication" in words and words & {"failures", "failed", "failure", "guessing"}
            and words & {"repeated", "multiple", "guessing"}):
        candidates.append(("brute force", {"brute", "force"}))
    for matched_query, terms in candidates:
        for row in techniques().values():
            name = row["technique_name"].casefold()
            text = " ".join([name, row["technique_id"].casefold(), row["description"].casefold(), *row["tactics"]])
            if row["status"] == "active" and all(term in text for term in terms):
                ranked.append((-sum(term in name for term in terms), row["technique_id"], row))
        if ranked:
            break
    return {"status": "ok" if ranked else "empty", "total_matches": len(ranked),
            "records": [row for _, _, row in sorted(ranked)[:limit]], "dataset_version": SOURCE["version"],
            "provenance": "official_enterprise_attack", "matched_query": matched_query if ranked else None}


# 3. Optional reproducible download outside the MCP tool surface
if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--download"]:
        with urlopen(SOURCE["url"], timeout=45) as response:
            blob = verified_bytes(response.read(SOURCE["bytes"] + 1))
        temporary = BUNDLE.with_suffix(".tmp")
        temporary.write_bytes(blob)
        temporary.replace(BUNDLE)
        print(f"Verified Enterprise ATT&CK {SOURCE['version']} at {BUNDLE}")
    else:
        server.run()
