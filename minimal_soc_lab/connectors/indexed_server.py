"""Two fixed replay indexes over native MCP stdio, using a read-only Indexer identity."""

# 1. Imports
import argparse
from pathlib import Path
import re
import sys

from mcp.server.fastmcp import FastMCP

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import READER_ENV, REPLAY_ALERTS, REPLAY_EVENTS, indexer_client


# 2. Read indexed replay over MCP
def serve(alert_id):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", alert_id):
        raise ValueError("Invalid replay alert ID.")
    server = FastMCP("Wazuh Indexer dedicated replay evidence")

    def alert():
        with indexer_client(READER_ENV) as indexer:
            reply = indexer.get(f"/{REPLAY_ALERTS}/_doc/{alert_id}")
            reply.raise_for_status()
        record = reply.json()["_source"]
        if record["id"] != alert_id or record["provenance"] != "indexed_synthetic":
            raise ValueError("The selected document is not the requested synthetic replay alert.")
        return record

    def events(groups=None):
        seed = alert()
        with indexer_client(READER_ENV) as indexer:
            reply = indexer.post(f"/{REPLAY_EVENTS}/_search", json={
                "size": 50, "query": {"match_phrase": {"case_id": seed["case_id"]}},
            })
            reply.raise_for_status()
        records = [hit["_source"] for hit in reply.json()["hits"]["hits"]]
        matched = [row for row in records if row["case_id"] == seed["case_id"]
                   and row["provenance"] == "indexed_synthetic"
                   and (groups is None or row["group"] in groups)]
        return {"records": sorted(matched, key=lambda row: (row["timestamp"], row["id"])),
                **({} if matched else {"unavailable": "No matching evidence in the replay index."})}

    @server.tool()
    def get_indexed_alert() -> dict:
        """Read the selected synthetic alert from the dedicated Wazuh replay alert index."""
        record = alert()
        return {"case_id": record["case_id"], "task": record["task"], "records": [record]}

    @server.tool()
    def get_indexed_evidence() -> dict:
        """Read related synthetic evidence from the dedicated Wazuh replay evidence index."""
        return events()

    @server.tool()
    def get_indexed_endpoint() -> dict:
        """Read related endpoint records in the dedicated Wazuh replay evidence index."""
        return events({"endpoint"})

    @server.tool()
    def get_indexed_network() -> dict:
        """Read related network, email and indicator records in the replay evidence index."""
        return events({"network", "email", "intel"})

    server.run()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("alert_id")
    serve(parser.parse_args().alert_id)
