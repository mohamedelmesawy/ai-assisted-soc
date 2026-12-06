"""Read exact indicators from the declared local training knowledge file."""

# 1. Catalog and normalization
from ipaddress import ip_address
import json
from pathlib import Path
import re
from typing import Literal
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP

CATALOG = Path(__file__).resolve().parents[1] / "knowledge/threat_intel.json"
IndicatorType = Literal["ip", "domain", "url", "hash", "executable"]


def normalized(kind, value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 240 or any(ord(c) < 32 for c in value):
        raise ValueError("Supply one bounded indicator value.")
    value = value.strip()
    if kind == "ip":
        return str(ip_address(value))
    if kind == "domain":
        value = value.rstrip(".").casefold()
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", value):
            raise ValueError("Supply an exact domain name.")
    if kind == "hash" and not re.fullmatch(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})", value, re.I):
        raise ValueError("Supply a complete MD5, SHA-1 or SHA-256 hash.")
    if kind == "url":
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
            raise ValueError("Supply an HTTP or HTTPS URL without embedded credentials.")
    return value if kind == "url" else value.casefold()


# 2. One read-only MCP tool
server = FastMCP("Local Threat Intelligence")


@server.tool()
def lookup_indicator(indicator_type: IndicatorType, value: str) -> dict:
    """Look up one exact indicator in manually authored training data. Unknown values carry no reputation verdict."""
    value = normalized(indicator_type, value)
    if CATALOG.stat().st_size > 1_000_000:
        raise ValueError("Local catalog exceeds 1 MB.")
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    match = next((row for row in catalog["indicators"] if row["type"] == indicator_type
                  and normalized(indicator_type, row["value"]) == value), None)
    return {"status": "match" if match else "unknown", "indicator_type": indicator_type, "value": value,
            "reputation": match["reputation"] if match else "unknown", "entry": match,
            "provenance": "local_manually_authored_simulation", "catalog_version": catalog["version"]}


if __name__ == "__main__":
    server.run()
