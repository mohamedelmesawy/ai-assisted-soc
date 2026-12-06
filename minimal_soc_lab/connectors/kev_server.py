"""Look up a public CVE in a locally downloaded CISA KEV catalog."""

# 1. Imports
import argparse
import json
from pathlib import Path
import re

from mcp.server.fastmcp import FastMCP


# 2. Read-only catalog lookup over MCP stdio
def serve(path):
    catalog = json.loads(path.read_text(encoding="utf-8-sig"))
    version = catalog["catalogVersion"]
    vulnerabilities = {row["cveID"]: row for row in catalog["vulnerabilities"]}
    server = FastMCP("CISA KEV snapshot")

    @server.tool()
    def lookup_kev(cve_id: str) -> dict:
        """Look up a CVE in this version of CISA KEV and return the original public entry."""
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id, re.I):
            raise ValueError("Supply a public CVE identifier.")
        return {"source": "cisa_kev_snapshot", "catalog_version": version,
                "entry": vulnerabilities.get(cve_id.upper())}

    server.run()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("catalog", type=Path)
    serve(cli.parse_args().catalog)
