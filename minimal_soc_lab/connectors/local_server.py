"""Read one synthetic case from disk over native MCP stdio."""

# 1. Imports
import argparse
from datetime import datetime
import json
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

Lookup = Annotated[str, Field(min_length=1, max_length=80)]
Page = Annotated[int, Field(ge=1, le=25)]
Offset = Annotated[int, Field(ge=0, le=150)]


class FixtureFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: Lookup | None = None
    username: Lookup | None = None
    source_ip: Lookup | None = None
    kind: Lookup | None = None
    authentication_result: Literal["accepted", "rejected"] | None = None
    start: datetime | None = None
    end: datetime | None = None


# 2. Read case evidence over MCP
def serve(case_name):
    data = Path(__file__).resolve().parents[1] / "data"
    if case_name not in {path.parent.name for path in data.glob("*/case.json")}:
        raise ValueError("Unknown fixture case.")
    folder = data / case_name
    case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
    events = [json.loads(line) for line in (folder / "evidence.jsonl").read_text(encoding="utf-8").splitlines()]
    server = FastMCP("Local SOC fixtures")
    protected = set(case.get("exact_lookup_ids", []))

    def observed_fields(rows):
        types = {}
        for row in rows:
            for name, value in row.items():
                if value is not None and name not in {"provenance", "dataset", "case_id"}:
                    types.setdefault("host" if name == "asset" else name, set()).add(type(value).__name__)
        return {name: sorted(values) for name, values in sorted(types.items())}

    @server.tool()
    def describe_evidence() -> dict:
        """Show searchable fields and types without revealing records."""
        fields = observed_fields(row for row in events if row["id"] not in protected)
        return {"status": "ok", "collection": "selected fixture", "fields": fields,
                "parameters": FixtureFilters.model_json_schema()["properties"],
                "time_parameters": "start and end filter the timestamp field"}

    def available(groups, correlation_id, filters, limit, offset):
        values = filters.model_dump(exclude_none=True) if filters else {}
        start, end = values.pop("start", None), values.pop("end", None)
        if any(bound and not bound.tzinfo for bound in (start, end)) or (start and end and start > end):
            raise ValueError("Use an ordered time window with explicit time zones.")
        candidates = [row for row in events if not groups or row["group"] in groups]
        if missing := sorted(values.keys() - observed_fields(
                row for row in candidates if row["id"] not in protected or row.get("correlation_id") == correlation_id).keys()):
            return {"records": [], "status": "missing_field", "missing_fields": missing,
                    "unavailable": "The selected evidence collection does not populate the requested field."}
        matches = []
        for row in candidates:
            if correlation_id is None and row["id"] in protected or correlation_id and row.get("correlation_id") != correlation_id:
                continue
            fields = {**row, "host": row.get("host") or row.get("asset")}
            if any(fields.get(name) is None or str(fields[name]).casefold() != value.casefold()
                   for name, value in values.items()):
                continue
            stamp = datetime.fromisoformat(row["timestamp"])
            if (start and stamp < start) or (end and stamp > end):
                continue
            matches.append(row)
        page = matches[offset:offset + limit]
        return {"records": page, "total_matches": len(matches), "status": "ok" if page else "empty",
                "offset": offset, "limit": limit,
                "next_offset": offset + limit if offset + limit < len(matches) else None}

    @server.tool()
    def get_local_alert() -> dict:
        """Read the selected starting observation and its record ID."""
        return {"case_id": case["incident_id"], "task": case["task"],
                "records": [row for row in events if row["id"] in case["initial_evidence_ids"]]}

    @server.tool()
    def get_local_evidence(correlation_id: Lookup | None = None, filters: FixtureFilters | None = None,
                           limit: Page = 15, offset: Offset = 0) -> dict:
        """Search observation records. An exact returned correlation_id can unlock independently linked evidence."""
        return available(None, correlation_id, filters, limit, offset)

    @server.tool()
    def get_local_endpoint(correlation_id: Lookup | None = None, filters: FixtureFilters | None = None,
                           limit: Page = 15, offset: Offset = 0) -> dict:
        """Search endpoint observations by host, account, source, kind, authentication outcome or time. Missing fields do not match."""
        return available({"endpoint"}, correlation_id, filters, limit, offset)

    @server.tool()
    def get_local_network(correlation_id: Lookup | None = None, filters: FixtureFilters | None = None,
                          limit: Page = 15, offset: Offset = 0) -> dict:
        """Search network, email and indicator records. Use a correlation_id observed earlier to retrieve linked records."""
        return available({"network", "email", "intel"}, correlation_id, filters, limit, offset)

    server.run()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case")
    serve(parser.parse_args().case)
