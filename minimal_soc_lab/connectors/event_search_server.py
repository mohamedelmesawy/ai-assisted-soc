"""Read approved event fields from one fixed recorded Indexer dataset."""

# 1. Imports
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
import re
import sys
from typing import Annotated, Literal
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ARCHIVE_EVENT, ARCHIVE_READER_ENV, DATASETS, RECORDED_READER_ENV, indexer_client, mapping_snapshot


# 2. Bounded arguments and explicit Indexer queries
PUBLIC_FIELDS = (
    "id", "dataset", "provenance", "timestamp", "ingest_timestamp", "host", "channel", "event_id",
    "record_number", "kind", "username", "process_id", "process_guid", "parent_process_id",
    "parent_process_guid", "executable", "parent_executable", "target_executable", "source_ip",
    "destination_ip", "destination_port", "query_name", "access_mask", "file_hash", "protocol",
)
PageSize = Annotated[int, Field(ge=1, le=25)]
PageOffset = Annotated[int, Field(ge=0, le=150)]
Text = Annotated[str, Field(min_length=1, max_length=240)]
Kind = Literal["process_create", "process_access", "network", "network_bind", "dns", "logon", "other"]
Group = Literal["host", "channel", "event_id", "kind", "destination_ip", "destination_port"]


class EventFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: Text | None = None
    end: Text | None = None
    host: Text | None = None
    username: Text | None = None
    event_id: Annotated[int, Field(ge=0, le=65535)] | None = None
    process_id: Annotated[int, Field(ge=0, le=4294967295)] | None = None
    process_guid: Text | None = None
    parent_process_guid: Text | None = None
    executable: Text | None = None
    source_ip: Text | None = None
    destination_ip: Text | None = None
    destination_port: Annotated[int, Field(ge=0, le=65535)] | None = None
    channel: Text | None = None
    file_hash: Text | None = None
    query_name: Text | None = None
    parent_process_id: Annotated[int, Field(ge=0, le=4294967295)] | None = None
    kind: Kind | None = None


def utc_timestamp(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("Use an ISO 8601 timestamp with an explicit timezone.")
    return stamp.astimezone(UTC)


def search_body(dataset, spec, filters, limit=10, offset=0, extra=()):
    values = filters.model_dump(exclude_none=True) if filters else {}
    beginning, ending = utc_timestamp(spec["start"]), utc_timestamp(spec["end"])
    start = utc_timestamp(values.pop("start", spec["start"]))
    end = utc_timestamp(values.pop("end", spec["end"]))
    if not beginning <= start <= end <= ending:
        raise ValueError("The requested interval is outside the recorded dataset range.")
    if ({"process_id", "parent_process_id"} & values.keys()) and not values.get("host"):
        raise ValueError("PID searches require a host. Prefer a process GUID for correlation.")
    clauses = [{"term": {"dataset": dataset}},
               {"range": {"timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}}]
    for field, value in values.items():
        if isinstance(value, str) and (any(char in value for char in "*?\r\n\x00") or not value.strip()):
            raise ValueError(f"{field} requires an exact value without wildcard characters.")
        if field.endswith("_guid"):
            value = "{" + str(UUID(value)) + "}"
        elif field.endswith("_ip"):
            value = str(ip_address(value))
        elif field in {"host", "username", "executable", "file_hash"}:
            value = value.casefold()
        if field == "file_hash" and not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})", value):
            raise ValueError("Use a complete MD5, SHA-1 or SHA-256 hash.")
        clauses.append({"term": {field: value}})
    return {"size": limit, "from": offset, "track_total_hits": True, "_source": list(PUBLIC_FIELDS),
            "sort": [{"timestamp": "asc"}, {"id": "asc"}],
            "query": {"bool": {"filter": [*clauses, *extra]}}}


# 3. Read and project one replay dataset
def query_events(client, spec, body):
    index = spec["index"]
    path = f"/{index}/_search"
    response = client.post(path, params={"timeout": "5s"}, json=body)
    response.raise_for_status()
    data = response.json()
    if data.get("timed_out") or data.get("_shards", {}).get("failed"):
        raise ValueError("Indexer returned incomplete search results.")
    hits = data["hits"]
    records = [{key: value for key, value in hit["_source"].items() if key in PUBLIC_FIELDS} for hit in hits["hits"]]
    missing = []
    if not records and body["size"] and not hits["total"]["value"]:
        dataset = next((name for name, entry in DATASETS.items() if entry["index"] == index), None)
        expected = {field for clause in body["query"]["bool"]["filter"] for field in clause.get("term", {})}
        missing = sorted(expected & set(mapping_snapshot(dataset).get("unpopulated_fields", ())))
    return {"records": records, "total_matches": hits["total"]["value"], "index": index,
            "backend_queries": [{"path": path, "body": body}], "status": "ok" if records else "empty",
            **({"status": "missing_field", "missing_fields": missing,
                "unavailable": "The selected recording does not populate the requested field."} if missing else {}),
            **({"buckets": data["aggregations"]["values"]["buckets"]} if "aggregations" in data else {})}


def query_filters(query):
    """Parse at most three alternatives of exact field=value terms."""
    pattern = re.compile(r'([a-z_]+)=(?:"([^"\r\n]+)"|([^"\s|]+))')
    groups, values, offset = [], {}, 0
    while offset < len(query):
        match = pattern.match(query, offset)
        if not match or match[1] in values or len(values) >= 6:
            raise ValueError('Use up to six distinct field=value terms per alternative. Quote values with spaces.')
        values[match[1]] = match[2] or match[3]
        remainder = query[match.end():]
        if not remainder:
            break
        join = re.match(r"\s+(AND|OR)\s+", remainder)
        if not join:
            raise ValueError("Join terms with AND or OR.")
        offset = match.end() + join.end()
        if offset >= len(query):
            raise ValueError("An operator must be followed by a field=value term.")
        if join[1] == "OR":
            groups.append(EventFilters(**values))
            values = {}
            if len(groups) >= 3:
                raise ValueError("Use at most three alternatives.")
    if not values:
        raise ValueError("Supply at least one field=value term.")
    return [*groups, EventFilters(**values)]


def recorded_server(dataset, generic=False):
    spec = DATASETS[dataset]
    server = FastMCP("Recorded SOC Event Search")

    @server.tool()
    def get_event(evidence_id: Text) -> dict:
        """Read one exact EVT-000000 evidence ID from this recording."""
        if not re.fullmatch(r"EVT-\d{6}", evidence_id):
            raise ValueError("Use an exact recorded evidence ID.")
        body = search_body(dataset, spec, None, limit=1, extra=[{"term": {"id": evidence_id}}])
        with indexer_client(RECORDED_READER_ENV) as client:
            return query_events(client, spec, body)

    @server.tool()
    def search_events(filters: EventFilters | None = None, limit: PageSize = 10, offset: PageOffset = 0) -> dict:
        """Search exact optional fields in the recording. Use a host with PID or use a process GUID."""
        body = search_body(dataset, spec, filters, limit, offset)
        with indexer_client(RECORDED_READER_ENV) as client:
            return query_events(client, spec, body)

    @server.tool()
    def get_process_tree(host: Text, process_guid: Text, limit: PageSize = 12) -> dict:
        """Find recorded creation of this GUID, children and the parent if the root creation names one."""
        guid = "{" + str(UUID(process_guid)) + "}"
        relationship = {"bool": {"should": [{"term": {"process_guid": guid}},
                                             {"term": {"parent_process_guid": guid}}],
                                 "minimum_should_match": 1}}
        body = search_body(dataset, spec, EventFilters(host=host, kind="process_create"), limit, extra=[relationship])
        with indexer_client(RECORDED_READER_ENV) as client:
            result = query_events(client, spec, body)
            root = next((row for row in result["records"] if row.get("process_guid", "").casefold() == guid), None)
            if root is None:
                result["unavailable"] = "Source process creation and parent are unavailable in this recording."
            elif parent := root.get("parent_process_guid"):
                parent_filter = EventFilters(host=host, kind="process_create", process_guid=parent)
                related = query_events(client, spec, search_body(dataset, spec, parent_filter, 1))
                result["records"].extend(related["records"])
                result["backend_queries"].extend(related["backend_queries"])
                result["total_matches"] += related["total_matches"]
                if not related["records"]:
                    result["unavailable"] = "The root record names a parent whose creation was not captured."
        return result

    @server.tool()
    def search_network_events(filters: EventFilters | None = None, limit: PageSize = 10, offset: PageOffset = 0) -> dict:
        """Find recorded network connections, binds and DNS. A process GUID correlates with endpoint observations."""
        network = {"terms": {"kind": ["network", "network_bind", "dns"]}}
        body = search_body(dataset, spec, filters, limit, offset, extra=[network])
        with indexer_client(RECORDED_READER_ENV) as client:
            return query_events(client, spec, body)

    @server.tool()
    def aggregate_events(group_by: Group, filters: EventFilters | None = None) -> dict:
        """Count events by a supported field, returning up to 12 buckets without event payloads."""
        body = search_body(dataset, spec, filters, 0)
        body.pop("sort")
        body["aggs"] = {"values": {"terms": {"field": group_by, "size": 12}}}
        with indexer_client(RECORDED_READER_ENV) as client:
            result = query_events(client, spec, body)
        result["status"] = "ok" if result["buckets"] else "empty"
        return result

    if generic:
        @server.tool()
        def search_query(query: Annotated[str, Field(min_length=3, max_length=600)],
                         limit: PageSize = 10, offset: PageOffset = 0) -> dict:
            """Run bounded exact filters such as kind=dns AND host=workstation OR kind=network. Quote spaced values."""
            options = [search_body(dataset, spec, filters)["query"] for filters in query_filters(query.strip())]
            body = search_body(dataset, spec, None, limit, offset, extra=[{"bool": {"should": options, "minimum_should_match": 1}}])
            with indexer_client(RECORDED_READER_ENV) as client:
                return query_events(client, spec, body)

    return server


# 4. Optional lookup of collected live archive markers
ARCHIVES = "wazuh-archives-4.x-*"
ARCHIVE_FIELDS = ["timestamp", "@timestamp", "agent.id", "agent.name", "location", "full_log"]


def archived_record(hit):
    source = hit["_source"]
    row = {key: source[key] for key in ("timestamp", "@timestamp", "location") if key in source}
    if "agent" in source:
        row["agent"] = {key: source["agent"][key] for key in ("id", "name") if key in source["agent"]}
    row.update(id=f"{hit['_index']}:{hit['_id']}", provenance="live_wazuh_archive")
    match = re.search(r'"([A-Z]{3,10}) (/\S{0,500}) HTTP/\d(?:\.\d)?" ([1-5]\d{2})\b',
                      source.get("full_log", ""))
    if match:
        method, resource, status = match.groups()
        parsed = urlsplit(resource)
        row.update(http_method=method, http_path=parsed.path[:240], http_status=int(status))
        marker = parse_qs(parsed.query).get("trace", [""])[0]
        if re.fullmatch(r"[A-Za-z0-9_-]{8,64}", marker):
            row["marker"] = marker
    if row.get("location") == "/var/log/target-ssh/auth.log":
        auth = re.search(r"\b(Accepted|Failed) (publickey|password) for ([A-Za-z0-9_.-]{1,64}) from ([0-9a-fA-F:.]+) port (\d{1,5})\b",
                         source.get("full_log", ""))
        if auth:
            outcome, method, username, address, port = auth.groups()
            row.update(authentication_result="accepted" if outcome == "Accepted" else "rejected",
                       username=username, source_ip=address, source_port=int(port), protocol="ssh", authentication_method=method)
    return row


def archive_server():
    server = FastMCP("Standalone Wazuh archives")

    @server.tool()
    def get_archive_event(evidence_id: str) -> dict:
        """Retrieve an exact Wazuh archive index:document ID without returning raw log text."""
        if not re.fullmatch(ARCHIVE_EVENT, evidence_id):
            raise ValueError("Use an exact archives index:document ID.")
        index, identifier = evidence_id.split(":", 1)
        path = f"/{index}/_doc/{identifier}"
        with indexer_client(ARCHIVE_READER_ENV) as client:
            response = client.get(path, params={"_source": ",".join(ARCHIVE_FIELDS)})
        if response.status_code == 404:
            return {"records": [], "status": "empty", "total_matches": 0, "index": index}
        response.raise_for_status()
        return {"records": [archived_record(response.json())], "total_matches": 1, "status": "ok", "index": index,
                "backend_queries": [{"method": "GET", "path": path}]}

    @server.tool()
    def search_archives(start: Text, end: Text, marker: Text | None = None,
                        username: Text | None = None, source_ip: Text | None = None,
                        authentication_result: Literal["accepted", "rejected"] | None = None,
                        limit: PageSize = 5, offset: PageOffset = 0) -> dict:
        """Search a UTC interval by known marker or SSH account/source/outcome. Search after a failure for an accepted login."""
        if marker and not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", marker):
            raise ValueError("Use a known alphanumeric marker.")
        if username and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
            raise ValueError("Supply an exact account name.")
        if source_ip:
            source_ip = str(ip_address(source_ip))
        if not any((marker, username, source_ip, authentication_result)):
            raise ValueError("Supply a marker or at least one authentication filter.")
        beginning, ending = utc_timestamp(start), utc_timestamp(end)
        if not timedelta() <= ending - beginning <= timedelta(days=1):
            raise ValueError("Archive searches require an ordered UTC interval of at most one day.")
        path = f"/{ARCHIVES}/_search"
        filters = [{"range": {"@timestamp": {"gte": beginning.isoformat(), "lte": ending.isoformat()}}}]
        for text in (marker, username, source_ip):
            if text:
                filters.append({"match_phrase": {"full_log": text}})
        if username or source_ip or authentication_result:
            filters.append({"match_phrase": {"location": "/var/log/target-ssh/auth.log"}})
        if authentication_result:
            term = "Accepted" if authentication_result == "accepted" else "Failed"
            filters.append({"match_phrase": {"full_log": term}})
        body = {"_source": ARCHIVE_FIELDS, "size": limit, "from": offset, "track_total_hits": True,
                "sort": [{"@timestamp": "asc"}], "query": {"bool": {"filter": filters}}}
        with indexer_client(ARCHIVE_READER_ENV) as client:
            params = {"timeout": "5s", "allow_no_indices": "false"}
            response = client.post(path, params=params, json=body)
            if response.status_code == 404:
                return {"records": [], "status": "unavailable", "unavailable": "No live archive index is available."}
            response.raise_for_status()
        result = response.json()
        if result.get("timed_out") or result.get("_shards", {}).get("failed"):
            raise ValueError("Indexer returned incomplete archive results.")
        hits = result["hits"]
        rows = [archived_record(row) for row in hits["hits"]]
        records = [row for row in rows if (not username or row.get("username") == username)
                   and (not source_ip or row.get("source_ip") == source_ip)
                   and (not authentication_result or row.get("authentication_result") == authentication_result)]
        if marker:
            records = [{**row, "matched_marker": marker} for row in records]
        total = hits["total"]["value"]
        return {"records": records, "total_matches": total, "backend_page_count": len(rows),
                "next_offset": offset + limit if offset + limit < total and offset + limit <= 150 else None, "index": ARCHIVES,
                "backend_queries": [{"path": path, "body": body}], "status": "ok" if records else "empty"}

    return server


if __name__ == "__main__":
    (archive_server() if sys.argv[1] == "archives" else recorded_server(sys.argv[1], "generic" in sys.argv[2:])).run()
