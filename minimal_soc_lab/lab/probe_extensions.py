"""Check live read-only query and offline knowledge MCP contracts."""

# 1. MCP sessions and focused cases
import asyncio
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from uuid import uuid4

from mcp import ClientSession
from mcp.client.stdio import stdio_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ROOT, knowledge_stdio, stdio, unpack


async def checks(config, operations):
    rows = []
    async with asyncio.timeout(35), stdio_client(config) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            for name, arguments, expected in operations:
                result = await session.call_tool(name, arguments)
                body = None if result.isError else unpack(result.model_dump(mode="json", exclude_none=True))
                observed = body.get("status", "ok") if body is not None else "error"
                rows.append({"tool": name, "arguments": arguments, "expected": expected, "observed": observed,
                             "result": body, "passed": expected == observed})
    return rows


# 2. Query each independent MCP source
async def main():
    generic = SimpleNamespace(source="indexed", dataset="case_001", search_mode="generic")
    example = SimpleNamespace(source="indexed", dataset="case_example", search_mode="structured")
    cases = [(stdio(generic), [
        ("search_query", {"query": "kind=dns OR kind=network", "limit": 2, "offset": 1}, "ok"),
        ("search_query", {"query": "host=missing.example.invalid"}, "empty"),
        ("search_query", {"query": "index=wazuh-alerts-*"}, "error"),
        ("search_query", {"query": "kind=dns", "limit": 26}, "error"),
    ]), (stdio(example), [("get_event", {"evidence_id": "EVT-000001"}, "ok")]),
    (knowledge_stdio("mitre"), [
        ("get_technique", {"technique_id": "T1003.001"}, "ok"),
        ("get_technique", {"technique_id": "T9999"}, "unknown"),
        ("get_technique", {"technique_id": "invalid"}, "error"),
        ("search_techniques", {"query": "LSASS", "limit": 2}, "ok"),
        ("search_techniques", {"query": "no_such_training_term"}, "empty"),
        ("search_techniques", {"query": "LSASS", "limit": 11}, "error"),
    ]), (knowledge_stdio("threat_intel"), [
        ("lookup_indicator", {"indicator_type": "ip", "value": "192.0.2.37"}, "match"),
        ("lookup_indicator", {"indicator_type": "ip", "value": "192.0.2.99"}, "unknown"),
        ("lookup_indicator", {"indicator_type": "ip", "value": "invalid"}, "error"),
    ])]
    rows = []
    for config, operations in cases:
        rows.extend(await checks(config, operations))
    output = ROOT / "outputs/runtime" / f"extensions-{uuid4().hex[:12]}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    print(output)
    return int(not all(row["passed"] for row in rows))


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
