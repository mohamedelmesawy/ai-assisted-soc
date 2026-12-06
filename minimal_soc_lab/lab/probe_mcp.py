"""Test every configured MCP tool for one source without running a model."""

# 1. Imports
import argparse
import asyncio
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ROOT, SERVERS, call, evidence_session, wazuh_url


# 2. Probe inputs and short output samples
def example_arguments(name, agent_id):
    return {
        "get_wazuh_alerts": {"limit": 3, "compact": False},
        "search_security_events": {"query": "SOC-LAB-AUTH-PIPELINE", "time_range": "24h", "limit": 3,
                                   "compact": False},
        "get_wazuh_agents": {"limit": 20},
        "check_agent_health": {"agent_id": agent_id},
        "get_agent_processes": {"agent_id": agent_id, "limit": 3},
    }.get(name, {})


def summarize(name, payload):
    data = payload.get("data", {})
    rows = payload.get("records", data.get("affected_items", []))
    result = {"count": len(rows), "sample_record_ids": [str(row["id"]) for row in rows[:3] if "id" in row]}
    if name == "get_wazuh_agents":
        result = {"count": len(rows), "active": sum(row.get("status") == "active" for row in rows)}
    if name == "check_agent_health":
        result = {key: data.get(key) for key in ("status", "health")}
    return {**result, "unavailable": bool(payload.get("unavailable"))}


# 3. Discover and call each configured tool independently
async def probe(args):
    config = SERVERS[args.source]
    names = dict.fromkeys(name for role in ("siem", "endpoint", "network") for name in config[role])
    results = {name: {"status": "unavailable"} for name in names}
    advertised, reason, agent_id = {}, None, args.agent_id
    try:
        if args.source == "live":
            args.mcp_url = wazuh_url()
        async with asyncio.timeout(60), evidence_session(args) as session:
            discovered = await session.list_tools()
            advertised = {tool.name: {"description": tool.description, "schema": tool.inputSchema}
                          for tool in discovered.tools if tool.name in names}
            for name in names:
                if name not in advertised:
                    results[name] = {"status": "unavailable", "reason": "Tool is absent from MCP tools/list."}
                    continue
                arguments = example_arguments(name, agent_id)
                if name.startswith(("check_agent_", "get_agent_")) and not agent_id:
                    results[name] = {"status": "unavailable", "reason": "Pass --agent-id for a registered endpoint."}
                    continue
                try:
                    payload = await call(session, name, arguments)
                    sample = summarize(name, payload)
                    status = "no_matching_evidence" if sample["unavailable"] else "ok"
                    results[name] = {"status": status, "arguments": sorted(arguments), "sample": sample}
                    if name == "get_wazuh_agents" and not agent_id:
                        agent_id = next((row["id"] for row in payload["data"]["affected_items"]
                                         if row.get("name") == "linux-endpoint" and row.get("id")), None)
                except (ValueError, KeyError, TypeError) as error:
                    results[name] = {"status": "failed", "failure_type": type(error).__name__, "arguments": sorted(arguments)}
    except Exception as error:
        reason = str(error) if isinstance(error, ValueError) else type(error).__name__
    return {"source": args.source, "connection_failure": reason, "tools": advertised, "results": results}


# 4. CLI and evidence-safe probe artifacts
def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", choices=SERVERS, default="local")
    cli.add_argument("--case", default="authentication")
    cli.add_argument("--alert-id")
    cli.add_argument("--agent-id")
    args = cli.parse_args()
    if args.source == "indexed" and not args.alert_id:
        cli.error("--alert-id is required in indexed mode.")
    result = asyncio.run(probe(SimpleNamespace(**vars(args))))
    output = ROOT / "outputs" / args.source / f"mcp-probe-{uuid4().hex[:12]}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for name, summary in result["results"].items():
        print(name, summary["status"])
    if result["connection_failure"]:
        print(result["connection_failure"])
    print(output)
    return int(any(row["status"] not in {"ok", "no_matching_evidence"} for row in result["results"].values()))


if __name__ == "__main__":
    sys.exit(main())
