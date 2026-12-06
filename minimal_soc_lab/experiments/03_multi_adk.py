"""A native ADK supervisor and four explicit defensive specialists."""

# 1. Imports
import asyncio
from contextlib import aclosing
import json
import os
from pathlib import Path
import sys
from time import monotonic

os.environ["LITELLM_MODE"] = "PRODUCTION"
os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["LITELLM_TELEMETRY"] = "False"
from google.adk.agents import Agent
from google.adk.agents.invocation_context import LlmCallsLimitExceededError
from google.adk.agents.run_config import RunConfig
from google.adk.models.lite_llm import LiteLlm
from google.adk.runners import InMemoryRunner
from google.adk.tools.agent_tool import AgentTool
from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams, StreamableHTTPConnectionParams
from google.adk.tools.mcp_tool.mcp_toolset import McpToolset
from google.genai import types

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import archive_stdio, discover_search_schema, evidence_session, initial_alert, kev_stdio, knowledge_stdio, options, source_scope, stdio
from evidence import ingestion_marker, manual_ingestion, model_input
from investigation_trace import describe_error, DELEGATION, InvestigationLimit, InvestigationTrace, trace_entry
from models.llm import model_settings, public_model_settings
from prompts import guidance
from report import format_adk_report, investigation_notes, investigation_report, save_run, start_run


# 2. Bound the existing native AgentTool
class BoundedSpecialist(AgentTool):
    def __init__(self, agent, trace):
        super().__init__(agent)
        self.trace = trace

    async def run_async(self, *, args, tool_context):
        start = len(self.trace)
        delegation_id = getattr(tool_context, "function_call_id", None)
        token = DELEGATION.set(delegation_id)
        try:
            async with asyncio.timeout(75):
                return await super().run_async(args=args, tool_context=tool_context)
        except (InvestigationLimit, LlmCallsLimitExceededError, TimeoutError, ValueError) as error:
            if isinstance(error, ValueError):
                if not (str(error).startswith("Tool ") and " not found." in str(error) and "Available tools:" in str(error)):
                    raise
                # The existing specialist_result callback records this reason.
            if isinstance(error, TimeoutError):
                trace_entry(self.trace, "execution_budget", agent=self.name, parent_agent="supervisor",
                            reason="specialist_timeout", limit_seconds=75)
            observed = {str(row["id"]): row for event in self.trace[start:] if event.get("agent") == self.name
                        and event.get("delegation_id") == delegation_id and event["type"] == "mcp_result"
                        for row in self.trace.observations.get(event["call_id"], []) if "id" in row}
            fields = ("id", "timestamp", "host", "kind", "username", "source_ip", "destination_ip", "domain",
                      "process_id", "process_guid", "parent_process_guid", "authentication_result")
            partial = [{field: row[field] for field in fields if field in row} for row in list(observed.values())[:6]]
            return {"status": "incomplete", "reason": str(error) or "Specialist time budget expired.",
                    "evidence_ids": sorted(observed), "partial_evidence": partial}
        finally:
            DELEGATION.reset(token)


async def main():
    # 3. Configure the local model
    args = options()
    started = monotonic()
    initial, raw, trace, toolsets = None, "", InvestigationTrace(args, "multi"), []
    usage, finish, stopped = None, None, None
    start_run(args, trace)
    try:
        settings = model_settings(args)
        trace.model_config = public_model_settings(settings)
        model = LiteLlm(**settings)


        # 4. Read the initial alert and configure the selected transport
        async with asyncio.timeout(32), evidence_session(args, trace=trace) as session:
            headers = getattr(session, "lab_auth_headers", None)
            initial = await initial_alert(session, args, trace)
            if args.prompt_version == "5":
                await discover_search_schema(session, args, initial, trace)
        print(f"[Initial Alert] {initial['alerts'][0]['id']}", file=sys.stderr)
        if args.source == "live":
            trace.live_scope = "ingestion" if manual_ingestion(initial["alerts"][0]) else "service"
            if trace.live_scope == "ingestion":
                trace.live_marker = ingestion_marker(initial["alerts"][0])
        scope = source_scope(args)
        connection = (StreamableHTTPConnectionParams(url=args.mcp_url, headers=headers, timeout=15)
                      if headers is not None else StdioConnectionParams(server_params=stdio(args), timeout=15))
        siem_tools = McpToolset(connection_params=connection, tool_filter=scope["siem"], errlog=sys.__stderr__)
        endpoint_names = list(scope["endpoint"])
        if args.source == "live" and "search_security_events" in scope["siem"]:
            endpoint_names = list(dict.fromkeys(endpoint_names + ["search_security_events"]))
        endpoint_tools = McpToolset(connection_params=connection, tool_filter=endpoint_names, errlog=sys.__stderr__)
        network_tools = McpToolset(connection_params=connection, tool_filter=scope["network"], errlog=sys.__stderr__)
        toolsets = [siem_tools, endpoint_tools, network_tools]
        siem_toolsets = [siem_tools]
        endpoint_toolsets = [endpoint_tools]
        siem_names = list(scope["siem"])
        if args.archives or (args.prompt_version == "5" and args.source == "live" and not args.archive_event):
            archives = McpToolset(connection_params=StdioConnectionParams(server_params=archive_stdio()),
                                  tool_filter=["search_archives"], errlog=sys.__stderr__)
            siem_toolsets.append(archives)
            siem_names.append("search_archives")
            if args.source == "live":
                endpoint_archives = McpToolset(connection_params=StdioConnectionParams(server_params=archive_stdio()),
                                               tool_filter=["search_archives"], errlog=sys.__stderr__)
                endpoint_toolsets.append(endpoint_archives)
                toolsets.append(endpoint_archives)
                endpoint_names.append("search_archives")
            toolsets.append(archives)


        # 5. Define specialists and the supervisor
        def tool_rules(names):
            return ("\nAllowed tools for this source: " + (", ".join(names) or "none")
                    + ". Call only tools actually exposed to you. If a needed tool is unavailable, "
                    "return the gap to the supervisor; do not guess tool names.\n")

        notes = (" Refine filters with newly retrieved values. Search for observations that could disprove a hypothesis. "
                 "For each objective state which search was executed and whether it returned corroboration, an empty result, "
                 "an error or unavailable coverage. Check successful access or subsequent behavior when the assignment warrants it. "
                 "Use compact=false for live alert IDs. Return exact record IDs, verified empty search_refs and unresolved gaps. "
                 + json.dumps(model_input(args, initial)))
        siem = Agent(name="siem", model=model, description="Investigate SIEM alerts and related events.",
                     instruction="Correlate alert and recorded events. " + guidance(args, trace, "siem") + notes + tool_rules(siem_names), tools=siem_toolsets,
                     **trace.model_hooks("siem", 15, "supervisor"),
                     **trace.callbacks("siem", parent="supervisor"))
        endpoint = Agent(name="endpoint", model=model, description="Investigate endpoint activity.",
                         instruction=("Investigate endpoint activity using available evidence. "
                                      + guidance(args, trace, "endpoint") + notes
                                      + tool_rules(endpoint_names)),
                         tools=endpoint_toolsets, **trace.model_hooks("endpoint", 5, "supervisor"),
                         **trace.callbacks("endpoint", parent="supervisor"))
        network = Agent(name="network", model=model, description="Investigate network and indicator evidence.",
                        instruction="Check recorded DNS and connections or identify missing telemetry. " + guidance(args, trace, "network") + notes + tool_rules(scope["network"]),
                        tools=[network_tools], **trace.model_hooks("network", 15, "supervisor"),
                        **trace.callbacks("network", parent="supervisor"))
        reporting = Agent(name="reporting", model=model, description="Review claims and response recommendations.",
                          instruction="Review the supplied findings and note unsupported conclusions. " + guidance(args, trace, "reporting") + notes + tool_rules([]),
                          **trace.model_hooks("reporting", 5, "supervisor"))
        specialists = [BoundedSpecialist(agent, trace) for agent in (siem, endpoint, network, reporting)]
        reference_tools = []
        reference_names = []
        if args.prompt_version != "baseline":
            for service, names in (("mitre", ["get_technique", "search_techniques"]), ("threat_intel", ["lookup_indicator"])):
                reference_names.extend(names)
                reference_tools.append(McpToolset(connection_params=StdioConnectionParams(server_params=knowledge_stdio(service)),
                                                 tool_filter=names, errlog=sys.__stderr__))
        if args.kev_catalog:
            kev = McpToolset(connection_params=StdioConnectionParams(server_params=kev_stdio(args.kev_catalog)),
                             tool_filter=["lookup_kev"], errlog=sys.__stderr__)
            reference_tools.append(kev)
            reference_names.append("lookup_kev")
        if reference_tools:
            toolsets.extend(reference_tools)
            intelligence = Agent(name="threat_intelligence", model=model,
                                 description="Check ATT&CK, local simulated reputation or configured public CVE context.",
                                 instruction="Return reference provenance and limits. " + guidance(args, trace, "threat_intelligence") + tool_rules(reference_names),
                                 tools=reference_tools,
                                 **trace.model_hooks("threat_intelligence", 15, "supervisor"),
                                 **trace.callbacks("threat_intelligence", parent="supervisor"))
            specialists.append(BoundedSpecialist(intelligence, trace))
        coordination = (
            "For each consequential gap, ask an appropriate specialist a specific question and supply the known scope. "
            "Check what they actually searched, which evidence they returned, and whether it answers your question. "
            "A count of failed logins never answers whether a successful login followed. If an accessible search could "
            "resolve an omitted or contradictory answer, request a focused follow-up using the new values or changed scope. "
            "Reuse completed specialist findings. A changed scope should address a different gap. "
            "Report inaccessible evidence distinctly from empty results. Delegate only when useful. "
            "If a specialist reports an unavailable tool, use its partial findings and delegate the remaining gap "
            "to a specialist with the required capability, or explicitly report it as unresolved."
        )
        prompt, _ = investigation_report(args)
        if args.prompt_version == "5":
            prompt = investigation_notes(prompt)
        supervisor = Agent(
            name="supervisor", model=model,
            tools=specialists,
            **trace.model_hooks("supervisor", 20),
            **trace.callbacks("supervisor", delegates=True),
            instruction=prompt + "\n\n" + coordination + "\n" + guidance(args, trace, "supervisor"),
        )


        # 6. Run a native ADK session and display parent events
        task = json.dumps(model_input(args, initial))
        message = types.Content(role="user", parts=[types.Part(text=task)])
        print("[Agent] supervisor", file=sys.stderr)
        async with InMemoryRunner(agent=supervisor, app_name="minimal_soc") as runner:
            session = await runner.session_service.create_session(app_name="minimal_soc", user_id="analyst")
            try:
                async with asyncio.timeout(180), aclosing(runner.run_async(
                    user_id="analyst", session_id=session.id, new_message=message,
                    run_config=RunConfig(max_llm_calls=12),
                )) as events:
                    async for event in events:
                        if event.error_code:
                            raise RuntimeError(event.error_message or event.error_code)
                        if event.author == supervisor.name and event.is_final_response() and event.content:
                            raw = "".join(part.text or "" for part in event.content.parts or [] if not part.thought)
                            usage = event.usage_metadata.model_dump(exclude_none=True) if event.usage_metadata else None
                            reason = getattr(event, "finish_reason", None)
                            finish = str(reason) if reason else None
            except (InvestigationLimit, LlmCallsLimitExceededError, TimeoutError) as error:
                if args.prompt_version != "5":
                    raise
                stopped = describe_error(error)


        # 7. Export the draft and visible activity
        if args.prompt_version == "5":
            formatted, finish, attempts = await format_adk_report(args, settings, trace, initial, raw, stopped)
            return save_run("multi", args, started, formatted, initial, trace=trace, usage=usage, finish=finish,
                            investigation=raw, format_attempts=attempts, investigation_stop=stopped)
        return save_run("multi", args, started, raw, initial, trace=trace, usage=usage, finish=finish)
    except Exception as error:
        return save_run("multi", args, started, raw, initial, trace=trace,
                        error=describe_error(error))
    finally:
        for tools in toolsets:
            await tools.close()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
