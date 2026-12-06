"""One Ollama-backed ADK analyst with a visible source-specific MCP toolset."""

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
from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams, StreamableHTTPConnectionParams
from google.adk.tools.mcp_tool.mcp_toolset import McpToolset
from google.genai import types

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import archive_stdio, discover_search_schema, evidence_session, initial_alert, kev_stdio, knowledge_stdio, options, source_scope, stdio
from evidence import ingestion_marker, manual_ingestion, model_input
from investigation_trace import describe_error, InvestigationLimit, InvestigationTrace
from models.llm import model_settings, public_model_settings
from prompts import guidance
from report import format_adk_report, investigation_notes, investigation_report, save_run, start_run


async def main():
    # 2. Configure the local model
    args = options()
    started = monotonic()
    initial, raw, trace, toolsets = None, "", InvestigationTrace(args, "single"), []
    usage, finish, stopped = None, None, None
    start_run(args, trace)
    try:
        settings = model_settings(args)
        trace.model_config = public_model_settings(settings)
        model = LiteLlm(**settings)


        # 3. Load the alert and expose this source's read-only MCP tools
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
        tools = McpToolset(connection_params=connection, errlog=sys.__stderr__,
                           tool_filter=sorted(set(scope["siem"] + scope["endpoint"] + scope["network"])))
        toolsets.append(tools)
        if args.archives or (args.prompt_version == "5" and args.source == "live" and not args.archive_event):
            toolsets.append(McpToolset(connection_params=StdioConnectionParams(server_params=archive_stdio()),
                                       tool_filter=["search_archives"], errlog=sys.__stderr__))
        if args.kev_catalog:
            toolsets.append(McpToolset(connection_params=StdioConnectionParams(server_params=kev_stdio(args.kev_catalog)),
                                       tool_filter=["lookup_kev"], errlog=sys.__stderr__))
        if args.prompt_version != "baseline":
            for service, names in (("mitre", ["get_technique", "search_techniques"]), ("threat_intel", ["lookup_indicator"])):
                toolsets.append(McpToolset(connection_params=StdioConnectionParams(server_params=knowledge_stdio(service)),
                                           tool_filter=names, errlog=sys.__stderr__))


        # 4. Define the analyst and run a native ADK session
        prompt, _ = investigation_report(args)
        if args.prompt_version == "5":
            prompt = investigation_notes(prompt)
        if notes := guidance(args, trace, "analyst"):
            prompt += "\n\n" + notes
        analyst = Agent(name="analyst", model=model, tools=toolsets, **trace.model_hooks("analyst", 12),
                        **trace.callbacks("analyst"),
                        instruction="Identify which evidence could confirm or disprove a significant hypothesis. Use targeted tools "
                        "when that evidence is available, including successful access and related activity when relevant. "
                        "Use returned identifiers to refine searches. Report empty, unperformed and unavailable searches distinctly. "
                        "For live alert IDs, request compact=false when you need stable citations.\n" + prompt)
        message = types.Content(role="user", parts=[types.Part(text=json.dumps(model_input(args, initial)))])
        print("[Agent] analyst", file=sys.stderr)
        async with InMemoryRunner(agent=analyst, app_name="minimal_soc") as runner:
            session = await runner.session_service.create_session(app_name="minimal_soc", user_id="analyst")
            try:
                async with asyncio.timeout(180), aclosing(runner.run_async(
                    user_id="analyst", session_id=session.id, new_message=message,
                    run_config=RunConfig(max_llm_calls=12),
                )) as events:
                    async for event in events:
                        if event.error_code:
                            raise RuntimeError(event.error_message or event.error_code)
                        if event.author == analyst.name and event.is_final_response() and event.content:
                            raw = "".join(part.text or "" for part in event.content.parts or [] if not part.thought)
                            usage = event.usage_metadata.model_dump(exclude_none=True) if event.usage_metadata else None
                            reason = getattr(event, "finish_reason", None)
                            finish = str(reason) if reason else None
            except (InvestigationLimit, LlmCallsLimitExceededError, TimeoutError) as error:
                if args.prompt_version != "5":
                    raise
                stopped = describe_error(error)


        # 5. Export the observed result
        if args.prompt_version == "5":
            formatted, finish, attempts = await format_adk_report(args, settings, trace, initial, raw, stopped)
            return save_run("single", args, started, formatted, initial, trace=trace, usage=usage, finish=finish,
                            investigation=raw, format_attempts=attempts, investigation_stop=stopped)
        return save_run("single", args, started, raw, initial, trace=trace, usage=usage, finish=finish)
    except Exception as error:
        return save_run("single", args, started, raw, initial, trace=trace,
                        error=describe_error(error))
    finally:
        for tools in toolsets:
            await tools.close()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
