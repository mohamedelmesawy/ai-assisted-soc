"""Direct experiment. Python collects evidence and Ollama receives one tool-free request."""

# 1. Imports
import asyncio
import json
from pathlib import Path
import sys
from time import monotonic

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import collect_evidence, evidence_session, initial_alert, options
from evidence import model_input, select_live
from investigation_trace import describe_error, empty_searches, InvestigationTrace, trace_entry
from models.llm import call_llm, model_settings, public_model_settings
from prompts import guidance
from report import constrain_native_citations, investigation_report, save_run, start_run


async def main():
    # 2. Model settings and evidence retrieval
    args = options()
    started = monotonic()
    initial, records, trace = None, [], InvestigationTrace(args, "direct")
    retrieved = None
    start_run(args, trace)
    try:
        if args.archives or args.kev_catalog:
            raise ValueError("Archive and KEV tools are optional ADK toolsets.")
        settings = model_settings(args)
        trace.model_config = public_model_settings(settings)


        # 3. Retrieve the target and select evidence
        async with asyncio.timeout(32), evidence_session(args, trace=trace) as session:
            initial = await initial_alert(session, args, trace)
            print(f"[Initial Alert] {initial['alerts'][0]['id']}", file=sys.stderr)
            records = await collect_evidence(session, args, initial, trace)
        retrieved = {"initial": initial, "context": records}
        if args.source == "live" and not args.archive_event:
            initial, records = select_live(initial, records, args.settings["context_tokens"])
        if args.dataset:
            # Reserve one record per observed kind before filling the remaining budget.
            first_by_kind = {}
            for row in records:
                first_by_kind.setdefault(row["kind"], row)
            priority = {row["id"]: row for row in first_by_kind.values()}
            priority.update({row["id"]: row for row in records})
            records, budget = [], max(0, min(10_000, (args.settings["context_tokens"] - 3200) * 2))
            for row in priority.values():
                size = len(json.dumps(row).encode("utf-8"))
                if len(records) < 12 and size <= budget:
                    records.append(row)
                    budget -= size


        # 4. One tool-free inference
        prompt, schema = investigation_report(args)
        searches = empty_searches(trace)
        constrain_native_citations(schema, [*initial["alerts"], *records], searches)
        if notes := guidance(args, trace, "direct"):
            prompt += "\n\n" + notes
        messages = [
            {"role": "system", "content": prompt},
            {"role": "user", "content": json.dumps({**model_input(args, initial, records),
                                                     **({"empty_searches": searches} if searches else {})})},
        ]
        trace_entry(trace, "model_call_started", agent="direct", response_format="json_schema")
        raw, usage, finish = await call_llm(messages, settings, schema)
        trace_entry(trace, "model_call_finished", agent="direct", usage=usage)


        # 5. Export the draft
        return save_run("direct", args, started, raw, retrieved["initial"], records, trace=trace,
                        retrieved=retrieved, usage=usage, finish=finish, messages=messages)
    except Exception as error:
        return save_run("direct", args, started, initial=initial, records=records, trace=trace,
                        retrieved=retrieved, error=describe_error(error))


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
