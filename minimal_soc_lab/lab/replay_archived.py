"""Run Direct against a previously captured live input without connecting to Wazuh."""

# 1. Imports
import argparse
import asyncio
import json
from pathlib import Path
import sys
from time import monotonic

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connections import ROOT, loopback, setting
from evidence import select_live
from models.llm import call_llm, model_settings
from report import PROMPT, SCHEMA, save_run


# 2. Load one archived target and the contextual records
async def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("input", type=Path)
    cli.add_argument("--model")
    args = cli.parse_args()
    args.settings = json.loads((ROOT / "models/settings.json").read_text(encoding="utf-8"))
    args.model = args.model or setting("MODEL_NAME", args.settings["model"])
    args.ollama_url = loopback(setting("OLLAMA_BASE_URL", args.settings["ollama_url"]))
    args.source, args.allow_cloud = "archived_live", False
    archived = json.loads(args.input.read_text(encoding="utf-8"))
    initial = archived["initial"]
    args.alert_id = str(initial["alerts"][0]["id"])
    records = archived["context"] if "context" in archived else archived["evidence"]
    retrieved = {"initial": initial, "context": [row for row in records if str(row["id"]) != args.alert_id]}


    # 3. Apply the current selection and infer locally
    initial, records = select_live(initial, retrieved["context"], args.settings["context_tokens"])
    messages = [{"role": "system", "content": PROMPT},
                {"role": "user", "content": json.dumps({"source": args.source, **initial, "evidence": records})}]
    started = monotonic()
    raw, usage, finish = await call_llm(messages, model_settings(args), SCHEMA)
    return save_run("direct", args, started, raw, initial, records, retrieved=retrieved,
                    usage=usage, finish=finish, messages=messages)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
