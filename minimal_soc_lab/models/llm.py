"""LiteLLM settings and the direct completion call."""

# 1. Imports
import json
import os
from urllib.parse import urlsplit


# 2. Preserve native Ollama tool history on LiteLLM 1.83.7
def install_ollama_history_fix():
    from litellm.llms.ollama.chat.transformation import OllamaChatConfig

    original = OllamaChatConfig.transform_request
    if getattr(original, "soc_history_fix", False):
        return

    def transform(self, model, messages, optional_params, litellm_params, headers):
        native, names = [], {}
        for message in messages:
            row = message if isinstance(message, dict) else message.model_dump(exclude_none=True)
            additions = {}
            if row.get("role") == "assistant" and row.get("tool_calls"):
                calls = []
                for item in row["tool_calls"]:
                    call = item if isinstance(item, dict) else item.model_dump(exclude_none=True)
                    if call.get("type") != "function":
                        continue
                    function = call["function"]
                    args = function["arguments"]
                    ident = call.get("id")
                    name = function["name"]
                    if ident:
                        names[ident] = name
                    calls.append({"function": {"name": name, "arguments": json.loads(args) if isinstance(args, str) else args},
                                  **({"id": ident} if ident else {})})
                additions["tool_calls"] = calls
            if row.get("role") == "tool":
                ident = row.get("tool_call_id")
                name = row.get("name") or names.get(ident)
                if name:
                    additions["tool_name"] = name
                if ident:
                    additions["tool_call_id"] = ident
            native.append(additions)
        body = original(self, model, messages, optional_params, litellm_params, headers)
        for message, additions in zip(body["messages"], native, strict=True):
            message.update(additions)
        return body

    transform.soc_history_fix = True
    OllamaChatConfig.transform_request = transform


# 3. Provider settings
def model_settings(args):
    # Standalone service settings come from connections.py, independent of the venv location.
    os.environ["LITELLM_MODE"] = "PRODUCTION"
    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
    os.environ["OTEL_SDK_DISABLED"] = "true"
    os.environ["LITELLM_TELEMETRY"] = "False"
    model = args.model
    config = {"temperature": args.settings["temperature"], "max_tokens": args.settings["output_tokens"],
              "timeout": 90, "num_retries": 0}
    if "/" not in model or model.startswith("ollama_chat/"):
        local_tag = model.removeprefix("ollama_chat/")
        if "cloud" in local_tag.casefold().split(":")[-1]:
            raise ValueError("Use an installed non-cloud Ollama tag.")
        install_ollama_history_fix()
        family = local_tag.split(":", 1)[0]
        reasoning = args.settings.get("ollama_reasoning", {}).get(family)
        return {**config, "model": "ollama_chat/" + local_tag, "api_base": args.ollama_url,
                "num_ctx": args.settings["context_tokens"],
                **({"reasoning_effort": reasoning} if reasoning is not None else {})}
    if not args.allow_cloud:
        raise ValueError("External inference requires an explicit provider/model and --allow-cloud.")
    source = getattr(args, "source", None)
    if source in {"live", "archived_live"} or (source == "indexed" and not getattr(args, "public_dataset", False)):
        raise ValueError("External inference is limited to approved synthetic fixtures and public recordings.")
    provider, _, name = model.partition("/")
    endpoint = args.settings.get("openai_compatible", {}).get(provider)
    if endpoint:
        if source != "local":
            raise ValueError("This endpoint is enabled for synthetic local fixtures only.")
        key = os.environ.get(endpoint["api_key_env"])
        base = os.environ.get(endpoint["api_base_env"], "").rstrip("/")
        address = urlsplit(base)
        if not key or not base:
            raise ValueError(f"{provider} needs both configured endpoint environment variables.")
        if (address.scheme != "https" or not address.hostname or address.username or address.password
                or address.query or address.fragment):
            raise ValueError("The compatible API requires an HTTPS base URL without embedded credentials.")
        return {**config, "model": "openai/" + name, "api_key": key, "api_base": base}
    if model.startswith("openai/gpt-5"):
        config.pop("temperature")
        if model.split("/", 1)[1].startswith("gpt-5-mini"):
            config["reasoning_effort"] = "minimal"
    return {**config, "model": model}


def public_model_settings(settings):
    return {key: value for key, value in settings.items() if key != "api_key"}


# 4. Tool-free completion
async def call_llm(messages, settings, schema):
    from litellm import acompletion

    response = await acompletion(messages=messages, **settings, response_format={
        "type": "json_schema", "json_schema": {"name": "soc_document", "schema": schema},
    })
    usage = response.usage.model_dump(exclude_none=True) if response.usage else {}
    return response.choices[0].message.content or "", usage, response.choices[0].finish_reason


# 5. Account for observable model calls once each
def usage_summary(model, trace, direct_usage=None, settings=None):
    calls = [row.get("usage") for row in trace if row["type"] == "model_call_finished"]
    attempted = sum(row["type"] == "model_call_started" for row in trace)
    if direct_usage is not None:
        calls, attempted = [direct_usage], 1
    complete = [row for row in calls if row and ("prompt_token_count" in row or "prompt_tokens" in row)
                and ("candidates_token_count" in row or "completion_tokens" in row)]
    inputs, outputs = 0, 0
    for row in complete:
        prompt = int(row.get("prompt_token_count", row.get("prompt_tokens", 0)))
        completion = int(row.get("candidates_token_count", row.get("completion_tokens", 0)))
        total = int(row.get("total_token_count", row.get("total_tokens", 0)) or 0)
        inputs += prompt
        outputs += max(completion, total - prompt)
    # Standard text pricing from the dated model references in the retouch results. Ignore cache discounts.
    rates = {"openai/gpt-5.2": (1.75, 14.0), "openai/gpt-5-mini": (0.25, 2.0)}
    cost = rates.get(model)
    provider, _, name = model.partition("/")
    compatible = (settings or {}).get("openai_compatible", {}).get(provider, {})
    egp = compatible.get("egp_per_million", {}).get(name)
    return {"attempted_calls": attempted, "observed_usage_calls": len(complete),
            "status": "unavailable" if not complete else "complete" if attempted == len(complete) else "partial",
            "input_tokens": inputs if complete else None, "output_tokens": outputs if complete else None,
            "total_tokens": inputs + outputs if complete else None,
            "estimated_usd": round((cost[0] * inputs + cost[1] * outputs) / 1_000_000, 6) if cost and complete else None,
            "estimated_egp": round((egp[0] * inputs + egp[1] * outputs) / 1_000_000, 6) if egp and complete else None}
