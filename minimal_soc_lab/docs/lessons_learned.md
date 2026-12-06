# Course project lessons learned

## Final retouch findings

- The OpenAI recorded baseline exhausted 1,800 completion tokens in all three architectures. In the smaller local model, a confidence enum error occurred after three successful native calls. The retouch uses a 2,600-token budget, concise report instructions and role-specific investigative guidance. Record counts and nested calls were available even for a draft that failed validation.
- On the neutral fixtures, exact correlation was visible in ADK tool history and then reused as an exact argument. The protected records became available only after the matching query. Pagination and corrected time bounds in the recorded dataset establish query execution and refinement of scope. Adaptive case scoring separately requires a newly discovered value and the right returned record.
- A valid citation links a statement to an observed record. It cannot establish the semantics of that statement. Read authentic SSH and Nginx logs alongside alert text. One rejection establishes that attempt, and an accepted key establishes authentication for that attempt. A simulated tally is appropriate for the repeated-pattern test and retains its simulation marker.
- The GPT-5-mini retest still merged required response sections in one draft and put a string in the optional assessment object in another. Those failures are preserved. Automatic repair stays mechanical and recorded. [Final comparison](final_results.md) · [Skill sources](investigation.md#investigation-skills)

## Earlier backend baseline

- A real service rejection tests collection and detection even when it establishes no attack. The stock SSH rule inherited a disconnect message saying “too many authentication failures” after one offered key. The proxy rule grouped a 401 as a broad web error. Several agent summaries inferred brute force from these labels and nearby independent tests. Review the exact event and scenario before escalating.
- Case identifiers, timestamps and scoped lookups matter more than the appearance of a complex trace. The final recorded Multi agent narrowed an invalid time window and returned evidence from real Indexer calls. It reused seed identifiers. The one skills-on/off comparison and generic-mode run demonstrate configuration changes without establishing a model-quality difference.
- A canonical format contract needs a distinction between report shape and investigation content. Severity capitalization, a scalar where an array was expected, and a structured indicator can be normalized without changing what the model claimed. The audit preserves the original validator failures and leaves evidence judgments to the review.
- ATT&CK existence is independently checkable. An official technique ID and a valid citation do not turn a suspected credential-access behavior into proof of extraction. Simulated reputation needs independent corroboration even when its catalog match is exact.

[Final comparison and limitations](final_results.md).

## Confirmed failures before tunnel verification

| Run | Observation | Consequence |
| --- | --- | --- |
| GLM-4.7-Flash [`3313f590f8c3`](../outputs/indexed/single-3313f590f8c3/run.json) | The same `get_event(EVT-002451)` succeeded 12 times before the ADK limit. A two-request diagnostic found the actual event JSON in the next tool message. LiteLLM 1.83.7 omitted the assistant `tool_calls` and the reply's tool name and ID from the Ollama request. | Retrieval worked. The native chat history lost the link needed to interpret the tool response. |
| GPT-OSS:20b [`9dd1ebeff65a`](../outputs/indexed/single-9dd1ebeff65a/run.json) | Actual HTTP 400 with `think: "none"` in the wire request. The local GGUF subsequently failed to load with `think: "low"` in [`665e617c4a6d`](../outputs/indexed/single-665e617c4a6d/run.json), reporting a size overflow for `blk.0.ffn_down_exps.weight`. | The shared setting was invalid for GPT-OSS. After correction, the installed model still could not run. The experimental ADK warning appeared on working configurations too. |
| Qwen3:8b V1.1 | Three valid Direct drafts. Three malformed Single drafts with zero model-selected calls. Three Multi timeouts, 37 repeated nested SIEM requests each and no completed specialist. | A parent runner limit does not constrain independent native `AgentTool` child runners. A valid Direct draft gives no evidence of autonomous retrieval. |
| GLM after repair [`7dcb9ac86a74`](../outputs/indexed/single-7dcb9ac86a74/run.json) | The wire now contained matching call IDs and tool names, and replies of 660 and 1,048 bytes held evidence. GLM requested a page of 50, reduced it to 25 after a validation error, and later paginated 104 matches at offset 25. It finished with prose that asserted C2 and exfiltration without support. | Association repair enabled progress in this trial. It did not ensure evidence-grounded conclusions or the report contract. |
| Qwen3-Coder [`53ca8c738e3b`](../outputs/indexed/single-53ca8c738e3b/run.json) and [`fadaec4f55ef`](../outputs/indexed/single-fadaec4f55ef/run.json) | With the full schema in the prompt, it returned the schema itself. With field names in prose it produced a populated report and used the retrieved `whoami.exe` creation and network evidence. It emitted `answer` in place of `text`. | The field-only instruction and a deterministic repair for the field alias preserve the answer and make this failure visible. No extra inference is needed. |
| Qwen3-Coder Direct [`6e920af1d905`](../outputs/indexed/direct-6e920af1d905/run.json) | The response ended inside an answer string with exactly 1,800 completion tokens. Ollama reported `stop`. Shorter report instructions let a later run finish inside the same budget. | Use provider usage and the actual text together when diagnosing truncation. |
| Live authentication [`e78bf228bcb0`](../outputs/live/direct-e78bf228bcb0/run.json) | LiteLLM implicitly loaded the parent project's `.env` from the shared virtual environment before the standalone evidence client initialized. The independent MCP probe authenticated with the standalone settings. | Disabling implicit dotenv loading in LiteLLM restored the standalone credential selection. A verified bearer check and the live reruns use the existing credentials. |

The full redacted provider failure and request metadata are in [course-provider-diagnostics.json](../outputs/runtime/course-provider-diagnostics.json). The corrected GLM wire sequence is in [course-glm-screen-wire.json](../outputs/runtime/course-glm-screen-wire.json). These diagnostics retain request metadata and evidence IDs without hidden model reasoning. The original Qwen3:8b matrix, outputs and failures remain in the [V1.1 report](v1.1_results.md#recorded-investigation-benchmark). Ollama's native chat format associates tool responses with the calls, and GPT-OSS accepts named thinking levels. [Ollama tool calling](https://docs.ollama.com/capabilities/tool-calling) · [Ollama thinking](https://docs.ollama.com/capabilities/thinking).

## Windows model configuration before tunnel verification

The runs used ADK 1.27.1, LiteLLM 1.83.7, MCP 1.30.0, Google Gen AI 1.75, HTTPX 0.28.1 and Ollama 0.40.13. Local selection used `ollama list` and `ollama show`. Context was 8,192 with at most 1,800 generated tokens per request. Qwen3-Coder and GLM completed their screening requests with `STOP`. In those screenings, final reported prompt sizes were 4,226 and 4,098 tokens, respectively. The short final request does not establish the size of the entire native history after provider truncation.

| Installed tag | Download size shown locally | Native capabilities |
| --- | --- | --- |
| `glm-4.7-flash:latest` | 19 GB | 202,752 context, native `glm-4.7` renderer/parser, tools and boolean thinking. |
| `gpt-oss:20b` | 13 GB | The installed model metadata load failed. The API correctly accepted `low` far enough to report the model load error. |
| `qwen3-coder:latest` | 18 GB | 262,144 context, native `qwen3-coder` renderer/parser and tools. No thinking parameter sent. |
| `qwen3:8b` | 5.2 GB | 40,960 context with the local Go chat template, tools and boolean thinking. Historical baseline. |
| `gemma4:e4b` | 9.6 GB | 131,072 context, native tools and boolean thinking. Inspected locally. |

The requested Qwen3.8 and Gemma4 31B and 12B tags were absent from the Windows inventory. They are present on the Ubuntu server. The final course matrix uses the SSH tunnel verification recorded in the [final demo](final_demo.md). No model downloads or paid inference were used.

On remote Ollama 0.33.3, GLM still stopped on duplicate queries, GPT-OSS still failed model inspection for the same tensor, and Qwen3.8 returned a chat error after successful tool reads. Gemma4:31B ran the course demonstrations with the whole reported allocation in VRAM. Its live agents initially let exercise provenance override behavior classification. The follow-up showed the corrected classification alongside two independently recoverable shape failures and unchanged retrieval behavior. The saved runs distinguish the initial matrix from those follow-up checks. [Remote results](final_demo.md#final-run-matrix).

## Evaluation and limits

- Schema validity measures the output shape. Citation validity measures whether the cited IDs appeared in the run and whether evidence-bearing sections cited a record. Manual review checks whether the cited fields actually support the claim.
- The keyword evaluator can miss equivalent phrasing. A matching keyword can also appear in a sentence that contradicts the expected answer. Keep manual judgments alongside automated scores.
- A query that uses a new returned ID demonstrates a dependency. A page obtained with a returned offset demonstrates pagination. Repeated use of the seed GUID across several independent calls demonstrates correlation with the seed. Parallel calls in the same model turn cannot use one another's results.
- Direct uses bounded Python evidence selection, which can provide broader corroboration in one inference. Single chooses when to retrieve. Multi adds a supervisor and specialists who may use different tools. Compare the resulting evidence and claims for each architecture.
- The safeguard skips identical loop traffic and makes the decision visible in the trace. One identical retry is permitted after an error. Filter edits and pagination are independent calls. A specialist has an independent five-request budget and a 75-second window. The reporting specialist has three requests. A timed-out or budget-limited specialist reports its incomplete outcome and observed IDs.
- A raw draft can contain malformed control characters, omit fields, or consist entirely of prose. A narrowly scoped format repair can preserve recoverable text. Missing evidence and unsupported claims still require human review.

Future controlled comparisons could hold the evidence fixed to measure reasoning independently of search quality, vary the model and prompt while holding tool history constant, and compare latency, evidence support and refinement across repeated runs. The course runs do not estimate comparative reliability across the available models.
