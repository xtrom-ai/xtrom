# Data protection on the way to the model

Status: built in the gateway's LLM guard (`dlp.go`, `guard.go`) and proven against the real LiteLLM and Portkey in CI
(`xtrom-gateway/e2e/llm-gateways`), 2026-12-17. Control-plane editing and Decisions display follow in the platform.

## The problem

Every model call carries the conversation to a third party, the model provider. Xtrom already decides what a tool
call sends out (secret egress, personal data leaving to a destination off the allowlist), but until now never looked
at the prompt itself. Buyers ask for DLP: keep secrets and customer data away from the provider, and mask what may
go. Since Sprint 4 the Xtrom gateway sits in that path: LiteLLM and Portkey call it before the model runs.

## What is decided

Before the model runs, the guard scans the prompt's texts (system, user and tool messages; text parts of multi-part
content; not images) and, per class, the agent's signed policy chooses:

| Action | Effect |
|---|---|
| `allow` | sent as written (still counted in the decision when found) |
| `mask` | each value replaced by a stable placeholder (`[CARD-1]`, `[IBAN-2]`, `[CODENAMES-1]`): the same value keeps its number within a call, so the model can still reason about "the card" |
| `block` | the call is refused before the model runs, naming the classes and counts |

| Class | What it finds |
|---|---|
| `secrets` | AWS access key IDs and secret assignments, GitHub, OpenAI/Anthropic, Slack and Google API keys, private key blocks, URLs carrying credentials, and a `password=`/`api_key:`-style assignment whose value itself looks secret |
| `card` | a Luhn-valid number of 13–19 digits (spaces or dashes allowed) |
| `ssn` | a valid US SSN, `###-##-####` (not area 000, 666 or 9xx, group 00 or serial 0000) |
| `emails` | an email address |
| `phone` | an international number (`+` and 8–15 digits) or a North American number written with separators |
| `iban` | an IBAN of exactly its country's length (ISO 13616) that passes the mod-97 check |
| `<dictionary>` | a term from one of the customer's dictionaries |

**Defaults.** Secrets are **blocked** when the policy says nothing (a key at a model provider is a breach). Every
other class is allowed unless the policy chooses. Block wins over mask in one prompt.

**Precision over recall where it blocks by default.** Prompts are prose, so the secret class uses patterns that are
unambiguous on sight; the generic "token: …" rule the tool-call check uses would fire on sentences ("the API key:
please explain"). A UUID or a commit hash is not a secret. An IBAN is read for exactly its country's length, so a
following word never spoils the check; a bare run of digits is not a phone number.

**Values never leave the gateway.** A decision (`action: "llm:prompt"`) records classes and counts
(`prompt_data: {"card": 2}`) and the reason codes `prompt.dlp_masked` / `prompt.dlp_block`; never a value. Masking is
one-way: the model's answer is not un-masked. The agent keeps the originals; the provider never sees them.

**Mask suits data the model only needs to talk about.** If the model passes a masked value on in a tool call
("refund card `[CARD-1]`"), the tool receives the placeholder, not the number: the provider boundary holds, but a
workflow that needs the value in a tool argument breaks. For such data choose allow (and rely on the tool-call rules
such as personal data leaving) or pass the value to the tool outside the conversation.

## Dictionaries

`dlp_dictionaries`: named lists of the customer's terms (project code names, customer identifiers), each with its
action. Terms are **literal** (matched in any case, as whole words with Unicode-aware boundaries), never patterns:
no customer regex means no catastrophic backtracking and nothing that could behave differently between runtimes.
Bounded: at most 20 dictionaries and 2000 terms, 2–64 characters a term, starting and ending with a letter or digit;
a dictionary may not take a built-in class's name. Longest terms match first ("Project Apollo" before "Apollo"). A
bundle whose dictionaries don't validate is refused by the gateway (the policy in force stays, and eventually fails
closed), rather than scanning without terms the customer listed.

## Retrieved content as untrusted

The LLM guard's largest gap was content an application pastes into user messages (RAG): it was read as the user's
own words. `untrusted_user_content`, per agent:

| Value | Untrusted |
|---|---|
| `off` (default) | nothing beyond tool results, as before |
| `after_first` | every user message after the first, where single-turn retrieval apps put context |
| `marked` | a user message named `retrieval`, or text from the first `<untrusted>` to the last `</untrusted>` |

`after_first` suits apps that send one question and then retrieved context. In a multi-turn chat the user's own
follow-ups are later user messages too, so their instructions would count as untrusted ("email this to Bob" held at
the sink): chat apps should mark the retrieved parts (`marked`) instead. A marked region runs from the first opening
tag to the last closing tag, so retrieved text carrying its own `</untrusted>` can't end the region early and pass
what follows as the user's words; an unclosed tag runs to the end of the message.

Such content is recorded exactly like a tool result: an argument carrying it is tainted, and steering text in it
holds the next sink (rule 2b). An unknown value reads as `after_first` (more untrusted, never less).

## Where it runs

- **LiteLLM**: the request half. A mask answers `GUARDRAIL_INTERVENED` with `texts` rewritten one for one; a block
  answers `BLOCKED`.
- **Portkey**: the before hook. A mask returns `transformedData.request.json` (the whole body, only the values
  replaced); a block returns `verdict: false`. A body the guard can't read is refused, never sent unscanned.
- **Monitor mode** records the real outcome (`mode: "monitor"`) and sends the prompt unchanged; the **kill switch**
  sends it unscanned. A gateway without a control plane reads `XTROM_PROMPT_DLP`, `XTROM_DLP_DICTIONARIES` and
  `XTROM_UNTRUSTED_USER_CONTENT` from its environment; with one, the signed policy decides.
- **The SDKs and the Rust engine** accept bundles carrying these fields and ignore them: they decide tool calls,
  and never see a prompt.

## Threat model and limits

- **Evasion.** A determined caller can split or encode a value ("4111 1111 · 1111 1111", base64). The scan catches
  the forms a person or a model writes naturally; it is a control against leaks, not against an adversary who
  controls the prompt (that adversary is the agent's operator). The taint tracker's decoded views still apply to
  tool-call arguments.
- **Budget.** The whole prompt is scanned (the request body is already capped); every matcher is linear (RE2 and a bounded literal matcher), so no tail goes unscanned.
- **Model answers** are not scanned or rewritten; tool calls in them are decided as before (`LLM-GATEWAY-GUARD.md`).
- **Repeated decisions.** Each model call carries the whole conversation, so a value masked in one turn is masked,
  and recorded, again on every later call of that conversation.
- **Old gateways** (before 0.29.0) ignore these fields; the control plane flags them with the release they need.

## Policy

```json
"prompt_dlp": {"secrets": "block", "card": "mask", "iban": "mask", "phone": "allow"},
"dlp_dictionaries": [{"name": "codenames", "action": "mask", "terms": ["Project Apollo", "Zephyr"]}],
"untrusted_user_content": "after_first"
```

Signed into the bundle only when set (`schemas/policy/bundle.json`, example `08-prompt-dlp.json`). Composed across
fleet layers strictest-first (block > mask > allow), and easing one is flagged as a loosening.
