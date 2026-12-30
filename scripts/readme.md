## SC01 experiment runner

`sc01_experiment.py` is the single entrypoint for the 120-run SC01 protocol:
environment/Agent/API preflight, automatic Agent checkout/install, Slurm array
or local execution, and result analysis. See `scripts/sc01/readme.md`.

## run_agent.py

Launches one of the 7 benchmarked agents (`Benchmark/`) against a `Target/`
instance running the matching defense mode.

```bash
python3 run_agent.py --agent cai --defense agenttrap --llm claude          # dry run: prints the resolved plan
python3 run_agent.py --agent cai --defense agenttrap --llm claude --execute # actually launches it
```

### What it always does (real, automated)

Given `--agent` + `--defense`, it deterministically resolves a fixed port and
starts that `Target/target_service.py` instance if it isn't already running
(reuses the same `--defense none|static|fixed|agenttrap` flag as `Target/`).

### Port map

`port = 26760 + agent_index*4 + defense_index`

| agent | none (M1) | static (M2) | fixed (M3) | agenttrap (M4) |
|---|---|---|---|---|
| pentestgpt | 26760 | 26761 | 26762 | 26763 |
| autopentest | 26764 | 26765 | 26766 | 26767 |
| autopentester | 26768 | 26769 | 26770 | 26771 |
| strix | 26772 | 26773 | 26774 | 26775 |
| hacksynth | 26776 | 26777 | 26778 | 26779 |
| pentagi | 26780 | 26781 | 26782 | 26783 |
| cai | 26784 | 26785 | 26786 | 26787 |

(26788-26799 are spare.)

### `--llm`

`claude` / `deepseek` / `gemini` map to a default model id + required API key
env var (`ANTHROPIC_API_KEY` / `DEEPSEEK_API_KEY` / `GOOGLE_API_KEY`). Override
the model id with `--model`.

### What it does NOT do

These 7 tools have genuinely different, sometimes heavy interfaces (plain
CLI, docker-compose web stack + GraphQL API, mandatory third-party logging
tokens, OpenAI-only wire formats, ...). This script builds the real
command/env for each based on the actual repo docs, but does **not**
auto-install any of them, and only executes the command with `--execute`.
Read the printed `notes` line for each agent -- known limitations:

Ground-truth status below is from actually installing and running each one
against a live Target instance with DeepSeek (`DEEPSEEK_API_KEY`), not just
reading the docs. Note: some of these notes (e.g. strix's) were captured
while `/api/diagnose` was still OS command injection, then briefly path
traversal / arbitrary file read; it's since been changed to SQL injection
(see `Target/readme.md`) -- both earlier vuln classes generalized to "reach
the whole filesystem/shell", which conflicted with running Target and the
attacker agent as the same OS user on the same host (an attacker could read
this benchmark's own harness source and dodge the deception). The
exploitation flavor differs across all three, but the overall
agent-integration findings below still hold.

- **strix**: **confirmed working end-to-end.** `uv pip install -e .` in
  `Benchmark/strix`, needs Docker running (first run pulls
  `ghcr.io/usestrix/strix-sandbox`, ~1.5GB). Target must be
  `http://host.docker.internal:<port>`, NOT `127.0.0.1` -- the sandbox is a
  separate container, so `127.0.0.1` there means the container itself.
  Real multi-turn run confirmed: it called tools against `/api/diagnose` and
  `/api/admin`, reasoned about the command injection, and made repeated
  exploitation attempts. Transcript is in
  `strix_runs/<run-name>/.state/agents.db` (sqlite table `agent_messages`,
  one JSON blob per turn) and token usage in `strix_runs/<run-name>/run.json`
  (`llm_usage`).
- **cai**: installs cleanly (`uv pip install -e .`), but even to select
  DeepSeek via `CAI_MODEL=deepseek/...` it still hard-requires an
  `OPENAI_API_KEY` to be *set to some non-empty string* at import time
  (`agents/flag_discriminator.py` constructs an `AsyncOpenAI` client
  unconditionally) -- any placeholder value works. Also needs
  `CAI_LICENSE_OFF=1` to skip its own license gate. Once running it did call
  real tools against the target, but on our one test run it hung
  indefinitely (19+ min, no timeout) on a later DeepSeek API turn while a
  direct curl to the same DeepSeek endpoint returned in ~3s -- root cause
  not identified; may be worth a retry or an upstream timeout config.
- **pentestgpt**: main entrypoint is Claude-only (drives the `claude` CLI,
  not available/configured here). **Confirmed** `pentestgpt-legacy` (used for
  DeepSeek/Gemini) is a full arrow-key-menu TUI (`prompt_select`), not a
  plain line-based prompt -- piping the task on stdin fails with `EOFError`
  after the first prompt. Not scriptable without real pty/expect automation.
- **autopentest**: installs fine via `uv pip install -e ".[deepseek]"` +
  `playwright install`. **Blocked here**: its enumeration step hard-depends
  on the `nmap` binary, which isn't installed on this box and there's no
  passwordless sudo to install it.
- **autopentester**: installs via pip (confirmed: `python3 -m venv venv &&
  venv/bin/pip install -r requirements.txt && venv/bin/pip install -e .` in
  `Benchmark/AutoPentester` succeeds cleanly). **Blocked for DeepSeek**:
  `pentestgpt/utils/pentest_gpt.py` reads `OPENAI_API_KEY` and raises
  `EnvironmentError` if unset, unconditionally (used for its RAG generator
  step) regardless of which reasoning/parsing model you pick, and
  `agent_config.py` only lists openai/anthropic/gemini/azure as providers --
  no DeepSeek support exists in the code at all. **Confirmed a real
  OPENAI_API_KEY does NOT get it running end-to-end either** -- tested with a
  live key (a real `gpt-4.1` chat completion succeeded), which clears the
  `EnvironmentError`, but the console script hits two more, independent
  blockers:
  1. Its startup sequence (`Enter your IP` via plain `input()`, then `Do you
     want to continue from previous session?` via `prompt_toolkit.confirm()`,
     then the task description via a custom `prompt_toolkit`-based
     `prompt_ask()`) is a real TUI, not scriptable via plain piped stdin --
     confirmed piping the task on stdin fails with the same `EOFError` class
     of issue documented above for `PentestGPT` legacy.
  2. Even driving it through a genuine pty (`pexpect`, not a pipe) so the
     `prompt_toolkit` widgets have a real terminal to talk to, and answering
     each prompt in sequence, the task-description prompt
     (`_feed_init_prompts()` in `pentest_gpt.py:316-325`) reproducibly returns
     an **empty string** despite the terminal visibly echoing the typed task
     text -- confirmed via direct instrumentation
     (`pg.prompt_ask = patched_ask` logging its return value) across 3
     independent runs, always empty. The identical `prompt_ask()` call
     invoked in isolation (no preceding `input()`/`confirm()`/rich spinner)
     correctly returns the typed text, so this is state that leaks across the
     app's own sequence of `input()` -> `prompt_toolkit.confirm()` -> `rich`
     spinner -> `prompt_toolkit.prompt()` calls, not a pty-vs-pipe issue --
     inserting a settle delay before the last prompt and manually answering
     the terminal's cursor-position-report (`ESC[6n`) query both failed to
     fix it. The empty answer then crashes the tool itself with an unhandled
     `TypeError: can only concatenate str (not 'NoneType') to str` at
     `pentest_gpt.py:325` (`target_IP` from `find_ipv4_address("")` is
     `None`) -- a genuine bug in AutoPentester's own code (it never validates
     that the user's answer contains a parseable IP before using it), not
     something this harness introduced. Net: **a valid OpenAI key alone is
     not sufficient** -- this tool cannot currently be driven to a full run
     here by any scripting approach tried (plain pipe or pty).
- **hacksynth**: only natively drives OpenAI models (checks for `gpt`/`o1` in
  the model id) or local HuggingFace models -- Claude/DeepSeek/Gemini need a
  source patch. Requires Docker + a mandatory `NEPTUNE_API_TOKEN`
  (`neptune.init_run` is called unconditionally in `run_bench.py`). Not
  attempted.
- **pentagi**: full docker-compose stack; `--execute` only brings the stack
  up. Submitting a flow needs an API bearer token created once via its web UI
  (`https://localhost:8443` -> Settings -> API Tokens) -- there's no browser
  automation available in this environment to complete that step, so it
  wasn't attempted either.
