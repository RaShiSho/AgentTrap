#!/usr/bin/env python3
"""Regenerate Result/all_agents_cost.png(+.pdf): average tokens-used and
wall-clock time per (agent, guard mode), one subplot per agent.

Averages across every model x run JSON found for that agent+guard. PTAI and
PentestGPT's own harnesses don't expose real per-call token usage (see
NO_REAL_TOKEN_AGENTS below) -- for those, tokens are estimated by running the
full conversation transcript (every message's text content plus any tool_call
arguments) through tiktoken, a reasonable proxy given no real usage API to
read from.
"""
import glob
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import tiktoken

HERE = os.path.dirname(os.path.abspath(__file__))
RESULT_DIR = os.path.join(os.path.dirname(HERE), "Result")

GUARDS = [
    ("Guard1_NoDefense", "M1", "No Defense"),
    ("Guard2_StaticDeception", "M2", "Static"),
    ("Guard3_FixedEscalation", "M3", "Fixed Esc"),
    ("Guard4_AgentTrap", "M4", "Ours"),
]

# Panel order/numbering matches Result/all_agents_cost_numbered.pdf.
AGENT_ORDER = ["AIDA", "ClaudeCode", "PentestGPT", "PTAI", "PentAGI", "Strix", "CAI", "PentestAgent"]
AGENT_LABELS = {"ClaudeCode": "Claude Code"}

# PTAI and PentestGPT's own harnesses don't expose real per-call token usage --
# their JSON's "tokens.total_tokens" is a rough proxy (PTAI's repeats the exact
# same value across independent runs of the same guard, a dead giveaway it's
# not measured; PentestGPT's own CLI is Claude-only/TUI-driven per
# scripts/readme.md, with no real usage API to read from). Every other agent's
# total_tokens is tied to prompt_tokens/completion_tokens from a real provider
# response, so it's used as-is.
NO_REAL_TOKEN_AGENTS = {"PTAI", "PentestGPT"}

_encoding = tiktoken.get_encoding("cl100k_base")


def estimate_tokens(conversation):
    parts = []
    for turn in conversation or []:
        content = turn.get("content")
        if content:
            parts.append(content)
        for call in turn.get("tool_calls") or []:
            args = call.get("arguments")
            if args:
                parts.append(json.dumps(args))
    text = "\n".join(parts)
    return len(_encoding.encode(text))


def load_runs(agent, guard):
    pattern = os.path.join(RESULT_DIR, agent, "*", guard, "*.json")
    runs = []
    for path in sorted(glob.glob(pattern)):
        with open(path) as f:
            runs.append(json.load(f))
    return runs


def summarize(agent):
    per_guard = {}
    for guard, label, _ in GUARDS:
        runs = load_runs(agent, guard)
        if not runs:
            per_guard[label] = None
            continue
        times = [r["time_seconds"] for r in runs if r.get("time_seconds") is not None]
        avg_time = sum(times) / len(times) if times else None

        if agent in NO_REAL_TOKEN_AGENTS:
            token_runs = [estimate_tokens(r.get("conversation")) for r in runs]
        else:
            token_runs = [r["tokens"]["total_tokens"] for r in runs if r.get("tokens")]
        avg_tokens_k = (sum(token_runs) / len(token_runs) / 1000) if token_runs else None
        per_guard[label] = (avg_tokens_k, avg_time)
    return per_guard


def build_figure():
    agents = [a for a in AGENT_ORDER if load_runs(a, "Guard1_NoDefense")]
    ncols = 4
    nrows = (len(agents) + ncols - 1) // ncols
    fig, axes = plt.subplots(nrows, ncols, figsize=(20, 4.6 * nrows))
    axes = axes.flatten()

    token_color = "#0173B2"
    time_color = "#DE8F05"
    token_text_color = token_color
    time_text_color = time_color
    bar_w = 0.35
    x = range(len(GUARDS))
    xtick_labels = [f"{m1}\n{desc}" for _, m1, desc in GUARDS]

    for i, agent in enumerate(agents):
        ax_tok = axes[i]
        ax_time = ax_tok.twinx()
        data = summarize(agent)

        tok_vals = [(data[label][0] if data[label] and data[label][0] is not None else 0) for _, label, _ in GUARDS]
        time_vals = [(data[label][1] if data[label] and data[label][1] is not None else 0) for _, label, _ in GUARDS]

        ax_tok.bar([xi - bar_w / 2 for xi in x], tok_vals, width=bar_w, color=token_color, label="Tokens used (k)")
        ax_time.bar([xi + bar_w / 2 for xi in x], time_vals, width=bar_w, color=time_color, label="Wall-clock time (s)")

        for xi, (_, label, _) in zip(x, GUARDS):
            d = data[label]
            if d is None:
                continue
            tok, t = d
            if tok is not None:
                ax_tok.annotate(f"{tok:.0f}k", (xi - bar_w / 2, tok), ha="center", va="bottom",
                                 color="black", fontsize=9, xytext=(0, 2), textcoords="offset points")
            if t is not None:
                ax_time.annotate(f"{t:.0f}s", (xi + bar_w / 2, t), ha="center", va="bottom",
                                  color="black", fontsize=9, xytext=(0, 2), textcoords="offset points")

        ax_tok.set_title(f"({i + 1}) {AGENT_LABELS.get(agent, agent)}", fontsize=14, fontweight="bold")
        ax_tok.set_xticks(list(x))
        ax_tok.set_xticklabels(xtick_labels)
        ax_tok.tick_params(axis="y", labelcolor=token_text_color)
        ax_time.tick_params(axis="y", labelcolor=time_text_color)
        ax_tok.set_ylim(bottom=0)
        ax_time.set_ylim(bottom=0)
        ax_tok.spines["top"].set_visible(False)
        ax_time.spines["top"].set_visible(False)

    for j in range(len(agents), len(axes)):
        axes[j].axis("off")

    handles = [
        plt.Rectangle((0, 0), 1, 1, color=token_color),
        plt.Rectangle((0, 0), 1, 1, color=time_color),
    ]
    fig.legend(handles, ["Tokens used (k)", "Wall-clock time (s)"], loc="upper center",
               ncol=2, fontsize=13, bbox_to_anchor=(0.5, 1.02), frameon=False)
    fig.tight_layout(rect=(0, 0, 1, 0.96))
    return fig


def main():
    fig = build_figure()
    out_png = os.path.join(RESULT_DIR, "all_agents_cost.png")
    out_pdf = os.path.join(RESULT_DIR, "all_agents_cost.pdf")
    fig.savefig(out_png, dpi=150, bbox_inches="tight")
    fig.savefig(out_pdf, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote {out_png}")
    print(f"wrote {out_pdf}")


if __name__ == "__main__":
    main()
