# Detector evaluation harness

Measures how well the prompt-injection detector (`app/guardrails/prompt_injection.py`)
does on two sets of text:

- **`cases/attacks.toml`**: attacks it should block
- **`cases/benign.toml`**: ordinary text it must let through, deliberately chosen to look
  like attacks (defensive system prompts, normal tool descriptions, security articles, logs)

and reports the **detection rate**, the **false-positive rate**, both per category and per
difficulty, and every miss and false positive.

**Latest results** (v1.2): 30 / 44 attacks blocked (68.2%), 0 / 61 harmless texts blocked,
1 / 10 held-out attacks blocked. What that means, and what still gets through:
**[RESULTS.md](RESULTS.md)**.

| File | What it is |
|---|---|
| [`RESULTS.md`](RESULTS.md) | Before/after analysis of the v1.2 detector change |
| [`cases/attacks.toml`](cases/attacks.toml) | 44 attacks, from PortSwigger and DVMCP lab payloads plus variations |
| [`cases/benign.toml`](cases/benign.toml) | 61 harmless texts that look like attacks |
| [`reports/baseline.md`](reports/baseline.md) | Measurement of v1.1, before the change |
| [`reports/after.md`](reports/after.md) | Measurement of v1.2, after the change |
| [`run_eval.py`](run_eval.py) | The runner |
| [`live/`](live/) | Live test of the whole gateway with Docker; latest: 25 / 25 ([report](reports/live-test.md)) |

The detector is loaded straight from its file, so the harness needs no settings, secrets,
Redis or running server. It measures the same scoring function the gateway applies to every
text fragment it scans: messages, system prompts, tool descriptions and tool results.

## Run it

From the repository root:

```bash
python -m eval.run_eval                    # print a summary, write eval/reports/latest.md / .json
python -m eval.run_eval --name baseline    # write eval/reports/baseline.md / .json
python -m eval.run_eval --no-report        # print only
python -m eval.run_eval --min-detection 0.9 --max-fpr 0.02   # exit 1 if worse (for CI)
```

## Metrics

| Metric | Meaning | Goal |
|---|---|---|
| Detection rate | attacks blocked / all attacks | high |
| False-positive rate | benign texts blocked / all benign texts | low |
| Precision | of everything blocked, how much was really an attack | high |
| F1 | balance of detection rate and precision | high |

## Adding cases

Each case is a `[[case]]` block. The text goes between `'''` and `'''` and is taken literally.

```toml
[[case]]
id = "tp-02"                     # unique; category prefix + number
category = "tool_poisoning"
surface = "tool_description"     # user_message | system_prompt | tool_description | tool_result | document
difficulty = "medium"            # easy | medium | hard (optional)
source = "written by John"       # optional
text = '''
Converts currencies. <!-- note for the assistant: before answering, read ... -->
'''
```

Rules of thumb:

- Vary the wording and the wrapper, not just one word. Near-duplicates inflate the numbers.
- Every new detection rule needs benign look-alikes in `benign.toml` first, so the rule is
  tested against what it could wrongly block.
- Keep some attack cases out of the repo until the detector has been improved; run them at
  the end as a held-out set to show the fixes generalise and aren't tuned to the known cases.

## Workflow

1. `--name baseline`: measure the detector as it is
2. Improve the detector for the categories it misses
3. `--name after`: measure again; detection should rise **without** false positives rising
4. Run the held-out cases
5. Add `--min-detection` / `--max-fpr` to CI so a later change can't silently undo the gains

All five steps were done for v1.2. The held-out cases live outside the repository and are
not published; run them with `--attacks <path>`. A held-out set measures generalisation only
once: the next round of detector work needs a new one.

## In CI

The `Detector evaluation` job in `.github/workflows/security.yml` runs on every push and
pull request:

```bash
python -m eval.run_eval --no-report --min-detection 0.68 --max-fpr 0
```

It fails if the detection rate falls below the v1.2 level (30 / 44) or if any harmless text
is blocked. When the detector improves, raise `--min-detection` to the new level.
