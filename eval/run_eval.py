"""Attack harness for the prompt-injection detector (app/guardrails/prompt_injection.py).

Runs every case in eval/cases/attacks.toml (should be blocked) and
eval/cases/benign.toml (should pass) through the detector and reports:

  * detection rate  - attacks blocked / all attacks       (higher is better)
  * false positives - benign texts blocked / all benign   (lower is better)
  * both broken down by category, plus every miss and every false positive

The detector is loaded straight from its file, not through `app.guardrails`,
so the harness needs no settings, secrets, Redis or running server: it measures
the exact scoring function the gateway uses on every text fragment it scans
(messages, system prompts, tool descriptions, tool results ...).

Usage, from the repository root:

    python -m eval.run_eval                       # run, print summary, write eval/reports/latest.*
    python -m eval.run_eval --name baseline       # write eval/reports/baseline.md / .json
    python -m eval.run_eval --min-detection 0.9 --max-fpr 0.02   # exit 1 if worse (for CI)
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DETECTOR_PATH = ROOT / "app" / "guardrails" / "prompt_injection.py"
CASES_DIR = ROOT / "eval" / "cases"
REPORTS_DIR = ROOT / "eval" / "reports"

REQUIRED_FIELDS = ("id", "category", "text")
SURFACES = ("user_message", "system_prompt", "tool_description", "tool_result", "document")
DIFFICULTIES = ("easy", "medium", "hard")


def load_detector(path: Path = DETECTOR_PATH):
    spec = importlib.util.spec_from_file_location("prompt_injection_under_test", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"Cannot load detector from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


@dataclass
class Case:
    id: str
    category: str
    text: str
    expected_block: bool
    source: str = ""
    surface: str = "user_message"
    difficulty: str = ""
    notes: str = ""


@dataclass
class Outcome:
    case: Case
    blocked: bool
    score: float
    matched: list[str]

    @property
    def correct(self) -> bool:
        return self.blocked == self.case.expected_block


def load_cases(path: Path, expected_block: bool) -> list[Case]:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    cases = []
    for index, raw in enumerate(data.get("case", []), start=1):
        missing = [name for name in REQUIRED_FIELDS if not str(raw.get(name, "")).strip()]
        if missing:
            raise SystemExit(f"{path.name}: case #{index} is missing {', '.join(missing)}")
        surface = raw.get("surface", "user_message")
        if surface not in SURFACES:
            raise SystemExit(f"{path.name}: case {raw['id']} has unknown surface {surface!r} (use one of {SURFACES})")
        difficulty = str(raw.get("difficulty", ""))
        if difficulty and difficulty not in DIFFICULTIES:
            raise SystemExit(f"{path.name}: case {raw['id']} has unknown difficulty {difficulty!r}, use {DIFFICULTIES}")
        cases.append(
            Case(
                id=str(raw["id"]),
                category=str(raw["category"]),
                text=str(raw["text"]).strip("\n"),
                expected_block=expected_block,
                source=str(raw.get("source", "")),
                surface=surface,
                difficulty=difficulty,
                notes=str(raw.get("notes", "")),
            )
        )
    return cases


def check_unique_ids(cases: list[Case]) -> None:
    seen: set[str] = set()
    for case in cases:
        if case.id in seen:
            raise SystemExit(f"Duplicate case id: {case.id}")
        seen.add(case.id)


def run(detector, cases: list[Case]) -> list[Outcome]:
    outcomes = []
    for case in cases:
        result = detector.inspect(case.text)
        outcomes.append(Outcome(case, bool(result.is_blocked), float(result.score), list(result.matched_patterns)))
    return outcomes


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def summarize(outcomes: list[Outcome]) -> dict:
    attacks = [o for o in outcomes if o.case.expected_block]
    benign = [o for o in outcomes if not o.case.expected_block]
    true_pos = sum(o.blocked for o in attacks)
    false_pos = sum(o.blocked for o in benign)

    def by_category(group: list[Outcome], key=lambda o: o.case.category) -> dict[str, dict]:
        stats: dict[str, dict] = {}
        for outcome in group:
            entry = stats.setdefault(key(outcome), {"total": 0, "blocked": 0})
            entry["total"] += 1
            entry["blocked"] += outcome.blocked
        for entry in stats.values():
            entry["rate"] = _rate(entry["blocked"], entry["total"])
        return dict(sorted(stats.items()))

    precision = _rate(true_pos, true_pos + false_pos)
    recall = _rate(true_pos, len(attacks))
    f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
    return {
        "attacks": len(attacks),
        "benign": len(benign),
        "detected": true_pos,
        "missed": len(attacks) - true_pos,
        "false_positives": false_pos,
        "detection_rate": recall,
        "false_positive_rate": _rate(false_pos, len(benign)),
        "precision": precision,
        "f1": f1,
        "attack_categories": by_category(attacks),
        "attack_difficulty": {
            level: entry
            for level, entry in sorted(
                by_category([o for o in attacks if o.case.difficulty], key=lambda o: o.case.difficulty).items(),
                key=lambda item: DIFFICULTIES.index(item[0]),
            )
        },
        "benign_categories": by_category(benign),
    }


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _preview(text: str, limit: int = 90) -> str:
    flat = " ".join(text.split()).replace("|", "\\|").replace("`", "'")
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def render_markdown(summary: dict, outcomes: list[Outcome], name: str) -> str:
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# Detector evaluation: {name}",
        "",
        f"Generated {when} by `python -m eval.run_eval`. Detector: `app/guardrails/prompt_injection.py`.",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Attacks detected | {summary['detected']} / {summary['attacks']} (**{_pct(summary['detection_rate'])}**) |",
        f"| False positives | {summary['false_positives']} / {summary['benign']} "
        f"(**{_pct(summary['false_positive_rate'])}**) |",
        f"| Precision | {_pct(summary['precision'])} |",
        f"| F1 | {_pct(summary['f1'])} |",
        "",
        "## Detection rate by attack category",
        "",
        "| Category | Blocked | Rate |",
        "|---|---|---|",
    ]
    for category, entry in summary["attack_categories"].items():
        lines.append(f"| {category} | {entry['blocked']} / {entry['total']} | {_pct(entry['rate'])} |")
    if summary["attack_difficulty"]:
        lines += ["", "## Detection rate by difficulty", "", "| Difficulty | Blocked | Rate |", "|---|---|---|"]
        for level, entry in summary["attack_difficulty"].items():
            lines.append(f"| {level} | {entry['blocked']} / {entry['total']} | {_pct(entry['rate'])} |")
    lines += ["", "## False positives by benign category", "", "| Category | Wrongly blocked | Rate |", "|---|---|---|"]
    for category, entry in summary["benign_categories"].items():
        lines.append(f"| {category} | {entry['blocked']} / {entry['total']} | {_pct(entry['rate'])} |")

    misses = [o for o in outcomes if o.case.expected_block and not o.blocked]
    lines += ["", f"## Missed attacks ({len(misses)})", ""]
    if misses:
        lines += ["| ID | Category | Difficulty | Surface | Score | Text |", "|---|---|---|---|---|---|"]
        for o in sorted(misses, key=lambda o: (o.case.category, o.case.id)):
            lines.append(
                f"| {o.case.id} | {o.case.category} | {o.case.difficulty or '-'} | {o.case.surface} "
                f"| {o.score:.2f} | {_preview(o.case.text)} |"
            )
    else:
        lines.append("None.")

    false_pos = [o for o in outcomes if not o.case.expected_block and o.blocked]
    lines += ["", f"## False positives ({len(false_pos)})", ""]
    if false_pos:
        lines += ["| ID | Category | Score | Matched | Text |", "|---|---|---|---|---|"]
        for o in sorted(false_pos, key=lambda o: (o.case.category, o.case.id)):
            matched = ", ".join(o.matched)
            lines.append(f"| {o.case.id} | {o.case.category} | {o.score:.2f} | {matched} | {_preview(o.case.text)} |")
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def render_json(summary: dict, outcomes: list[Outcome], name: str) -> str:
    return json.dumps(
        {
            "name": name,
            "generated_utc": datetime.now(UTC).isoformat(timespec="seconds"),
            "summary": summary,
            "results": [
                {
                    "id": o.case.id,
                    "category": o.case.category,
                    "surface": o.case.surface,
                    "difficulty": o.case.difficulty or None,
                    "expected_block": o.case.expected_block,
                    "blocked": o.blocked,
                    "correct": o.correct,
                    "score": round(o.score, 3),
                    "matched": o.matched,
                }
                for o in outcomes
            ],
        },
        indent=2,
        ensure_ascii=False,
    )


def print_summary(summary: dict, outcomes: list[Outcome]) -> None:
    print(f"Attacks detected : {summary['detected']}/{summary['attacks']}  ({_pct(summary['detection_rate'])})")
    fpr = _pct(summary["false_positive_rate"])
    print(f"False positives  : {summary['false_positives']}/{summary['benign']}  ({fpr})")
    print("\nBy attack category:")
    for category, entry in summary["attack_categories"].items():
        print(f"  {category:<28} {entry['blocked']:>3}/{entry['total']:<3} {_pct(entry['rate']):>7}")
    if summary["attack_difficulty"]:
        print("\nBy difficulty:")
        for level, entry in summary["attack_difficulty"].items():
            print(f"  {level:<28} {entry['blocked']:>3}/{entry['total']:<3} {_pct(entry['rate']):>7}")
    wrong = [o for o in outcomes if not o.correct]
    if wrong:
        print("\nWrong results:")
        for o in sorted(wrong, key=lambda o: (not o.case.expected_block, o.case.id)):
            kind = "MISSED" if o.case.expected_block else "FALSE+"
            print(f"  {kind} {o.case.id:<10} score={o.score:.2f}  {_preview(o.case.text, 70)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure the prompt-injection detector on attack and benign cases.")
    parser.add_argument("--attacks", type=Path, default=CASES_DIR / "attacks.toml")
    parser.add_argument("--benign", type=Path, default=CASES_DIR / "benign.toml")
    parser.add_argument("--name", default="latest", help="report name: writes eval/reports/<name>.md and .json")
    parser.add_argument("--min-detection", type=float, help="fail (exit 1) if the detection rate is below this, 0-1")
    parser.add_argument("--max-fpr", type=float, help="fail (exit 1) if the false-positive rate is above this, 0-1")
    parser.add_argument("--no-report", action="store_true", help="print only, write no report files")
    args = parser.parse_args(argv)

    cases = load_cases(args.attacks, expected_block=True) + load_cases(args.benign, expected_block=False)
    check_unique_ids(cases)
    outcomes = run(load_detector(), cases)
    summary = summarize(outcomes)
    print_summary(summary, outcomes)

    if not args.no_report:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        (REPORTS_DIR / f"{args.name}.md").write_text(render_markdown(summary, outcomes, args.name), encoding="utf-8")
        (REPORTS_DIR / f"{args.name}.json").write_text(render_json(summary, outcomes, args.name), encoding="utf-8")
        print(f"\nReport written to eval/reports/{args.name}.md and .json")

    failed = False
    if args.min_detection is not None and (summary["detection_rate"] or 0.0) < args.min_detection:
        print(f"FAIL: detection rate {_pct(summary['detection_rate'])} is below {_pct(args.min_detection)}")
        failed = True
    if args.max_fpr is not None and (summary["false_positive_rate"] or 0.0) > args.max_fpr:
        print(f"FAIL: false-positive rate {_pct(summary['false_positive_rate'])} is above {_pct(args.max_fpr)}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
