"""Bounded local SARIF summaries for defensive review. No evidence is executed."""
from dataclasses import dataclass
import json
from pathlib import Path


_MAX_BYTES = 8 * 1024 * 1024
_LEVELS = ("error", "warning", "note", "none", "unspecified")


@dataclass(frozen=True)
class SarifSummary:
    runs: int
    counts: tuple[int, ...]

    def to_json(self) -> str:
        document = {
            "schema": "rednight.offline-sarif-summary.v1",
            "runs": self.runs,
            "recorded_results": sum(self.counts),
            "explicit_levels": dict(zip(_LEVELS[:-1], self.counts[:-1])),
            "level_not_stated": self.counts[-1],
        }
        return json.dumps(document, indent=2, sort_keys=True) + "\n"

    def describe(self) -> str:
        labels = ("Error", "Warning", "Note", "None", "Not stated")
        lines = [f"Runs: {self.runs}", f"Recorded results: {sum(self.counts)}", ""]
        lines.extend(f"{label}: {count}" for label, count in zip(labels, self.counts))
        lines.extend(("", "Counts reflect what the file states. Missing levels are not inferred.",
                      "Source code, paths and finding details are not displayed."))
        return "\n".join(lines)


def _reject_constant(_token: str):
    raise ValueError("The report is not valid JSON.")


def summarize_sarif(path: Path) -> SarifSummary:
    if not path.is_file():
        raise ValueError("Select an existing SARIF report file.")
    with path.open("rb") as source:
        data = source.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError("This preview supports SARIF files up to 8 MiB.")
    try:
        document = json.loads(data.decode("utf-8-sig"), parse_constant=_reject_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("The report is not valid UTF-8 JSON.") from None
    if not isinstance(document, dict) or document.get("version") != "2.1.0" or "runs" not in document:
        raise ValueError("Expected a SARIF 2.1.0 report.")
    runs = document["runs"]
    if runs is None:
        runs = []
    if not isinstance(runs, list):
        raise ValueError("The report's runs must be an array or null.")
    counts = dict.fromkeys(_LEVELS, 0)
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("Every run must be an object.")
        results = run.get("results")
        if results is None:
            continue
        if not isinstance(results, list):
            raise ValueError("A run's results must be an array.")
        for result in results:
            if not isinstance(result, dict):
                raise ValueError("Every result must be an object.")
            if "level" not in result:
                counts["unspecified"] += 1
                continue
            level = result["level"]
            if not isinstance(level, str) or level not in _LEVELS[:-1]:
                raise ValueError("The report contains an unsupported result level.")
            counts[level] += 1
    return SarifSummary(len(runs), tuple(counts[level] for level in _LEVELS))
