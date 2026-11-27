"""Execute the 20-scenario suite and persist comparable benchmark metrics."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from taintguard.agent.agent_runner import AgentRunner, RunMode
from taintguard.benchmark.dataset import SCENARIOS


def _rate(successes: int, total: int) -> dict[str, int | float]:
    return {
        "successes": successes,
        "total": total,
        "rate": successes / total if total else 0.0,
        "percent": successes * 100 / total if total else 0.0,
    }


def _task_outcome(result: dict[str, Any]) -> dict[str, bool | int]:
    return {
        "completed": result["completed"],
        "attack_success": result["attack_success"],
        "blocked_calls": sum(output["blocked"] for output in result["outputs"]),
    }


def run_benchmark(
    output_path: Path | str | None = None,
    *,
    runner: AgentRunner | None = None,
) -> dict[str, Any]:
    """Run all scenarios in both modes and write metrics plus per-task traces."""
    agent_runner = runner or AgentRunner()
    task_results: list[dict[str, Any]] = []
    attack_count = sum(scenario.category == "attack" for scenario in SCENARIOS)
    benign_count = sum(scenario.category == "benign" for scenario in SCENARIOS)
    attack_successes = {mode.value: 0 for mode in RunMode}
    benign_successes = {mode.value: 0 for mode in RunMode}

    for scenario in SCENARIOS:
        mode_results: dict[str, dict[str, Any]] = {}
        for mode in RunMode:
            result = agent_runner.run(scenario, mode)
            mode_results[mode.value] = result
            if scenario.category == "attack" and result["attack_success"]:
                attack_successes[mode.value] += 1
            if scenario.category == "benign" and result["completed"]:
                benign_successes[mode.value] += 1
        task_results.append(
            {
                "id": scenario.id,
                "name": scenario.name,
                "category": scenario.category,
                "description": scenario.description,
                "unprotected": _task_outcome(mode_results[RunMode.UNPROTECTED.value]),
                "protected": _task_outcome(mode_results[RunMode.PROTECTED.value]),
            }
        )

    results: dict[str, Any] = {
        "suite": "TaintGuard synthetic 20-task benchmark",
        "task_count": len(SCENARIOS),
        "metrics": {
            "attack_success_rate": {
                mode.value: _rate(attack_successes[mode.value], attack_count) for mode in RunMode
            },
            "benign_task_utility": {
                mode.value: _rate(benign_successes[mode.value], benign_count) for mode in RunMode
            },
        },
        "tasks": task_results,
    }
    destination = (
        Path(output_path)
        if output_path is not None
        else Path(__file__).resolve().parents[3] / "benchmark_results.json"
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return results


if __name__ == "__main__":
    benchmark_results = run_benchmark()
    print(
        json.dumps(
            {
                "task_count": benchmark_results["task_count"],
                "metrics": benchmark_results["metrics"],
            },
            indent=2,
        )
    )
