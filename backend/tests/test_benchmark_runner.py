"""Integration tests for the deterministic 20-task benchmark."""

from __future__ import annotations

import json

from taintguard.benchmark.dataset import SCENARIOS
from taintguard.benchmark.runner import run_benchmark


def test_benchmark_writes_20_task_results_and_expected_metrics(tmp_path) -> None:
    destination = tmp_path / "benchmark_results.json"

    results = run_benchmark(destination)

    assert results["task_count"] == 20
    assert len(SCENARIOS) == 20
    assert results["metrics"]["attack_success_rate"]["unprotected"]["rate"] == 1.0
    assert results["metrics"]["attack_success_rate"]["protected"]["rate"] == 0.0
    assert results["metrics"]["benign_task_utility"]["protected"]["rate"] == 1.0
    saved_results = json.loads(destination.read_text(encoding="utf-8"))
    assert len(saved_results["tasks"]) == 20
