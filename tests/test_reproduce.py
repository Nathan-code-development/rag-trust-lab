"""pytest gate: the paper's deterministic numbers must reproduce exactly.

Runs the canonical one-command reproduction and asserts it passes
(ALL CHECKS PASSED 23/23). No GPU, model, or API key is required: the
deterministic studies use an offline hashing encoder + lexical reranker.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_deterministic_reproduction_passes():
    result = subprocess.run(
        [sys.executable, "scripts/reproduce_deterministic.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"reproduction failed:\n{output}"
    assert "ALL CHECKS PASSED" in result.stdout, output
