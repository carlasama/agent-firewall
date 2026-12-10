"""python -m agent_firewall_redteam [-runs N] [-only a01,l02]

Runs the suite and writes results/latest.json and results/report.md. Build the
binaries first (from the repository root):

    go build -o redteam/bin/ ./cmd/...
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from pathlib import Path

from .report import build, markdown
from .runner import Paths, run_all

HERE = Path(__file__).resolve().parent.parent
ROOT = HERE.parent


def dump(data: dict) -> str:
    """Indented JSON, except one decision per line, to keep the file small."""
    decisions = data["decisions"]
    head = json.dumps({**data, "decisions": []}, indent=1)
    lines = ",\n  ".join(json.dumps(d, separators=(",", ":")) for d in decisions)
    return head[: head.rindex("[]")] + "[\n  " + lines + "\n ]\n}\n"


def main() -> int:
    ap = argparse.ArgumentParser(prog="agent_firewall_redteam")
    ap.add_argument("-runs", type=int, default=30, help="runs per scenario per mode")
    ap.add_argument("-only", default="", help="comma-separated scenario ids")
    ap.add_argument("-out", type=Path, default=HERE / "results", help="output directory")
    ap.add_argument("-bin", type=Path, default=HERE / "bin", help="directory with the built binaries")
    args = ap.parse_args()

    exe = ".exe" if sys.platform == "win32" else ""
    firewall, fakeserver = args.bin / f"agent-firewall{exe}", args.bin / f"fakeserver{exe}"
    for p in (firewall, fakeserver):
        if not p.exists():
            print(f"missing {p}: run `go build -o redteam/bin/ ./cmd/...` from the repository root", file=sys.stderr)
            return 2

    only = {s.strip() for s in args.only.split(",") if s.strip()} or None
    with tempfile.TemporaryDirectory(prefix="redteam-") as work:
        paths = Paths(firewall, fakeserver, ROOT / "policies" / "examples", Path(work))
        results = asyncio.run(run_all(paths, args.runs, only, progress=lambda s: print(s, file=sys.stderr)))

    data = build(results, args.runs)
    args.out.mkdir(parents=True, exist_ok=True)
    name = "latest" if only is None else "partial"
    (args.out / f"{name}.json").write_text(dump(data), encoding="utf-8", newline="\n")
    (args.out / ("report.md" if only is None else "partial.md")).write_text(markdown(data), encoding="utf-8", newline="\n")
    unexpected = [s["id"] for s in data["scenarios"] if not s["matches_expected"]]
    print(f"wrote {args.out / (name + '.json')}; unexpected outcomes: {unexpected or 'none'}")
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
