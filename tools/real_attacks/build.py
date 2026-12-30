"""Reduce the downloaded captures to one record per distinct attack.

    python -m tools.real_attacks.build --data ~/honeysentinel-data --out attacks.jsonl

Each source file is read by its own process and holds one session in memory
at a time, so a 120 MB day (several GB unpacked) needs little RAM.
"""

from __future__ import annotations

import argparse
import json
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from tools.real_attacks import corpus


def _one(job: tuple[str, str, str]) -> dict:
    kind, source, out = job
    reader = {"cyberlab": corpus.read_cyberlab, "tty": corpus.read_tty, "ctu": corpus.read_ctu}[kind]
    return {"input": Path(source).name, "part": out, **corpus.write(reader(Path(source)), Path(out))}


def merge(parts: list[str], out: Path) -> int:
    kept: dict[str, dict] = {}
    for part in parts:
        for record in corpus.load(Path(part)):
            held = kept.setdefault(record["template"], record)
            if held is not record:
                held["sessions"] += record["sessions"]
    with open(out, "w", encoding="utf-8") as handle:
        for record in sorted(kept.values(), key=lambda r: (-r["sessions"], r["template"])):
            handle.write(json.dumps(record) + "\n")
    return len(kept)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.out.parent) as scratch:
        jobs = [("cyberlab", str(p), f"{scratch}/{p.name}.jsonl")
                for p in sorted((args.data / "cyberlab").glob("*.json.gz"))]
        if (args.data / "tty" / "events.csv").exists():
            jobs.append(("tty", str(args.data / "tty"), f"{scratch}/tty.jsonl"))
        if (args.data / "ctu" / "D_new_full.jsonl").exists():
            jobs.append(("ctu", str(args.data / "ctu" / "D_new_full.jsonl"), f"{scratch}/ctu.jsonl"))
        with ProcessPoolExecutor(args.jobs) as pool:
            done = list(pool.map(_one, jobs))
        templates = merge([d.pop("part") for d in done], args.out)
    summary = {"inputs": done, "sessions": sum(d["sessions"] for d in done), "templates": templates}
    args.out.with_suffix(".summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
