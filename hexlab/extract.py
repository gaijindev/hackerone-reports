"""CLI: python -m hexlab.extract data.csv genes.jsonl [--stats]"""
from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path

from .genes import extract_genes


def main() -> None:
    ap = argparse.ArgumentParser(description="Extract Attack Gene skeletons from data.csv")
    ap.add_argument("csv_path")
    ap.add_argument("out_path")
    ap.add_argument("--stats", action="store_true")
    args = ap.parse_args()

    genes = extract_genes(Path(args.csv_path))
    with open(args.out_path, "w", encoding="utf-8") as f:
        for g in genes:
            f.write(json.dumps(g.to_dict(), ensure_ascii=False) + "\n")

    if args.stats:
        types = collections.Counter(g.vuln_type for g in genes)
        guessed = sum(1 for g in genes if g.class_guess)
        untyped = sum(1 for g in genes if not g.vuln_type)
        print(f"genes: {len(genes)}")
        print(f"programs: {len(set(g.program for g in genes))}")
        print(f"vuln types: {len([t for t in types if t])}")
        print(f"untyped rows: {untyped} (class_guess filled for {guessed})")
        print(f"total bounty: {sum(g.bounty for g in genes):.2f}")


if __name__ == "__main__":
    main()
