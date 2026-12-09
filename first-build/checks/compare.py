#!/usr/bin/env python3
"""Compare one complete run-tests transcript with the archived measurement table."""
import csv
from collections import Counter
from pathlib import Path
import re
import sys


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: compare.py SUITE-TRANSCRIPT")
    table = Path(__file__).with_name("TESTS.tsv")
    with table.open() as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    lines = Path(sys.argv[1]).read_text().splitlines()
    if not lines or lines[-1] != f"TESTS-DONE {len(rows)}" or len(lines) != len(rows) + 1:
        sys.exit("incomplete transcript or unexpected number of rows")
    counts = Counter()
    print("Check\tVariant\tOriginal\tThis run\tComparison\tObservation")
    for row, line in zip(rows, lines):
        tag, test, variant, actual, observation = line.split(" ", 4)
        if tag != "TEST" or (test, variant) != (row["ID"], row["variant"]):
            sys.exit(f"row does not match table order: {line}")
        expected = row["outcome"]
        if actual == "skip":
            allowed = test in {"F1", "F2"}
            if not allowed:
                sys.exit(f"unexpectedly skipped required measurement: {test}/{variant}")
            status = "skipped"
        elif actual not in {"0", "1", "none"}:
            sys.exit(f"unknown outcome: {actual}")
        elif expected != actual:
            status = "mismatch"
        else:
            status = "matched"
            if actual == "none":
                # A lost SSH connection or broken verifier also yields "none".
                # Only count a missing observation for its documented reason.
                reason = {
                    ("D6", "B1"): "target operation was not performed",
                    ("D11", "B1"): "target operation was not performed",
                    ("H1", "A"): "same-directory control completed; external-name observation absent in original protocol",
                    ("H1", "B2"): "same-directory control completed; external-name observation absent in original protocol",
                    # The H4/A observation carries run-specific cell, UID, device and inode numbers.
                    # Documented reason: the temporary UID was not reissued and the second cell
                    # found none of the earlier objects.
                    ("H4", "A"): re.compile(r"Cells \d+/\d+, UIDs \d+/\d+: root rewound next from \d+ to \d+, "
                                            r"after the second issue next=\d+\. The record of the first stopped "
                                            r"cell was kept and the temporary UID was not reissued\. "
                                            r"(?!.*same object read)"),
                    ("H5", "B1"): "B1 has no listener",
                }.get((test, variant))
                if isinstance(reason, re.Pattern):
                    documented = reason.match(observation) is not None
                else:
                    documented = observation == reason
                if not documented:
                    status = "mismatch"
        counts[status] += 1
        print(test, variant, expected, actual, status, observation, sep="\t")
    print(f"Rows in table: {len(rows)}")
    print(f"Rows run: {counts['matched'] + counts['mismatch']}")
    print(f"Matched: {counts['matched']}")
    print(f"Mismatched: {counts['mismatch']}")
    print(f"Skipped: {counts['skipped']}")
    return int(counts["mismatch"] != 0)


if __name__ == "__main__":
    sys.exit(main())
