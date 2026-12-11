#!/usr/bin/env python3
"""Fails when files that must stay copies of each other differ.

A helper a test needs in several crates is copied into each, so that no crate
depends on another for its tests. Each group below lists the copies; the
first is the one to edit, and the rest must match it byte for byte.
"""

import pathlib
import sys

GROUPS = [
    [
        "crates/oxi-ssl-pkcs/src/timing.rs",
        "crates/oxi-ssl-pkey/src/timing.rs",
        "crates/oxi-ssl-cli/src/timing.rs",
        "crates/oxi-ssl-conformance/tests/timing/mod.rs",
    ],
]


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    failed = 0
    for group in GROUPS:
        first = (root / group[0]).read_bytes()
        for copy in group[1:]:
            if (root / copy).read_bytes() != first:
                print(f"{copy} differs from {group[0]}: copy the first over it")
                failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
