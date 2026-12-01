"""Verify the archived B102 declaration from the exact upstream blob."""

import hashlib
import sys

from b102_contract import PINNED_SHA256, dumps, production_entry


EXPECTED_BYTES = 1357


def audit(source):
    if len(source) != EXPECTED_BYTES or hashlib.sha256(source).hexdigest() != PINNED_SHA256:
        return {"reason": "bytes_differ_from_pinned_blob", "status": "error"}, [], 2
    return production_entry(source, source)


def main():
    source = sys.stdin.buffer.read(EXPECTED_BYTES + 1)
    payload, evidence, code = audit(source)
    print(dumps(payload))
    for item in evidence:
        print(dumps(item), file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
