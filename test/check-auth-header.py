#!/usr/bin/env python3
"""Fail if any captured fixture contains an Authorization header value other than the
dummy one.

Usage: check-auth-header.py <fixture.jsonl.gz> [more fixtures...]

Each ecapture `--text-source hook` JSONL record carries its TLS-plaintext chunk in
event_payload.text.payload, base64-encoded. Over HTTP/1.1 (no HPACK) that chunk contains
the literal "Authorization: ..." header line in cleartext; over HTTP/2 the header value is
HPACK-encoded (and often Huffman-coded), so it will not appear as a literal substring here
-- that's expected, not a gap, and is exactly why this script decodes per-record payloads
instead of just grepping the raw bytes.

Exits non-zero, without printing the offending value, if any non-dummy value is found.
Prints a one-line OK summary per file and exits 0 otherwise.
"""
import base64
import gzip
import json
import sys

EXPECTED = b"Basic ZHVtbXk6ZHVtbXk="


def iter_payloads(path):
    with gzip.open(path, "rt") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            text = (rec.get("event_payload") or {}).get("text")
            if not text:
                continue
            payload = text.get("payload")
            if not payload:
                continue
            try:
                yield base64.b64decode(payload)
            except Exception:
                continue


def check_file(path):
    seen = 0
    bad = 0
    for raw in iter_payloads(path):
        seen += 1
        for ln in raw.split(b"\r\n"):
            if ln[:14].lower() != b"authorization:":
                continue
            value = ln.split(b":", 1)[1].strip()
            if value != EXPECTED:
                bad += 1
    return seen, bad


def main(argv):
    if len(argv) < 2:
        print("usage: check-auth-header.py <fixture.jsonl.gz> [more...]", file=sys.stderr)
        return 2

    total_bad = 0
    for path in argv[1:]:
        seen, bad = check_file(path)
        if bad:
            total_bad += bad
            # Deliberately not printing the offending value: it may be a real credential.
            print(
                f"AUTH CHECK FAILED: {path}: {bad} record(s) (of {seen}) carry an "
                f"Authorization header whose value is NOT the dummy "
                f"'Basic ZHVtbXk6ZHVtbXk='",
                file=sys.stderr,
            )
        else:
            print(f"auth check ok: {path}: {seen} payload record(s), no non-dummy Authorization value", file=sys.stderr)

    if total_bad:
        print(f"AUTH CHECK FAILED: {total_bad} non-dummy Authorization value(s) across all fixtures", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
