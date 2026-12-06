#!/usr/bin/env python3
"""Reference MIME oracle using Python's standard library email package.

Usage:
  python_email.py <file>      Parse a single message file and print JSON tree.
  python_email.py             Read a single message from stdin and print JSON tree.
  python_email.py --batch     Read JSON lines {"b64":"..."} from stdin and write
                              {"ok":true,"tree":{...}} per line to stdout.
"""

import base64
import email
import email.policy
import hashlib
import json
import re
import sys

_UNFOLD_RE = re.compile(r"\r?\n([ \t])")


def extract_headers(msg):
    out = []
    for name, raw_val in msg.raw_items():
        unfolded = _UNFOLD_RE.sub(r"\1", raw_val)
        # Preserve exact non-UTF-8 header bytes (stored by Python's email parser
        # via surrogateescape) by base64-encoding the raw byte sequence.
        raw_bytes = unfolded.encode("utf-8", "surrogateescape")
        out.append([name, base64.b64encode(raw_bytes).decode("ascii")])
    return out


def snapshot(msg):
    defects = [type(d).__name__ for d in getattr(msg, "defects", [])]
    hdrs = extract_headers(msg)
    if msg.is_multipart():
        children = [snapshot(p) for p in msg.get_payload()]
        out = {
            "kind": "multipart",
            "content_type": msg.get("Content-Type", ""),
            "headers": hdrs,
            "children": children,
        }
        if defects:
            out["defects"] = defects
        return out

    payload = msg.get_payload(decode=True)
    if payload is None:
        payload = b""
    digest = hashlib.sha256(payload).hexdigest()
    out = {
        "kind": "leaf",
        "content_type": msg.get("Content-Type", ""),
        "headers": hdrs,
        "decoded_sha256": digest,
    }
    if defects:
        out["defects"] = defects
    return out


def parse_raw(raw):
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    return snapshot(msg)


def run_batch():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            raw = base64.b64decode(req["b64"])
            tree = parse_raw(raw)
            sys.stdout.write(json.dumps({"ok": True, "tree": tree}) + "\n")
        except Exception as e:
            sys.stdout.write(json.dumps({"ok": False, "err": str(e)}) + "\n")
        sys.stdout.flush()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--batch":
        run_batch()
        return

    if len(sys.argv) > 1:
        with open(sys.argv[1], "rb") as f:
            raw = f.read()
    else:
        raw = sys.stdin.buffer.read()

    print(json.dumps(parse_raw(raw)))


if __name__ == "__main__":
    main()
