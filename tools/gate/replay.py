#!/usr/bin/env python3
"""Replay adapter fixtures through the descriptor's declared assertions.

The static gate proves that extraction paths resolve in the mint fixture. This
command goes one step further: it checks that each operation's recorded request
matches the descriptor and that the recorded response actually satisfies the
descriptor's assertions. A descriptor that asserts `$.success == true` but has
a fixture with `success: false` fails here instead of on a live rotation.

SQL probes are skipped: they need a database, not a fixture response. The
executor layer owns those, and the VM E2E covers the bundled SQL adapter.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gate import eval_path, load_descriptor  # noqa: E402


def fail(msg: str) -> None:
    raise SystemExit(f"replay: {msg}")


def path_matches(fixture_path: str, descriptor_path: str) -> bool:
    """Compare a concrete fixture path to a descriptor path with interpolations."""
    a = [s for s in fixture_path.split("/") if s]
    b = [s for s in descriptor_path.split("/") if s]
    if len(a) != len(b):
        return False
    return all(sb.startswith("${") or sa == sb for sa, sb in zip(a, b))


def replay_one(path: Path) -> dict:
    doc = load_descriptor(path)
    ops = doc.get("operations") or {}
    fixture_dir = path.parent / "fixtures"
    replayed = []

    for name in ("mint", "test", "retire"):
        op = ops.get(name)
        if not isinstance(op, dict):
            continue
        http = op.get("http")
        fixture_path = fixture_dir / f"{name}.json"
        if not fixture_path.is_file():
            fail(f"{path}: fixtures/{name}.json missing")
        try:
            fix = json.loads(fixture_path.read_text(encoding="utf-8"))
        except Exception as exc:
            fail(f"{fixture_path}: invalid json: {exc}")

        if http:
            parsed = urlparse(str(http.get("url", "")))
            matcher = fix.get("request_match") or {}
            if matcher.get("method") and matcher["method"] != str(http.get("method", "")).upper():
                fail(f"{path}: {name} fixture method {matcher['method']} != descriptor {http.get('method')}")
            if matcher.get("host") and matcher["host"] != parsed.hostname:
                fail(f"{path}: {name} fixture host {matcher['host']} != descriptor {parsed.hostname}")
            if matcher.get("path") and not path_matches(str(matcher["path"]), parsed.path):
                fail(f"{path}: {name} fixture path {matcher['path']} != descriptor {parsed.path}")

        response = fix.get("response") or {}
        status = response.get("status")
        if http and not isinstance(status, int):
            fail(f"{path}: {name} fixture response.status must be an integer")

        assertions = op.get("assert") or []
        for assertion in assertions:
            if not isinstance(assertion, dict):
                fail(f"{path}: {name} assertion is not an object")
            if "probe" in assertion:
                continue  # SQL probes need a live database
            allowed = assertion.get("allow_status") or []
            ok_status = (
                True
                if not http
                else 200 <= status < 300 or status in allowed
            )
            if not ok_status:
                fail(f"{path}: {name} fixture status {status} fails assertion {assertion}")
            if "path" in assertion and "equals" in assertion:
                actual = eval_path(response.get("body"), assertion["path"])
                if actual != assertion["equals"]:
                    fail(
                        f"{path}: {name} assertion {assertion['path']} = {actual!r}, "
                        f"want {assertion['equals']!r}"
                    )
            elif "path" in assertion and "exists" in assertion:
                actual = eval_path(response.get("body"), assertion["path"])
                if (actual is not None) != bool(assertion["exists"]):
                    fail(
                        f"{path}: {name} assertion {assertion['path']} exists = "
                        f"{actual is not None}, want {assertion['exists']}"
                    )

        replayed.append(name)

    return {"descriptor": str(path), "replayed": replayed, "ok": True}


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if not args:
        print("usage: replay.py <descriptor.yaml>...", file=sys.stderr)
        return 2
    results = [replay_one(Path(a)) for a in args]
    print(json.dumps({"results": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
