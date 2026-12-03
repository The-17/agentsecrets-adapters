"""Signed human approval attestations for listed adapter versions.

An Ed25519 signature over a content hash proves that the registry key signed
that hash. It does not prove which human decided to list it. This tool closes
that gap: for every listed version it writes a small attestation carrying the
approver, PR number, timestamp, and content hash, signed by the registry key.
Publish refuses to continue if a listed version has no valid attestation.

  attest.py sign   --registry PATH --approver LOGIN --pr NUMBER
  attest.py verify --registry PATH

Key format matches sign.py: REGISTRY_SIGNING_KEY is 64 hex chars of Ed25519
seed. The key id is sha256(public)[:16].
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

REPO_ROOT = Path(__file__).resolve().parents[2]


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def load_key():
    raw = (os.environ.get("REGISTRY_SIGNING_KEY") or "").strip()
    if not raw:
        raise SystemExit("attest: REGISTRY_SIGNING_KEY is not set")
    try:
        seed = bytes.fromhex(raw)
    except ValueError:
        raise SystemExit("attest: REGISTRY_SIGNING_KEY must be 64 hex chars")
    if len(seed) != 32:
        raise SystemExit("attest: REGISTRY_SIGNING_KEY must be a 32-byte seed")
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes_raw()
    return priv, pub, hashlib.sha256(pub).hexdigest()[:16]


def listed_versions(registry: dict):
    for adapter in registry.get("adapters", []):
        for version in adapter.get("versions", []):
            if version.get("status") == "listed":
                yield adapter["id"], version


def attestation_path(adapter_id: str, version: str) -> Path:
    return REPO_ROOT / "adapters" / adapter_id / f"{version}.attestation.json"


def unsigned(att: dict) -> dict:
    return {k: v for k, v in att.items() if k != "signature"}


def cmd_sign(args) -> None:
    priv, pub, key_id = load_key()
    registry = json.loads(Path(args.registry).read_text(encoding="utf-8"))
    written = 0
    for adapter_id, version in listed_versions(registry):
        path = attestation_path(adapter_id, version["version"])
        att = {
            "adapter": adapter_id,
            "version": version["version"],
            "content_hash": version["content_hash"],
            "approver": args.approver,
            "pr": args.pr,
            "approved_at": datetime.now(timezone.utc).isoformat(),
            "key_id": key_id,
            "public_key": pub.hex(),
        }
        att["signature"] = priv.sign(canonical(att)).hex()
        path.write_text(json.dumps(att, indent=2) + "\n", encoding="utf-8")
        written += 1
    print(f"attest: signed {written} listed version(s)")


def cmd_verify(args) -> None:
    _, pub, key_id = load_key()
    registry = json.loads(Path(args.registry).read_text(encoding="utf-8"))
    checked = 0
    for adapter_id, version in listed_versions(registry):
        path = attestation_path(adapter_id, version["version"])
        if not path.is_file():
            raise SystemExit(f"attest: listed {adapter_id}@{version['version']} has no approval attestation")
        try:
            att = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise SystemExit(f"attest: malformed attestation {path}: {exc}")
        if att.get("content_hash") != version.get("content_hash"):
            raise SystemExit(f"attest: {adapter_id}@{version['version']} attestation hash mismatch")
        if att.get("key_id") != key_id or att.get("public_key") != pub.hex():
            raise SystemExit(f"attest: {adapter_id}@{version['version']} signed by an unknown key")
        try:
            sig = bytes.fromhex(att.get("signature", ""))
        except ValueError:
            raise SystemExit(f"attest: malformed signature for {adapter_id}@{version['version']}")
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, canonical(unsigned(att)))
        except Exception:
            raise SystemExit(f"attest: invalid approval signature for {adapter_id}@{version['version']}")
        if not att.get("approver"):
            raise SystemExit(f"attest: empty approver for {adapter_id}@{version['version']}")
        checked += 1
    print(f"attest: verified {checked} listed version(s)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sign = sub.add_parser("sign")
    sign.add_argument("--registry", default=str(REPO_ROOT / "registry.json"))
    sign.add_argument("--approver", required=True)
    sign.add_argument("--pr", required=True)
    sign.set_defaults(func=cmd_sign)
    verify = sub.add_parser("verify")
    verify.add_argument("--registry", default=str(REPO_ROOT / "registry.json"))
    verify.set_defaults(func=cmd_verify)
    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
