import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attest  # noqa: E402

SEED = "11" * 32


@pytest.fixture
def registry_env(tmp_path, monkeypatch):
    monkeypatch.setenv("REGISTRY_SIGNING_KEY", SEED)
    registry = tmp_path / "registry.json"
    registry.write_text(
        json.dumps(
            {
                "spec_version": 1,
                "adapters": [
                    {
                        "id": "demo",
                        "versions": [
                            {
                                "version": "1.0.0",
                                "status": "listed",
                                "content_hash": "sha256:" + "ab" * 32,
                            }
                        ],
                    }
                ],
            }
        )
    )
    monkeypatch.setattr(attest, "REPO_ROOT", tmp_path)
    (tmp_path / "adapters" / "demo").mkdir(parents=True)
    return registry


def test_sign_then_verify(registry_env):
    attest.cmd_sign(
        type("A", (), {"registry": str(registry_env), "approver": "reviewer", "pr": "42"})()
    )
    attest.cmd_verify(type("A", (), {"registry": str(registry_env)})())


def test_verify_rejects_hash_mismatch(registry_env):
    attest.cmd_sign(
        type("A", (), {"registry": str(registry_env), "approver": "reviewer", "pr": "42"})()
    )
    path = attest.attestation_path("demo", "1.0.0")
    data = json.loads(path.read_text())
    data["content_hash"] = "sha256:" + "cd" * 32
    path.write_text(json.dumps(data))
    with pytest.raises(SystemExit, match="hash mismatch"):
        attest.cmd_verify(type("A", (), {"registry": str(registry_env)})())


def test_verify_rejects_missing_attestation(registry_env):
    with pytest.raises(SystemExit, match="no approval attestation"):
        attest.cmd_verify(type("A", (), {"registry": str(registry_env)})())
