import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replay import replay_one  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


def test_replay_accepts_all_shipped_descriptors():
    for path in sorted((REPO / "adapters").glob("*/*.yaml")):
        result = replay_one(path)
        assert result["ok"] is True
        assert "mint" in result["replayed"]
        assert "test" in result["replayed"]


def test_replay_rejects_false_assertion(tmp_path):
    src = REPO / "adapters" / "cloudflare-api-token"
    dst = tmp_path / "cloudflare-api-token"
    shutil.copytree(src, dst)
    fixture = dst / "fixtures" / "test.json"
    data = json.loads(fixture.read_text())
    data["response"]["body"]["success"] = False
    fixture.write_text(json.dumps(data))

    with pytest.raises(SystemExit, match="assertion"):
        replay_one(dst / "1.2.0.yaml")


def test_replay_rejects_method_mismatch(tmp_path):
    src = REPO / "adapters" / "cloudflare-api-token"
    dst = tmp_path / "cloudflare-api-token"
    shutil.copytree(src, dst)
    fixture = dst / "fixtures" / "mint.json"
    data = json.loads(fixture.read_text())
    data["request_match"]["method"] = "GET"
    fixture.write_text(json.dumps(data))

    with pytest.raises(SystemExit, match="method"):
        replay_one(dst / "1.2.0.yaml")
