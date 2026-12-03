from pathlib import Path

import yaml
import jsonschema

from gate import load_schema

REPO = Path(__file__).resolve().parents[2]


def test_auth_override_can_name_a_header():
    """Datadog validates a minted key with DD-API-KEY, not Authorization."""
    doc = yaml.safe_load((REPO / "adapters/cloudflare-api-token/1.2.0.yaml").read_text())
    doc["operations"]["test"]["http"]["auth_override"] = {
        "primitive": "api_key_header",
        "credential_source": "minted_credential",
        "header_name": "DD-API-KEY",
    }
    jsonschema.validate(doc, load_schema())
