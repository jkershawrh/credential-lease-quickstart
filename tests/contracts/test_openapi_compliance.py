"""Contract test stub — implement against contracts/openapi/credential-lease-quickstart.yaml."""

from pathlib import Path

import yaml

CONTRACT = (
    Path(__file__).resolve().parents[2]
    / "contracts" / "openapi" / "credential-lease-quickstart.yaml"
)


def test_openapi_loads():
    with open(CONTRACT) as handle:
        contract = yaml.safe_load(handle)
    assert contract["openapi"].startswith("3.")


def test_contract_declares_value_refusal_and_risk_order():
    with open(CONTRACT) as handle:
        contract = yaml.safe_load(handle)
    register = contract["paths"]["/api/v1/leases"]["post"]["responses"]["400"]["description"]
    assert "value" in register.lower()
    report = contract["paths"]["/api/v1/leases"]["get"]["description"]
    assert "UNKNOWN_EXPIRY" in report
