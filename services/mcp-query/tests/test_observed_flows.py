"""observed_flows: argument handling and response shape (no ClickHouse)."""

import pytest

from ssdf_mcp_query.builders import BuilderError, build_observed_flows
from ssdf_mcp_query.tools import Tools


def test_cidr_and_clamps_are_bound_as_params():
    sql, params = build_observed_flows(
        src="192.0.2.77/24", dst="198.51.100.9", transport="TCP", since_days=500, limit=9999
    )
    assert (params["src_lo"], params["src_hi"]) == ("192.0.2.0", "192.0.2.255")
    assert params["dst_lo"] == params["dst_hi"] == "198.51.100.9"
    assert (params["transport"], params["days"]) == ("tcp", 90)
    assert sql.endswith("LIMIT 1001")
    assert "192.0.2" not in sql


@pytest.mark.parametrize(
    "kwargs", [{"src": "2001:db8::1"}, {"dst": "x' OR 1=1"}, {"port": 65536}, {"port": -1}]
)
def test_bad_arguments_are_rejected(kwargs):
    with pytest.raises(BuilderError):
        build_observed_flows(**kwargs)


class _Client:
    def __init__(self, flows):
        self._flows = flows

    def run(self, sql, params=None):
        rows = [{"through": "2026-01-02"}] if "maxOrNull" in sql else [dict(r) for r in self._flows]
        return {"columns": [], "rows": rows, "row_count": len(rows)}


def test_response_truncates_and_marks_log_text_untrusted():
    row = {"observer": "fw", "ingress_zone": "trust", "egress_zone": "dmz", "app": "a\x00b"}
    result = Tools(_Client([row, row, row])).observed_flows(limit=2)
    assert result["row_count"] == len(result["flows"]) == 2
    assert result["truncated"] is True
    assert result["through"] == "2026-01-02"
    assert result["flows"][0]["app"] == {"value": "ab", "truncated": False, "untrusted": True}


def test_invalid_argument_returns_validation_error():
    assert Tools(_Client([])).observed_flows(port="nope")["error"] == "validation"
