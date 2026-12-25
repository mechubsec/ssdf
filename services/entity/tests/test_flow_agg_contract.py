"""Run the entity flow aggregate against a REAL ClickHouse.

``sum()`` over an all-NULL group returns NULL. That is server semantics, which a
stubbed unit test cannot see.
"""

from __future__ import annotations

import datetime as dt
import os

import pytest

pytestmark = pytest.mark.contract

clickhouse_connect = pytest.importorskip("clickhouse_connect")

from ssdf_entity.chwriter import build_flow_agg_sql  # noqa: E402
from ssdf_entity.resolve_entities import resolve_entities  # noqa: E402

TENANT = "t_flowagg_entity"


@pytest.fixture(scope="module")
def raw():
    """A writable, seeded driver client, or skip when no contract ClickHouse is offered."""
    host = os.environ.get("CH_CONTRACT_HOST")
    if not host:
        pytest.skip("set CH_CONTRACT_HOST to run the SQL contract suite")
    client = clickhouse_connect.get_client(
        host=host,
        port=int(os.environ.get("CH_CONTRACT_PORT", "8123")),
        username=os.environ.get("CH_CONTRACT_USER", "default"),
        password=os.environ.get("CH_CONTRACT_PASSWORD", ""),
        database="ssdf",
    )
    client.command(f"DELETE FROM ssdf.events WHERE tenant_id = '{TENANT}'")
    # tz-AWARE: a naive value is reinterpreted in the server's zone on insert.
    now = dt.datetime.now(dt.timezone.utc)
    client.insert(
        "ssdf.events",
        [
            [now, TENANT, "203.0.113.1", "203.0.113.2", "unifi", None],
            [now, TENANT, "203.0.113.3", "203.0.113.4", "juniper", None],
            [now, TENANT, "203.0.113.3", "203.0.113.4", "juniper", 100],
        ],
        column_names=[
            "timestamp",
            "tenant_id",
            "source_ip",
            "destination_ip",
            "event_provider",
            "network_bytes",
        ],
    )
    return client


def _rows(raw) -> list[dict]:
    """The flow aggregate for this module's tenant, keyed by column name."""
    sql, params = build_flow_agg_sql(24, TENANT)
    result = raw.query(sql, parameters=params)
    return [dict(zip(result.column_names, row)) for row in result.result_rows]


def test_all_null_group_sums_to_zero(raw):
    row = next(r for r in _rows(raw) if r["src_ip"] == "203.0.113.1")
    assert row["bytes"] == 0


def test_mixed_group_keeps_real_total(raw):
    row = next(r for r in _rows(raw) if r["src_ip"] == "203.0.113.3")
    assert (row["bytes"], row["flows"]) == (100, 2)


def test_resolver_survives_a_flow_without_bytes(raw):
    _, edges = resolve_entities(_rows(raw), [], TENANT)
    totals = {e["attrs"]["bytes"] for e in edges if e["edge_type"] == "communicated_with"}
    assert totals == {"0", "100"}
