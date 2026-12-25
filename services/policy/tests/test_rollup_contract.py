"""Run both rollups against a REAL ClickHouse.

Whether the server can parse a bound parameter, and what an insert stores, are
server semantics that the stubbed unit tests cannot see.
"""

from __future__ import annotations

import datetime as dt
import os

import pytest

pytestmark = pytest.mark.contract

clickhouse_connect = pytest.importorskip("clickhouse_connect")

from ssdf_policy import flow_tuples_rollup, rule_usage_rollup  # noqa: E402

TENANT = "t_rollup_contract"
NOW = dt.datetime.now(dt.timezone.utc)
HOUR = NOW.replace(minute=0, second=0, microsecond=0)
DAY = HOUR.replace(hour=0)


@pytest.fixture(scope="module")
def raw():
    """A writable driver client, or skip when no contract ClickHouse is offered."""
    host = os.environ.get("CH_CONTRACT_HOST")
    if not host:
        pytest.skip("set CH_CONTRACT_HOST to run the SQL contract suite")
    return clickhouse_connect.get_client(
        host=host,
        port=int(os.environ.get("CH_CONTRACT_PORT", "8123")),
        username=os.environ.get("CH_CONTRACT_USER", "default"),
        password=os.environ.get("CH_CONTRACT_PASSWORD", ""),
        database="ssdf",
    )


def _seed(raw, times: list[dt.datetime]) -> None:
    """Replace this module's rows with one 100-byte flow per time."""
    for table in ("events", "rule_usage_hourly", "flow_tuples_daily"):
        raw.command(f"DELETE FROM ssdf.{table} WHERE tenant_id = '{TENANT}'")
    raw.insert(
        "ssdf.events",
        [
            [t, TENANT, "juniper", "flow_session_close", "allow-web", "203.0.113.1", 100]
            for t in times
        ],
        column_names=[
            "timestamp",
            "tenant_id",
            "event_provider",
            "event_action",
            "rule_name",
            "source_ip",
            "network_bytes",
        ],
    )


def _stored(raw, columns: str, table: str) -> list[tuple]:
    where = f"FROM ssdf.{table} FINAL WHERE tenant_id = '{TENANT}'"
    return [tuple(r) for r in raw.query(f"SELECT {columns} {where} ORDER BY 1").result_rows]


def test_rule_usage_rolls_up_complete_hours_only(raw):
    minute = dt.timedelta(minutes=1)
    bucket = HOUR - dt.timedelta(hours=1)
    # In the window: its first instant and its last minute. Outside: either side of it.
    _seed(raw, [bucket, HOUR - minute, HOUR, bucket - minute])
    for _ in range(2):  # a repeat overwrites instead of adding up
        rule_usage_rollup.run_once(raw, NOW, lookback_hours=1)
    columns = "toUnixTimestamp(bucket_start), rule_name, sessions, bytes"
    assert _stored(raw, columns, "rule_usage_hourly") == [
        (int(bucket.timestamp()), "allow-web", 2, 200)
    ]


def test_flow_tuples_roll_up_complete_days_only(raw):
    minute = dt.timedelta(minutes=1)
    day = DAY - dt.timedelta(days=1)
    _seed(raw, [day, DAY - minute, DAY, day - minute])
    for _ in range(2):
        flow_tuples_rollup.run_once(raw, NOW, lookback_days=1)
    columns = (
        "day, sessions, bytes, toUnixTimestamp(first_seen), toUnixTimestamp(last_seen),"
        " logged_rules, dst_ip_eff"
    )
    assert _stored(raw, columns, "flow_tuples_daily") == [
        (
            day.date(),
            2,
            200,
            int(day.timestamp()),
            int((DAY - minute).timestamp()),
            ["allow-web"],
            None,
        )
    ]
