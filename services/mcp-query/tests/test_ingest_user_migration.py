"""031_ingest_user.sql, the listeners drop-in and the Vector auth comment."""

from __future__ import annotations

import pathlib
import re
import xml.etree.ElementTree as ET

INFRA = pathlib.Path(__file__).resolve().parents[3] / "infra"


def test_ingest_user_gets_exactly_the_four_grants():
    sql = (INFRA / "clickhouse" / "031_ingest_user.sql").read_text()
    assert "BY '${INGEST_PW}'" in sql
    assert re.findall(r"^GRANT (.+) TO ssdf_ingest;$", sql, re.M) == [
        "INSERT ON ssdf.events",
        "INSERT ON ssdf.host_logs",
        "INSERT ON ssdf.host_log_lines",
        "SELECT(host, source) ON ssdf.host_log_lines",
    ]
    assert sql.count("GRANT ") == 4


def test_listeners_drop_in_removes_unused_ports():
    root = ET.parse(INFRA / "clickhouse" / "config.d" / "zz-ssdf-listeners.xml").getroot()
    assert {(child.tag, child.get("remove")) for child in root} == {
        ("mysql_port", "1"),
        ("postgresql_port", "1"),
        ("interserver_http_port", "1"),
    }


def test_vector_documents_ingest_auth_without_interpolating_it():
    config = (INFRA / "vector" / "vector.toml").read_text()
    assert '#   user = "ssdf_ingest"' in config
    # Vector expands dollar-brace references even in comments, and fails when unset.
    assert "${CH_INGEST_PASSWORD" not in config
