from ssdf_topo.resolver.flows import build_flow_agg_sql, flow_to_edges


def test_flow_agg_sql_groups_and_windows():
    sql, params = build_flow_agg_sql(window_hours=24, tenant="t_main")
    assert "FROM ssdf.events" in sql
    assert "GROUP BY" in sql
    assert "source_ip" in sql and "destination_ip" in sql
    assert "sum(ifNull(network_bytes, 0))" in sql
    assert params["tenant"] == "t_main"
    assert "{window_hours:UInt32}" in sql or "INTERVAL" in sql


def test_flow_to_edges_emits_talked_to_and_governed_by():
    agg = [
        {
            "src_ip": "10.64.0.5",
            "dst_ip": "10.64.0.9",
            "bytes": 4096,
            "flows": 3,
            "rule_name": "allow-web",
            "zones": [("fw1.example.com", "trust", "untrust", "10.64.0.9")],
            "provider": "juniper",
            "first_seen": "2026-06-07T00:00:00+00:00",
            "last_seen": "2026-06-07T01:00:00+00:00",
        }
    ]
    edges = flow_to_edges(agg, tenant="t_main")
    types = {e["edge_type"] for e in edges}
    assert "talked_to" in types and "governed_by" in types and "member_of" in types
    talked = next(e for e in edges if e["edge_type"] == "talked_to")
    assert talked["attrs"]["bytes"] == "4096" and talked["layer"] == "flow"


def test_zone_membership_is_per_firewall_local_only_and_merged():
    def row(src_ip, dst_ip, zones, seen):
        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "zones": zones,
            "first_seen": seen,
            "last_seen": seen,
        }

    zones = [
        ("fw1.example.com", "trust", "untrust", "8.8.8.8"),
        ("fw2", "lan", "", "8.8.8.8"),
        ("", "trust", "untrust", "8.8.8.8"),  # unknown firewall
    ]
    edges = flow_to_edges(
        [
            row("10.64.0.5", "8.8.8.8", zones, "2026-06-07 02:00:00"),
            row("10.64.0.5", "1.1.1.1", zones[:1], "2026-06-07 01:00:00"),
            # DNAT: the egress zone holds the translated address, not the public one.
            row(
                "1.1.1.1",
                "8.8.4.4",
                [("fw1", "untrust", "dmz", "10.64.0.80")],
                "2026-06-07 03:00:00",
            ),
        ],
        tenant="t_main",
    )
    members = [e for e in edges if e["edge_type"] == "member_of"]
    assert {(e["attrs"]["ip"], e["attrs"]["device"], e["attrs"]["zone"]) for e in members} == {
        ("10.64.0.5", "fw1", "trust"),
        ("10.64.0.5", "fw2", "lan"),
        ("10.64.0.80", "fw1", "dmz"),
    }
    merged = next(
        e for e in members if e["attrs"]["device"] == "fw1" and e["attrs"]["zone"] == "trust"
    )
    assert (merged["first_seen"], merged["last_seen"]) == (
        "2026-06-07 01:00:00",
        "2026-06-07 02:00:00",
    )
    assert {e["layer"] for e in members} == {"segment"}
