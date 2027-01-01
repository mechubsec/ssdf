# src/ssdf_topo/resolver/flows.py
"""Aggregate ssdf.events into flow edges (talked_to / governed_by / zone member_of)."""

from __future__ import annotations

import ipaddress

from ..models import (
    node_id,
    edge_id,
    HOST,
    SEGMENT,
    RULE,
    TALKED_TO,
    GOVERNED_BY,
    MEMBER_OF,
)


def build_flow_agg_sql(window_hours: int, tenant: str) -> tuple[str, dict]:
    sql = (
        "SELECT toString(source_ip) AS src_ip, toString(destination_ip) AS dst_ip, "
        "sum(ifNull(network_bytes, 0)) AS bytes, count() AS flows, "
        "any(rule_name) AS rule_name, any(event_provider) AS provider, "
        # Per logging firewall. The destination is the post-DNAT address on Junos,
        # the one that actually sits behind the egress zone.
        "groupUniqArray((observer_hostname, observer_ingress_zone, observer_egress_zone, "
        "if(event_provider = 'juniper' AND ext['nat-destination-address'] NOT IN ('', '0.0.0.0'), "
        "ext['nat-destination-address'], toString(destination_ip)))) AS zones, "
        "toString(min(timestamp)) AS first_seen, toString(max(timestamp)) AS last_seen "
        "FROM ssdf.events "
        "WHERE tenant_id = {tenant:String} "
        "AND timestamp >= now() - INTERVAL {window_hours:UInt32} HOUR "
        "AND source_ip IS NOT NULL AND destination_ip IS NOT NULL "
        "GROUP BY src_ip, dst_ip"
    )
    return sql, {"tenant": tenant, "window_hours": window_hours}


def _device_name(hostname: str) -> str:
    """First DNS label, case kept, so a PAN-OS FQDN matches the collectors' device name."""
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return hostname.split(".", 1)[0]
    return hostname


def _is_local(ip: str) -> bool:
    """True for a non-global unicast address; internet hosts get no zone membership."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (address.is_global or address.is_multicast)


def _zone_edges(row: dict, tenant: str, members: dict[str, dict]) -> None:
    """Merge this flow row's host -> zone segment memberships into `members`."""
    first, last = row["first_seen"], row["last_seen"]
    for hostname, ingress_zone, egress_zone, dst_ip in row.get("zones") or ():
        device = _device_name(hostname)
        if not device:
            continue
        for ip, zone in ((row["src_ip"], ingress_zone), (dst_ip, egress_zone)):
            if not zone or not _is_local(ip):
                continue
            host = node_id(tenant, HOST, f"ip:{ip}")
            segment = node_id(tenant, SEGMENT, f"zone:{device}:{zone}")
            eid = edge_id(tenant, host, segment, MEMBER_OF, "segment")
            edge = members.get(eid)
            if edge:
                edge["first_seen"] = min(edge["first_seen"], first)
                edge["last_seen"] = max(edge["last_seen"], last)
                continue
            members[eid] = {
                "edge_id": eid,
                "tenant_id": tenant,
                "src_id": host,
                "dst_id": segment,
                "edge_type": MEMBER_OF,
                "layer": "segment",
                "first_seen": first,
                "last_seen": last,
                "confidence": 1.0,
                "attrs": {"ip": ip, "device": device, "zone": zone, "evidence": "ssdf.events"},
            }


def flow_to_edges(agg: list[dict], tenant: str) -> list[dict]:
    edges: list[dict] = []
    members: dict[str, dict] = {}
    for row in agg:
        src = node_id(tenant, HOST, f"ip:{row['src_ip']}")
        dst = node_id(tenant, HOST, f"ip:{row['dst_ip']}")
        first, last = row["first_seen"], row["last_seen"]
        rule = str(row.get("rule_name") or "")
        provider = str(row.get("provider") or "")
        talked = {
            "edge_id": edge_id(tenant, src, dst, TALKED_TO, "flow"),
            "tenant_id": tenant,
            "src_id": src,
            "dst_id": dst,
            "edge_type": TALKED_TO,
            "layer": "flow",
            "first_seen": first,
            "last_seen": last,
            "confidence": 1.0,
            "attrs": {
                "bytes": str(row.get("bytes", 0)),
                "flows": str(row.get("flows", 0)),
                "provider": provider,
                "evidence": "ssdf.events",
            },
        }
        edges.append(talked)
        if rule:
            rule_node = node_id(tenant, RULE, f"{provider}:{rule}")
            edges.append(
                {
                    "edge_id": edge_id(tenant, talked["edge_id"], rule_node, GOVERNED_BY, "flow"),
                    "tenant_id": tenant,
                    "src_id": talked["edge_id"],
                    "dst_id": rule_node,
                    "edge_type": GOVERNED_BY,
                    "layer": "flow",
                    "first_seen": first,
                    "last_seen": last,
                    "confidence": 1.0,
                    "attrs": {"rule_name": rule, "evidence": "ssdf.events"},
                }
            )
        _zone_edges(row, tenant, members)
    return edges + list(members.values())
