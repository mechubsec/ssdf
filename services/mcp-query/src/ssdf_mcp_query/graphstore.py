# src/ssdf_mcp_query/graphstore.py
"""Read-only graph access seam over ClickHouse graph_nodes/graph_edges."""

from __future__ import annotations

import re
from typing import Protocol

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", re.IGNORECASE)

# F3 (MEC-167): ssdf_public.graph_nodes/graph_edges (infra/clickhouse/008_public_views.sql,
# M16a) project an explicit column allowlist that does NOT include name,
# identifiers or attrs -- those are sovereign-only. Every builder below must
# select only columns the target schema actually has, or ClickHouse fails
# every public-tier graph query with "Code 47: unknown column".
_SOVEREIGN_NODE_COLUMNS = "node_id, kind, name, identifiers, toString(first_seen) AS first_seen, toString(last_seen) AS last_seen, attrs"
_PUBLIC_NODE_COLUMNS = (
    "node_id, kind, toString(first_seen) AS first_seen, toString(last_seen) AS last_seen"
)
_SOVEREIGN_EDGE_COLUMNS = "edge_id, src_id, dst_id, edge_type, layer, toString(first_seen) AS first_seen, toString(last_seen) AS last_seen, confidence, attrs"
_PUBLIC_EDGE_COLUMNS = (
    "edge_id, src_id, dst_id, edge_type, layer, "
    "toString(first_seen) AS first_seen, toString(last_seen) AS last_seen, confidence"
)


def _node_columns(schema: str) -> str:
    return _PUBLIC_NODE_COLUMNS if schema == "ssdf_public" else _SOVEREIGN_NODE_COLUMNS


def _edge_columns(schema: str) -> str:
    return _PUBLIC_EDGE_COLUMNS if schema == "ssdf_public" else _SOVEREIGN_EDGE_COLUMNS


def _normalize_identifier(value: str) -> str:
    """Lowercase MAC-shaped lookups since MACs are stored lowercase; pass
    everything else (names, IPs, node_ids) through unchanged."""
    return value.lower() if _MAC_RE.match(value) else value


# `schema` is a fixed build-time constant ("ssdf" or "ssdf_public"), never user input.
def build_node_match_sql(value: str, tenant: str, schema: str = "ssdf") -> tuple[str, dict]:
    if schema == "ssdf_public":
        # F3: the public view has no `identifiers` column to match a raw MAC/IP
        # against -- a public caller can only already hold a pseudonymised
        # node_id (e.g. from a prior subgraph/topology_snapshot call).
        sql = (
            f"SELECT {_node_columns(schema)} FROM {schema}.graph_nodes FINAL "
            "WHERE tenant_id = {tenant:String} AND node_id = {val:String} "
            "ORDER BY last_seen DESC LIMIT 1"
        )
        return sql, {"tenant": tenant, "val": value}
    sql = (
        f"SELECT {_node_columns(schema)} FROM {schema}.graph_nodes FINAL "
        "WHERE tenant_id = {tenant:String} AND ("
        "node_id = {val:String} OR has(mapValues(identifiers), {val:String})) "
        "ORDER BY last_seen DESC LIMIT 1"
    )
    return sql, {"tenant": tenant, "val": _normalize_identifier(value)}


def build_subgraph_sql(
    since_iso: str,
    tenant: str,
    limit: int = 5000,
    schema: str = "ssdf",
    layers: list[str] | None = None,
) -> tuple[str, dict]:
    # The SELECT aliases `toString(last_seen) AS last_seen`. An UNQUALIFIED
    # `last_seen` in WHERE/ORDER BY binds to that String alias, not the real
    # DateTime column, turning the window filter into a lexical string compare
    # against `since_iso` ("...T...+00:00"). Those formats differ at offset 10
    # (' ' vs 'T'), so every row sharing a UTC date with the window start was
    # silently dropped — a same-day window returned 0 edges instead of all of
    # them, with no error. Qualify the column and parse the bound explicitly.
    # Layers are filtered here, not by the caller: other layers must not use up the cap.
    params: dict = {"tenant": tenant, "since": since_iso}
    layer_clause = ""
    if layers is not None:
        layer_clause = "AND layer IN {layers:Array(String)} "
        params["layers"] = layers
    sql = (
        f"SELECT {_edge_columns(schema)} FROM {schema}.graph_edges FINAL "
        "WHERE tenant_id = {tenant:String} "
        "AND graph_edges.last_seen >= parseDateTimeBestEffort({since:String}) "
        f"{layer_clause}"
        f"ORDER BY graph_edges.last_seen DESC LIMIT {int(limit)}"
    )
    return sql, params


def build_nodes_by_id_sql(
    node_ids: list[str], tenant: str, schema: str = "ssdf"
) -> tuple[str, dict]:
    sql = (
        f"SELECT {_node_columns(schema)} FROM {schema}.graph_nodes FINAL "
        "WHERE tenant_id = {tenant:String} AND node_id IN {ids:Array(String)}"
    )
    return sql, {"tenant": tenant, "ids": node_ids}


def build_nodes_by_attr_sql(
    role: str | None,
    kind: str | None,
    tenant: str,
    limit: int = 5000,
    schema: str = "ssdf",
) -> tuple[str, dict]:
    # Inventory selection by current node state (FINAL = latest version per
    # node_id), NOT edge-derived: firewall device_inventory nodes are isolated
    # (no edges), so an edge-first subgraph can never surface them. No time
    # window — "which devices are firewalls" is a current-state question, and a
    # node lingering stale (collector lull) is still part of the inventory.
    if role is not None and schema == "ssdf_public":
        # F3: `attrs` (where `role` lives) is sovereign-only and not projected
        # into ssdf_public.graph_nodes -- fail closed rather than emit SQL
        # that names a column the public view doesn't have.
        raise ValueError("role filter is unavailable on the public schema (no attrs column)")
    clauses = ["tenant_id = {tenant:String}"]
    params: dict = {"tenant": tenant}
    if role is not None:
        clauses.append("attrs['role'] = {role:String}")
        params["role"] = role
    if kind is not None:
        clauses.append("kind = {kind:String}")
        params["kind"] = kind
    sql = (
        f"SELECT {_node_columns(schema)} FROM {schema}.graph_nodes FINAL "
        "WHERE " + " AND ".join(clauses) + f" ORDER BY last_seen DESC LIMIT {int(limit)}"
    )
    return sql, params


class GraphStore(Protocol):
    def find_node(self, identifier: str) -> dict | None: ...
    # Both queries also return True when `limit` cut rows.
    def load_subgraph(
        self, since_iso: str, limit: int = 5000, layers: list[str] | None = None
    ) -> tuple[list[dict], list[dict], bool]: ...
    def nodes_by_attr(
        self, role: str | None = None, kind: str | None = None, limit: int = 5000
    ) -> tuple[list[dict], bool]: ...


def _collapse_superseded(rows: list[dict]) -> list[dict]:
    """Keep one row per named device: the freshest.

    graph_nodes is a ReplacingMergeTree keyed on node_id, so a device whose
    identity changes — a MAC-named node fusing with its inventory name, a rename —
    leaves its previous row behind until TTL expires it. Both rows carry the same
    name, so every consumer counted the device twice; live, 23 rows described 20
    devices.

    Deduping on identity rather than age is deliberate. A staleness filter would
    also hide a device that genuinely stopped reporting, and surfacing exactly that
    is what ingest_status exists for. An unnamed row cannot be matched to another,
    so it is passed through untouched rather than silently dropped.
    """
    freshest: dict[str, dict] = {}
    passthrough: list[dict] = []
    for row in rows:
        name = row.get("name") or ""
        if not name:
            passthrough.append(row)
            continue
        current = freshest.get(name)
        if current is None or row.get("last_seen", "") > current.get("last_seen", ""):
            freshest[name] = row
    return [*freshest.values(), *passthrough]


class ClickHouseGraphStore:
    """GraphStore backed by ClickHouse (the swappable storage seam)."""

    def __init__(self, ch_client, tenant: str = "t_main", schema: str = "ssdf"):
        self._ch = ch_client
        self._tenant = tenant
        self._schema = schema

    def find_node(self, identifier: str) -> dict | None:
        sql, params = build_node_match_sql(identifier, self._tenant, schema=self._schema)
        rows = self._ch.run(sql, params)["rows"]
        return rows[0] if rows else None

    def load_subgraph(
        self, since_iso: str, limit: int = 5000, layers: list[str] | None = None
    ) -> tuple[list[dict], list[dict], bool]:
        """Newest `limit` edges (of `layers`, else all) and their nodes; True if older were cut."""
        # One extra row tells a cut result from one that exactly fills the cap.
        edge_sql, edge_params = build_subgraph_sql(
            since_iso, self._tenant, limit + 1, schema=self._schema, layers=layers
        )
        rows = self._ch.run(edge_sql, edge_params)["rows"]
        edges = rows[:limit]
        node_ids = sorted({e["src_id"] for e in edges} | {e["dst_id"] for e in edges})
        nodes: list[dict] = []
        if node_ids:
            node_sql, node_params = build_nodes_by_id_sql(
                node_ids, self._tenant, schema=self._schema
            )
            nodes = self._ch.run(node_sql, node_params)["rows"]
        return nodes, edges, len(rows) > limit

    def nodes_by_attr(
        self, role: str | None = None, kind: str | None = None, limit: int = 5000
    ) -> tuple[list[dict], bool]:
        """Inventory nodes by attribute; True if the row cap cut any."""
        sql, params = build_nodes_by_attr_sql(
            role, kind, self._tenant, limit + 1, schema=self._schema
        )
        rows = self._ch.run(sql, params)["rows"]
        # Judged on raw rows: collapsing duplicates can shrink a cut result below the cap.
        return _collapse_superseded(rows[:limit]), len(rows) > limit
