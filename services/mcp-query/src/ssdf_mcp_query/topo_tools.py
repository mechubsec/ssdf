# src/ssdf_mcp_query/topo_tools.py
"""Read-only topology query tools: load subgraph from GraphStore, traverse in memory."""

from __future__ import annotations

import datetime as _dt
import functools

import networkx as nx

DEFAULT_WINDOW_HOURS = 24
MAX_NODES = 5000


def _since(hours: int) -> str:
    return (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=hours)).isoformat(
        timespec="milliseconds"
    )


def _stamped(tool):
    """Add `as_of` (when the read started) and default `truncated` to every response."""

    @functools.wraps(tool)
    def wrapper(*args, **kwargs) -> dict:
        as_of = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds")
        return {"truncated": False, **tool(*args, **kwargs), "as_of": as_of}

    return wrapper


class TopoTools:
    """Stateless topology tool surface bound to a GraphStore."""

    def __init__(self, store, default_window_hours: int = DEFAULT_WINDOW_HOURS):
        self._store = store
        self._window = default_window_hours

    def _build(self, since_hours: int) -> tuple[nx.MultiDiGraph, dict, list[dict], bool]:
        nodes, edges, truncated = self._store.load_subgraph(_since(since_hours), limit=MAX_NODES)
        node_by_id = {n["node_id"]: n for n in nodes}
        graph = nx.MultiDiGraph()
        for n in nodes:
            graph.add_node(n["node_id"], **n)
        for e in edges:
            graph.add_edge(e["src_id"], e["dst_id"], key=e["edge_id"], **e)
        return graph, node_by_id, edges, truncated

    def _undirected_layer(self, graph: nx.MultiDiGraph, layers: set[str]) -> nx.Graph:
        ug = nx.Graph()
        ug.add_nodes_from(graph.nodes(data=True))
        for u, v, data in graph.edges(data=True):
            if data.get("layer") in layers:
                ug.add_edge(u, v, **data)
        return ug

    @_stamped
    def get_entity(self, identifier: str) -> dict:
        node = self._store.find_node(identifier)
        if not node:
            return {"error": "not_found", "detail": f"no entity matches '{identifier}'"}
        return {"node": node}

    @_stamped
    def locate(self, identifier: str) -> dict:
        node = self._store.find_node(identifier)
        if not node:
            return {"error": "not_found", "detail": f"no entity matches '{identifier}'"}
        graph, _, _, truncated = self._build(self._window)
        nid = node["node_id"]
        result = {
            "entity": nid,
            "name": node.get("name", ""),
            "attached_to": None,
            "port": None,
            "vlan": None,
            "via": None,
            "truncated": truncated,
        }
        if nid in graph:
            for _, dst, data in graph.out_edges(nid, data=True):
                if data.get("edge_type") == "attaches_to":
                    # F3 (MEC-167): the ssdf_public edge view has no `attrs`
                    # column at all -- .get(), not [...], so a public-tier
                    # `locate()` degrades to "no port/vlan" instead of a
                    # KeyError.
                    attrs = data.get("attrs", {})
                    result["attached_to"] = dst
                    result["port"] = attrs.get("port") or attrs.get("bridge")
                    result["vlan"] = attrs.get("vlan")
                    result["via"] = "bridge" if attrs.get("bridge") else "switchport"
                    break
        return result

    @_stamped
    def neighbors(
        self,
        identifier: str,
        layer: str | None = None,
        depth: int = 1,
        since_hours: int | None = None,
    ) -> dict:
        node = self._store.find_node(identifier)
        if not node:
            return {"error": "not_found", "detail": f"no entity matches '{identifier}'"}
        graph, node_by_id, _, truncated = self._build(since_hours or self._window)
        nid = node["node_id"]
        if nid not in graph:
            return {"nodes": [node], "edges": [], "truncated": truncated}
        # Shared membership is not connectivity: walk segment edges only when asked for.
        graph = graph.edge_subgraph(
            (u, v, k)
            for u, v, k, data in graph.edges(keys=True, data=True)
            if (data.get("layer") == "segment") == (layer == "segment")
        )
        if nid not in graph:
            return {"nodes": [node], "edges": [], "root": nid, "truncated": truncated}
        ug = graph.to_undirected(as_view=False)
        reach = nx.ego_graph(ug, nid, radius=depth)
        out_nodes, out_edges = [], []
        for n_id in reach.nodes:
            if n_id in node_by_id:
                out_nodes.append(node_by_id[n_id])
        for u, v, data in graph.edges(data=True):
            if u in reach.nodes and v in reach.nodes:
                if layer is None or data.get("layer") == layer:
                    out_edges.append(data)
        return {"nodes": out_nodes, "edges": out_edges, "root": nid, "truncated": truncated}

    @_stamped
    def find_path(self, src: str, dst: str, layer: str = "any") -> dict:
        src_node = self._store.find_node(src)
        dst_node = self._store.find_node(dst)
        if not src_node or not dst_node:
            return {"found": False, "error": "not_found"}
        graph, _, _, truncated = self._build(self._window)
        layer_sets = {
            "physical": {"l1", "l2"},
            "flow": {"flow", "l3"},
            "any": {"l1", "l2", "l3", "virt", "flow"},
        }
        ug = self._undirected_layer(graph, layer_sets.get(layer, layer_sets["any"]))
        s, d = src_node["node_id"], dst_node["node_id"]
        if s not in ug or d not in ug or not nx.has_path(ug, s, d):
            return {"found": False, "src": s, "dst": d, "truncated": truncated}
        path = nx.shortest_path(ug, s, d)
        return {
            "found": True,
            "src": s,
            "dst": d,
            "path_nodes": path,
            "hops": len(path) - 1,
            "truncated": truncated,
        }

    @_stamped
    def enforcement_points(self, src: str, dst: str) -> dict:
        src_node = self._store.find_node(src)
        dst_node = self._store.find_node(dst)
        if not src_node or not dst_node:
            return {"error": "not_found"}
        graph, node_by_id, edges, truncated = self._build(self._window)
        s, d = src_node["node_id"], dst_node["node_id"]
        firewalls, rules, zones = set(), set(), set()
        for e in edges:
            if e["edge_type"] == "talked_to" and {e["src_id"], e["dst_id"]} == {s, d}:
                tid = e["edge_id"]
                for g in edges:
                    if g["edge_type"] == "governed_by" and g["src_id"] == tid:
                        rule = node_by_id.get(g["dst_id"], {})
                        # F3 (MEC-167): no `attrs` column on the public edge view.
                        rules.add(rule.get("name") or g.get("attrs", {}).get("rule_name", ""))
            # Subnet/VLAN membership carries no `zone` attr, and neither does the public view.
            if e["edge_type"] == "member_of" and e["src_id"] in (s, d):
                zones.add(e.get("attrs", {}).get("zone", ""))
        ug = self._undirected_layer(graph, {"l1", "l2"})
        for endpoint in (s, d):
            if endpoint not in ug:
                continue
            for n_id in nx.node_connected_component(ug, endpoint):
                node = node_by_id.get(n_id, {})
                if node.get("kind") == "device" and node.get("attrs", {}).get("role") == "firewall":
                    firewalls.add(node.get("name") or n_id)
        return {
            "src": s,
            "dst": d,
            "firewalls": sorted(f for f in firewalls if f),
            "rules": sorted(r for r in rules if r),
            "zones": sorted(z for z in zones if z),
            "truncated": truncated,
        }

    @_stamped
    def topology_snapshot(
        self,
        layer: str | None = None,
        since_hours: int | None = None,
        role: str | None = None,
        kind: str | None = None,
    ) -> dict:
        if role is not None or kind is not None:
            # Inventory query: select nodes directly from graph_nodes by attr,
            # NOT from the edge-derived subgraph — firewall device nodes are
            # isolated (no edges) and would otherwise be invisible. Edges are
            # then restricted to those among the selected nodes (within window).
            nodes, nodes_cut = self._store.nodes_by_attr(role=role, kind=kind, limit=MAX_NODES)
            _, edges, edges_cut = self._store.load_subgraph(
                _since(since_hours or self._window), limit=MAX_NODES
            )
            keep = {n["node_id"] for n in nodes}
            edges = [e for e in edges if e["src_id"] in keep and e["dst_id"] in keep]
            truncated = nodes_cut or edges_cut
        else:
            nodes, edges, truncated = self._store.load_subgraph(
                _since(since_hours or self._window), limit=MAX_NODES
            )
        if layer:
            edges = [e for e in edges if e.get("layer") == layer]
        return {
            "nodes": nodes,
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "truncated": truncated,
        }
