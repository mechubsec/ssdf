# src/ssdf_mcp_query/topo_tools.py
"""Read-only topology query tools: load subgraph from GraphStore, traverse in memory."""

from __future__ import annotations

import datetime as _dt
import functools

import networkx as nx

DEFAULT_WINDOW_HOURS = 24
MAX_NODES = 5000
# Every layer but `segment`: shared membership is not connectivity.
CONNECTIVITY_LAYERS = ["l1", "l2", "l3", "virt", "flow"]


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

    def _load(
        self, since_hours: int, layers: list[str] | None = None
    ) -> tuple[list[dict], list[dict], bool]:
        return self._store.load_subgraph(_since(since_hours), limit=MAX_NODES, layers=layers)

    def _build(
        self, nodes: list[dict], edges: list[dict]
    ) -> tuple[nx.MultiDiGraph, dict[str, dict]]:
        node_by_id = {n["node_id"]: n for n in nodes}
        graph = nx.MultiDiGraph()
        for n in nodes:
            graph.add_node(n["node_id"], **n)
        for e in edges:
            graph.add_edge(e["src_id"], e["dst_id"], key=e["edge_id"], **e)
        return graph, node_by_id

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
        nodes, edges, truncated = self._load(self._window, ["l2"])
        graph, _ = self._build(nodes, edges)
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
        hours = since_hours or self._window
        nid = node["node_id"]
        nodes, edges, truncated = self._load(hours, [layer] if layer else CONNECTIVITY_LAYERS)
        if layer == "segment":
            # Membership hangs off the `ip:` node; an ARP-known IP resolves to its `mac:` node.
            _, address_edges, addresses_cut = self._load(hours, ["l3"])
            truncated = truncated or addresses_cut
            aliases = {
                e["dst_id"]
                for e in address_edges
                if e["edge_type"] == "has_address" and e["src_id"] == nid
            }
            edges = [{**e, "src_id": nid} if e["src_id"] in aliases else e for e in edges]
        graph, node_by_id = self._build(nodes, edges)
        node_by_id.setdefault(nid, node)
        if nid not in graph:
            return {"nodes": [node], "edges": [], "root": nid, "truncated": truncated}
        reach = nx.ego_graph(graph.to_undirected(as_view=False), nid, radius=depth)
        # `ip:` host nodes carry no name; the membership edge knows the address.
        for e in edges:
            member = node_by_id.get(e["src_id"], {})
            ip = e.get("attrs", {}).get("ip")  # the public edge view has no `attrs`
            if e.get("edge_type") == "member_of" and ip and member and not member.get("name"):
                identifiers = {**member.get("identifiers", {}), "ip": ip}
                node_by_id[e["src_id"]] = {**member, "name": ip, "identifiers": identifiers}
        out_nodes = [node_by_id[n_id] for n_id in reach.nodes if n_id in node_by_id]
        out_edges = [
            data for u, v, data in graph.edges(data=True) if u in reach.nodes and v in reach.nodes
        ]
        return {"nodes": out_nodes, "edges": out_edges, "root": nid, "truncated": truncated}

    @_stamped
    def find_path(self, src: str, dst: str, layer: str = "any") -> dict:
        src_node = self._store.find_node(src)
        dst_node = self._store.find_node(dst)
        if not src_node or not dst_node:
            return {"found": False, "error": "not_found"}
        layer_sets = {
            "physical": ["l1", "l2"],
            "flow": ["flow", "l3"],
            "any": CONNECTIVITY_LAYERS,
        }
        layers = layer_sets.get(layer, CONNECTIVITY_LAYERS)
        nodes, edges, truncated = self._load(self._window, layers)
        graph, _ = self._build(nodes, edges)
        ug = self._undirected_layer(graph, set(layers))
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
        # One load per layer group, so busy flow edges cannot crowd out zones or links.
        flow_nodes, edges, flow_cut = self._load(self._window, ["flow"])
        _, member_edges, members_cut = self._load(self._window, ["segment"])
        link_nodes, link_edges, links_cut = self._load(self._window, ["l1", "l2"])
        graph, link_node_by_id = self._build(link_nodes, link_edges)
        node_by_id = {n["node_id"]: n for n in flow_nodes}
        truncated = flow_cut or members_cut or links_cut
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
        for e in member_edges:
            # Subnet/VLAN membership carries no `zone` attr, and neither does the public view.
            if e["edge_type"] == "member_of" and e["src_id"] in (s, d):
                zones.add(e.get("attrs", {}).get("zone", ""))
        ug = self._undirected_layer(graph, {"l1", "l2"})
        for endpoint in (s, d):
            if endpoint not in ug:
                continue
            for n_id in nx.node_connected_component(ug, endpoint):
                node = link_node_by_id.get(n_id, {})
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
            _, edges, edges_cut = self._load(
                since_hours or self._window, [layer] if layer else None
            )
            keep = {n["node_id"] for n in nodes}
            edges = [e for e in edges if e["src_id"] in keep and e["dst_id"] in keep]
            truncated = nodes_cut or edges_cut
        else:
            nodes, edges, truncated = self._load(
                since_hours or self._window, [layer] if layer else None
            )
        return {
            "nodes": nodes,
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "truncated": truncated,
        }
