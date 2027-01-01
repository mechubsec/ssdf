import datetime as dt

import pytest

from ssdf_mcp_query.topo_tools import TopoTools

NODES = [
    {
        "node_id": "h",
        "kind": "host",
        "name": "h1",
        "identifiers": {"mac": "aa:bb", "ip": "10.64.0.5"},
        "first_seen": "x",
        "last_seen": "y",
        "attrs": {},
    },
    {
        "node_id": "d",
        "kind": "host",
        "name": "d1",
        "identifiers": {"ip": "10.64.0.9"},
        "first_seen": "x",
        "last_seen": "y",
        "attrs": {},
    },
    {
        "node_id": "sw1",
        "kind": "device",
        "name": "sw1",
        "identifiers": {"name": "sw1"},
        "first_seen": "x",
        "last_seen": "y",
        "attrs": {"role": "switch"},
    },
    {
        "node_id": "fw1",
        "kind": "device",
        "name": "fw1",
        "identifiers": {"name": "fw1"},
        "first_seen": "x",
        "last_seen": "y",
        "attrs": {"role": "firewall"},
    },
    {
        "node_id": "r1",
        "kind": "rule",
        "name": "allow-web",
        "identifiers": {},
        "first_seen": "x",
        "last_seen": "y",
        "attrs": {},
    },
    {
        "node_id": "z1",
        "kind": "segment",
        "name": "fw1/untrust",
        "identifiers": {},
        "first_seen": "x",
        "last_seen": "y",
        "attrs": {},
    },
]
EDGES = [
    {
        "edge_id": "e1",
        "src_id": "h",
        "dst_id": "sw1",
        "edge_type": "attaches_to",
        "layer": "l2",
        "first_seen": "x",
        "last_seen": "y",
        "confidence": 1.0,
        "attrs": {"port": "3", "vlan": "10"},
    },
    {
        "edge_id": "e2",
        "src_id": "sw1",
        "dst_id": "fw1",
        "edge_type": "physical_link",
        "layer": "l2",
        "first_seen": "x",
        "last_seen": "y",
        "confidence": 1.0,
        "attrs": {"device_a": "sw1", "device_b": "fw1"},
    },
    {
        "edge_id": "t1",
        "src_id": "h",
        "dst_id": "d",
        "edge_type": "talked_to",
        "layer": "flow",
        "first_seen": "x",
        "last_seen": "y",
        "confidence": 1.0,
        "attrs": {"bytes": "4096"},
    },
    {
        "edge_id": "g1",
        "src_id": "t1",
        "dst_id": "r1",
        "edge_type": "governed_by",
        "layer": "flow",
        "first_seen": "x",
        "last_seen": "y",
        "confidence": 1.0,
        "attrs": {"rule_name": "allow-web"},
    },
    {
        "edge_id": "iz",
        "src_id": "d",
        "dst_id": "z1",
        "edge_type": "member_of",
        "layer": "segment",
        "first_seen": "x",
        "last_seen": "y",
        "confidence": 1.0,
        "attrs": {"zone": "untrust"},
    },
]


class FakeStore:
    def find_node(self, identifier):
        for n in NODES:
            if n["node_id"] == identifier or identifier in n["identifiers"].values():
                return n
        return None

    def load_subgraph(self, since_iso, limit=5000, layers=None):
        return NODES, [e for e in EDGES if layers is None or e["layer"] in layers], False

    def nodes_by_attr(self, role=None, kind=None, limit=5000):
        # Mirrors ClickHouseGraphStore: select nodes directly (NOT edge-derived),
        # so isolated role/kind nodes are reachable.
        out = NODES
        if role is not None:
            out = [n for n in out if n.get("attrs", {}).get("role") == role]
        if kind is not None:
            out = [n for n in out if n.get("kind") == kind]
        return out, False


def tools():
    return TopoTools(FakeStore())


def test_get_entity_resolves_alias():
    out = tools().get_entity("10.64.0.5")
    assert out["node"]["identifiers"]["mac"] == "aa:bb"


def test_get_entity_not_found():
    out = tools().get_entity("9.9.9.9")
    assert out.get("error") == "not_found"


def test_locate_returns_attach_point():
    out = tools().locate("aa:bb")
    assert out["attached_to"] == "sw1"
    assert out["port"] == "3" and out["vlan"] == "10"


def test_neighbors_depth1():
    out = tools().neighbors("h", depth=1)
    nbr_ids = {n["node_id"] for n in out["nodes"]}
    assert "sw1" in nbr_ids and "d" in nbr_ids


def test_neighbors_follows_segment_edges_only_when_asked():
    assert "z1" not in {n["node_id"] for n in tools().neighbors("h", depth=3)["nodes"]}
    out = tools().neighbors("z1", layer="segment", depth=3)
    assert {n["node_id"] for n in out["nodes"]} == {"z1", "d"}
    assert [e["edge_id"] for e in out["edges"]] == ["iz"]


def test_find_path_physical():
    out = tools().find_path("h", "fw1", layer="physical")
    assert out["found"] is True
    assert "fw1" in [n for n in out["path_nodes"]]


def test_enforcement_points_names_firewall_and_rule():
    out = tools().enforcement_points("10.64.0.5", "10.64.0.9")
    assert "allow-web" in out["rules"]
    assert "fw1" in out["firewalls"]
    assert out["zones"] == ["untrust"]


def test_topology_snapshot_bounded():
    out = tools().topology_snapshot()
    assert out["node_count"] == len(NODES)
    assert out["truncated"] is False


def test_topology_snapshot_role_filters_to_firewalls():
    out = tools().topology_snapshot(role="firewall")
    names = {n["name"] for n in out["nodes"]}
    assert names == {"fw1"}  # only the role=firewall node survives
    assert out["node_count"] == 1
    # edges are pruned to those between surviving nodes
    for e in out["edges"]:
        assert e["src_id"] in {n["node_id"] for n in out["nodes"]}
        assert e["dst_id"] in {n["node_id"] for n in out["nodes"]}


def test_topology_snapshot_kind_filters_to_devices():
    out = tools().topology_snapshot(kind="device")
    kinds = {n["kind"] for n in out["nodes"]}
    assert kinds == {"device"}  # sw1 + fw1
    assert out["node_count"] == 2


def test_topology_snapshot_no_filter_unchanged():
    out = tools().topology_snapshot()
    assert out["node_count"] == len(NODES)


def test_topology_snapshot_role_surfaces_isolated_nodes():
    # Regression (live-found 2026-06-19): firewall device_inventory nodes are
    # isolated (no edges). The edge-derived subgraph excludes them, so the
    # role-filter path MUST query nodes directly. Here load_subgraph yields an
    # empty subgraph yet the firewall must still appear.
    iso_fw = {
        "node_id": "fwX",
        "kind": "device",
        "name": "panosvm",
        "identifiers": {"name": "panosvm"},
        "first_seen": "x",
        "last_seen": "y",
        "attrs": {"role": "firewall"},
    }

    class IsolatedStore:
        def find_node(self, identifier):
            return None

        def load_subgraph(self, since_iso, limit=5000, layers=None):
            return [], [], False

        def nodes_by_attr(self, role=None, kind=None, limit=5000):
            return ([iso_fw] if role == "firewall" else []), False

    out = TopoTools(IsolatedStore()).topology_snapshot(role="firewall")
    assert {n["name"] for n in out["nodes"]} == {"panosvm"}
    assert out["edges"] == []


CALLS = {
    "get_entity": lambda t: t.get_entity("h"),
    "get_entity_missing": lambda t: t.get_entity("nope"),
    "locate": lambda t: t.locate("h"),
    "locate_missing": lambda t: t.locate("nope"),
    "neighbors": lambda t: t.neighbors("h"),
    "neighbors_missing": lambda t: t.neighbors("nope"),
    "find_path": lambda t: t.find_path("h", "fw1"),
    "find_path_missing": lambda t: t.find_path("h", "nope"),
    "enforcement_points": lambda t: t.enforcement_points("h", "d"),
    "enforcement_points_missing": lambda t: t.enforcement_points("h", "nope"),
    "topology_snapshot": lambda t: t.topology_snapshot(),
    "topology_snapshot_role": lambda t: t.topology_snapshot(role="firewall"),
}


class CutEdgesStore(FakeStore):
    def load_subgraph(self, since_iso, limit=5000, layers=None):
        return NODES, EDGES, True


class CutNodesStore(FakeStore):
    def nodes_by_attr(self, role=None, kind=None, limit=5000):
        return super().nodes_by_attr(role, kind)[0], True


@pytest.mark.parametrize("name", CALLS)
def test_every_response_carries_as_of_and_truncated(name):
    before = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)
    out = CALLS[name](tools())
    as_of = dt.datetime.fromisoformat(out["as_of"])
    assert before <= as_of <= dt.datetime.now(dt.timezone.utc)
    assert out["truncated"] is False


@pytest.mark.parametrize(
    "name",
    ["locate", "neighbors", "find_path", "enforcement_points", "topology_snapshot"],
)
def test_cut_subgraph_is_reported(name):
    assert CALLS[name](TopoTools(CutEdgesStore()))["truncated"] is True


def test_cut_inventory_is_reported_by_filtered_snapshot():
    assert CALLS["topology_snapshot_role"](TopoTools(CutNodesStore()))["truncated"] is True


class ArpStore:
    """Layer-aware: a busy flow layer fills the cap unless the query filters by layer."""

    NODES = {
        "mac1": {"node_id": "mac1", "kind": "host", "name": "aa:bb", "identifiers": {}},
        "ip1": {"node_id": "ip1", "kind": "host", "name": "", "identifiers": {}},
        "z": {"node_id": "z", "kind": "segment", "name": "fw1/trust", "identifiers": {}},
    }
    EDGES = [
        {"edge_id": "t", "src_id": "ip1", "dst_id": "x", "edge_type": "talked_to", "layer": "flow"},
        {
            "edge_id": "a",
            "src_id": "mac1",
            "dst_id": "ip1",
            "edge_type": "has_address",
            "layer": "l3",
        },
        {
            "edge_id": "m",
            "src_id": "ip1",
            "dst_id": "z",
            "edge_type": "member_of",
            "layer": "segment",
            "attrs": {"ip": "10.0.0.5", "zone": "trust"},
        },
    ]

    def find_node(self, identifier):
        return self.NODES[{"10.0.0.5": "mac1", "fw1/trust": "z"}[identifier]]

    def load_subgraph(self, since_iso, limit=5000, layers=None):
        edges = [e for e in self.EDGES if layers is None or e["layer"] in layers]
        cut = len(edges) > 1
        edges = edges[:1]  # cap of one edge, newest (flow) first
        ids = {e["src_id"] for e in edges} | {e["dst_id"] for e in edges}
        return [n for i, n in self.NODES.items() if i in ids], edges, cut


def test_segment_members_are_not_crowded_out_by_other_layers():
    out = TopoTools(ArpStore()).neighbors("fw1/trust", layer="segment")
    assert [e["edge_id"] for e in out["edges"]] == ["m"]
    assert out["truncated"] is False


def test_segment_member_is_identified_by_ip():
    out = TopoTools(ArpStore()).neighbors("fw1/trust", layer="segment")
    member = next(n for n in out["nodes"] if n["node_id"] == "ip1")
    assert member["name"] == "10.0.0.5" and member["identifiers"]["ip"] == "10.0.0.5"


def test_segment_lookup_by_arp_known_ip_follows_has_address():
    out = TopoTools(ArpStore()).neighbors("10.0.0.5", layer="segment")
    assert out["root"] == "mac1"
    assert [(e["src_id"], e["dst_id"]) for e in out["edges"]] == [("mac1", "z")]
    assert {n["node_id"] for n in out["nodes"]} == {"mac1", "z"}


def test_zones_and_layer_snapshot_are_not_crowded_out():
    snapshot = TopoTools(ArpStore()).topology_snapshot(layer="segment")
    assert [e["edge_id"] for e in snapshot["edges"]] == ["m"]
