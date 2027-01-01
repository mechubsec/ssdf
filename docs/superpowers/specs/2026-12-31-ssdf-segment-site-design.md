# SSDF: segment, subnet and site entities; ports on observed flows

- **Date:** 2026-12-31
- **Status:** Proposed (awaiting owner approval; nothing is implemented)
- **Issue:** #105
- **Matches:** `NetworkSegment` and `MEMBER_OF_SEGMENT` in `2026-06-05-ssdf-data-fabric-design.md`

## 1. What exists today

| Piece | State |
|---|---|
| `segment` node kind, `member_of` edge type | Declared in `ssdf_topo/models.py`, never produced. |
| `zone` | `flows.py` emits `in_zone` edges, but no zone node is built. |
| Protocol, port, app per flow | **Already stored** in `ssdf.flow_tuples_daily` (migration 025): day, observer, zone pair, src, effective dst, transport, dst port, app (PAN-OS only), sessions, bytes, first/last seen, rules, outcomes. 90-day TTL. No MCP tool reads it. |
| Subnets, sites | Not collected. |

**Bug found while reading (from the code, not checked against live data).** `resolve_graph` creates a `host`
node for every unknown endpoint of a flow edge. The endpoints of `in_zone` (a zone id) and `governed_by` (a
`talked_to` *edge* id and a rule id) are not hosts, so each becomes a nameless `l3_only` host. Segments
cannot be built on top of that; it is fixed first (PR 2).

## 2. Entities and data sources

Segments and sites are rows in `ssdf.graph_nodes`; their links are rows in `ssdf.graph_edges`. The node
`kind` column stays `segment` or `site`; the spec's `NetworkSegment.kind` is `attrs['segment_kind']`.

| Entity | Natural key | Name (must be unique) | Source |
|---|---|---|---|
| zone segment | `zone:<device>:<zone>` | `<device>/<zone>` | Zone names already on flow events (`observer_hostname` + ingress/egress zone). Interface-to-zone from firewall state adds zones with no traffic. |
| subnet segment | `subnet:<device>:<cidr>` | `<device>/<cidr>` | Interface addresses. Junos: `show interfaces terse` and `show security zones`. PAN-OS: `<show><interface>all</interface></show>`. |
| vlan segment | `vlan:<site or device>:<id>` | `<site or device>/vlan<id>` | Sub-interface VLAN tags from the same firewall output; `vlan` already carried by UniFi client and Proxmox NIC observations. |
| site | `site:<name>` | `<name>` | Operator-declared file. No collector can know this. |

Names must be unique because `graphstore._collapse_superseded` keeps one row per name: 24 firewalls'
`trust` zones would otherwise show as one.

The new commands go through tools the collectors already call (`execute_junos_command`,
`execute_panos_op`), so no new token scope. Their output formats must be captured from a live device before
the parsers are written.

### Site file

`SSDF_SITES_FILE` on the resolver guest, never committed (real names stay out of this repo):

```json
{"sites": [{"name": "site-a", "devices": ["fw-1"], "cidrs": ["192.0.2.0/24"]}],
 "trust": {"fw-1/trust": "trusted", "fw-1/untrust": "untrusted"}}
```

Unset file means no sites and no trust levels. A malformed file fails the resolver run (fail closed).
A device or subnet listed nowhere gets no `in_site` edge; nothing is guessed.

### Edges

All use a new layer, `segment`.

| Edge | From → to | Rule |
|---|---|---|
| `member_of` | host → subnet | Firewall ARP entry: the address falls in a subnet of that device (longest prefix). |
| `member_of` | host → zone | Source with ingress zone, destination with egress zone, per logging firewall. Non-global addresses only. |
| `member_of` | host → vlan | `vlan` on a client or VM NIC observation. |
| `member_of` | subnet → zone, subnet → vlan | Same firewall interface. |
| `in_site` | device, segment → site | Site file; a segment follows its device. |

A new layer is needed so that shared membership is not read as connectivity. `find_path` already lists its
layers, so it ignores `segment`. `neighbors` does not: it must skip `segment` edges unless
`layer="segment"`, or two hops through a site reach the whole graph.

## 3. Schema changes and migration

**No ClickHouse DDL.** `kind`, `edge_type`, `layer` are strings and segment fields fit `attrs`
(`segment_kind`, `cidr`, `site`, `trust_level`, `device`) and `identifiers` (`cidr`, so lookup by CIDR
works). Per the "schema changes are breaking" rule, the visible change is: `in_zone` is replaced by
`member_of`, and `enforcement_points` is updated to read zones from it.

**Existing `talked_to` data: no migration.** It stays keyed on (src, dst) and keeps meaning "these two
talked". It is a projection rebuilt every 5 minutes with a 30-day TTL. Ports live in `flow_tuples_daily`,
which already holds the history. Putting port in the edge key would multiply edges against the 5,000-edge
subgraph cap and change `enforcement_points` matching, for data we already have.

Old `in_zone` edges and phantom hosts are not deleted; they age out within 30 days.

**Junos application (PR 5).** The rollup fills `app` for PAN-OS only; Junos events carry
`ext['application']` (`UNKNOWN` and similar map to empty). `app` is part of the table's sorting key, so
recomputing a day would leave the old `app=''` row beside the new one and `FINAL` would count both. Deploy
therefore needs a one-off admin delete of `provider='juniper'` rows for the days the job will recompute
(the 3-day lookback), then one run. Older days keep empty `app`.

Public views `ssdf_public.graph_*` will also carry the new rows (pseudonymised ids, kind only, no names or
CIDRs). That exposes segmentation shape to the `ssdf_public` database reader; see choice 7.

## 4. MCP tool shape

### New: `observed_flows`

```
observed_flows(src=None, dst=None,          # IP or CIDR
               observer=None, ingress_zone=None, egress_zone=None,
               transport=None, port=None,
               since_days=14,               # max 90
               limit=100)                   # max 1000
→ {"flows": [{observer, ingress_zone, egress_zone, src_ip, dst_ip, transport, dst_port, app,
              sessions, bytes, first_seen, last_seen, outcomes}],
   "through": "<last rolled-up day>", "truncated": false}
```

- Reads `flow_tuples_daily FINAL` as `ssdf_ro` (grant exists), summed over days, ordered by sessions.
- Rows stay **per observer**: two firewalls logging one flow must not be summed.
- Documented in the docstring: complete days only (today is absent), `dst_ip` is the address policy
  matched (post-DNAT on Junos), IPv6 rows have null addresses.
- Data classes `security_log`, sovereign only. Also add to the eval tool registry (drift test) and to any
  token's `allowed_tools` that should have it.

### Segments and sites: no new tool

`topology_snapshot(kind="segment")` / `(kind="site")` lists them; `neighbors("<name or cidr>",
layer="segment")` lists members; `locate` is unchanged. `find_node` must also match `name` so the first
form of that call works (today it matches id and identifier values only; setting `identifiers['name']`
does it without a query change).

## 5. PRs, in order

| PR | Content | Depends on |
|---|---|---|
| 1 | `observed_flows` tool, tests, eval registry entry. Delivers the ports half of #105. | none |
| 2 | Resolver fix: no phantom hosts (build real `rule` nodes, named by rule; never a node for an edge id). | none |
| 3 | Zone segments and host `member_of`, layer `segment`, `neighbors` filter, `enforcement_points` update, `in_zone` removed. | 2 |
| 4a | Junos interface collection → subnet and vlan segments and membership. | 3 |
| 4b | Same for PAN-OS. | 4a |
| 5 | Junos `app` in the rollup, with the delete step in the PR's deploy notes. | 1 |
| 6 | Site file, `site` nodes, `in_site`, `trust_level`. | 3 |

Each has unit tests with captured, sanitised device output. PRs 3 onward are checked live on 704 before
the next starts.

Not covered: UniFi network (VLAN/CIDR) definitions, IPv6 membership from flows, `ssdf.entities` changes.
UniFi networks can be added later; first confirm the tool names the current UniFi MCP serves, since the
topo collector's `list_devices_by_type` may no longer exist there (not checked).

## 6. Open choices

| # | Choice | Recommendation | Alternative |
|---|---|---|---|
| 1 | Where ports live | Read `flow_tuples_daily`; leave `talked_to` alone. | Per-port edges in `graph_edges`: fresher, many more edges. |
| 2 | Today's flows | Accept complete days only. | Run the rollup hourly including today (safe, same keys). |
| 3 | Graph for segments | Topology graph (`graph_nodes`). | `ssdf.entities`, where assets live: needs a second host model. |
| 4 | `in_zone` | Replace with `member_of`, as the spec and issue say. | Keep both: no reader changes, two truths. |
| 5 | Source of sites | Operator file. | Derive from UniFi sites or device-name patterns: wrong for this fleet's role names. |
| 6 | `trust_level` | Operator-declared `trusted` / `dmz` / `untrusted`; absent when unknown. | Infer from zone names. |
| 7 | Public views | Filter `segment`/`site` rows and `segment`-layer edges out of `ssdf_public` (one small migration in PR 3). | Leave them: pseudonymised, and no public tool serves topology under the metrics lockdown. |
| 8 | Zone membership for public IPs | Skip: internet addresses in `untrust` are noise. | Record all. |
| 9 | Subnet identity across firewalls | One node per (device, cidr); overlapping private ranges stay distinct. | One per (site, cidr): merges the two ends of a link, but needs PR 6 first. |

Choice 7's recommendation is the one exception to "no DDL".
