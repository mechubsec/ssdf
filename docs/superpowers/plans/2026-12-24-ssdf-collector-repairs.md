# Collector repairs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Health data for Junos, Proxmox, PAN-OS and UniFi, and topology data for UniFi and Proxmox, arrive again.

**Architecture:** The Proxmox and UniFi vendor MCP servers were replaced by new ones with other tool names, arguments and output. The collectors keep their parsers' output (`Gauge`, `Observation`) and change only what they call and read. UniFi temperatures need one added field in the UniFi MCP server (`mechubsec/rustunifimcp`). Tokens, allowlist entries and upgrades on the vendor servers are the operator's.

**Tech Stack:** Python 3.12+, pytest, FastMCP client.

**Spec:** `docs/superpowers/specs/2026-12-24-ssdf-operational-trust-design.md`, W3d

## Global Constraints

- Read-only vendor tools only. A collector never changes a device.
- One failing device, page or tool must not lose the rest of the pass.
- `raw` keeps its allowlist: never store a whole VM config, which can hold keys and free text.
- Public repo: example hosts, MACs and names in tests.
- Implementers do not touch live systems. Task 6 is run by the controller and the operator.

## Facts checked live on 2026-12-24

- **Proxmox** answers JSON now, not text. All tools need `cluster`.
  - `get_nodes {cluster}` gives a list: `node`, `status` (`online`), `cpu` (0 to 1), `mem`, `maxmem`.
  - `get_vms` and `get_containers {cluster, limit, offset}` give `{items, total, offset, limit, has_more}`; an item has `vmid`, `name`, `node`, `status` (`running`), `cpu` (0 to 1), `mem`, `maxmem`.
  - `get_vm_config {cluster, vmid}` gives a flat object with `net0`, `net1` and so on, in the old format.
- **UniFi** has `unifi_list_resources {controller, kind, limit, offset}`, which gives a plain list. A response with exactly `limit` items may not be the last page.
  - `kind=device`: `id`, `macAddress`, `ipAddress`, `name`, `model`, `state`, `features` (`switching`, `accessPoint`).
  - `kind=station`: `id`, `type` (`WIRED` seen), `macAddress`, `uplinkDeviceId` (a device `id`), and `ipAddress` when known. No port and no VLAN.
  - `unifi_site_health_report {controller, limit, offset}` gives `{devices, health, partial, omitted, offset, limit, total}`. A device has the fields above plus `stats`, with `system-stats: {"cpu": "10.8", "mem": "83.2"}` (strings, percent).
  - `stats` has no temperatures: `DEVICE_STATS_FIELDS` in the server's `redact.rs` drops them. Whether the controller still sends them is not known yet.
  - `unifi_query_stats` with `subject=device` gives only MAC and name.
- No topology rows from Proxmox, UniFi or PAN-OS are on record in the last 30 days.

## Review Focus

1. More guests than one page: the rest must not vanish silently. (Task 1, `test_guests_on_a_second_page_are_collected`)
2. A stopped guest reports `mem: 0`: it must give no gauge, not a gauge of 0. (Task 1, `test_stopped_guest_gives_no_gauge`)
3. `maxmem` is 0 or missing: no crash, no division by zero. (Task 1, `test_missing_maxmem_gives_no_memory_gauge`)
4. A client whose `uplinkDeviceId` is not in the device list: keep its IP and MAC, and invent no link. (Task 3, `test_unknown_uplink_gives_no_l2_edge`)
5. The vendor renames a tool again: a test must pin each tool and argument name. (Tasks 1 to 4, `test_calls_the_current_tools`)

---

### Task 1: Proxmox health

**Files:** Modify `services/health/src/ssdf_health/collectors/proxmox.py`, `config.py`, `collect_main.py`, `services/health/infra/ENV.local.example`. Test: `services/health/tests/test_proxmox.py`, `test_config.py`

**Interfaces:**
- Produces: `ProxmoxCollector(cluster: str)`, `parse_nodes(rows: list[dict]) -> list[Gauge]`, `parse_guests(rows: list[dict], scope: str = "guest") -> list[Gauge]`, `Config.proxmox_cluster` from `PROXMOX_CLUSTER`.
- Gauge names, scopes and units stay the same. Nodes and VMs now also give `cpu_util_pct`.

- [ ] **Step 1: Replace the text fixtures with JSON ones** in the shapes above, and write the failing tests: the three named in Review Focus, `test_calls_the_current_tools`, and `test_node_gauges` (`cpu` 0.25 gives 25.0, `mem` 1 of `maxmem` 4 gives 25.0, an `offline` node gives nothing).
- [ ] **Step 2: Implement.** A `_pages(client, tool)` generator asks for `limit=500` and follows `has_more`. Delete the text parsers. An enabled `proxmox` collector without `PROXMOX_CLUSTER` raises `ConfigError`.
- [ ] **Step 3: Run** `cd services/health && uv run pytest -m "not integration" -q`. Expected: pass. Commit: `fix(health): read the current Proxmox MCP server`

### Task 2: Proxmox topology

**Files:** Modify `services/topo/src/ssdf_topo/collectors/proxmox.py`, `collect_all.py`, `services/topo/infra/ENV.example`. Test: `services/topo/tests/test_collector_proxmox.py`

- [ ] **Step 1: Failing tests:** `test_calls_the_current_tools`, `test_vms_on_a_second_page_are_collected`, `test_one_failing_config_keeps_the_other_vms` (today only a JSON error is caught, so a tool error loses every VM).
- [ ] **Step 2: Implement** `ProxmoxCollector(cluster: str)`, built from `PROXMOX_CLUSTER`, with the paging from Task 1 repeated here (two short loops in two packages; not worth a shared helper). Delete `_vms_from_text`. Keep `parse_vms`, `parse_vm_nic` and `_VM_RAW_FIELDS`.
- [ ] **Step 3: Run** `cd services/topo && uv run pytest -m "not integration" -q`. Expected: pass. Commit: `fix(topo): read the current Proxmox MCP server`

### Task 3: UniFi topology

**Files:** Modify `services/topo/src/ssdf_topo/collectors/unifi.py`, `collect_all.py`, `services/topo/infra/ENV.example`. Test: `services/topo/tests/test_collector_unifi.py`

**Interfaces:** Produces `UnifiCollector(controller: str)` from `UNIFI_CONTROLLER`. `UNIFI_SITE_ID` is no longer read.

- [ ] **Step 1: Failing tests:** `test_calls_the_current_tools`; `test_unknown_uplink_gives_no_l2_edge`; `test_wired_client_links_to_its_switch` (`uplinkDeviceId` resolves to `device:<switch mac>`, `mac_entry`, `vlan` and `port` empty); `test_wireless_client_is_a_wlan_assoc` (any `type` other than `WIRED`); `test_roles` (`accessPoint` in features gives `ap`; otherwise `gateway` in the lower-cased model gives `gateway`; otherwise `switch`); `test_a_full_page_asks_for_the_next`.
- [ ] **Step 2: Implement.** List devices first, build `id -> mac`, then list stations. MACs are lower-cased. If the device list fails, still record each station's IP and MAC.
- [ ] **Step 3: Run** `cd services/topo && uv run pytest -m "not integration" -q`. Expected: pass. Commit: `fix(topo): read the current UniFi MCP server`

### Task 4: UniFi health

**Files:** Modify `services/health/src/ssdf_health/collectors/unifi.py`, `config.py`, `collect_main.py`, `services/health/infra/ENV.local.example`, the M13a section of `CLAUDE.md`. Test: `services/health/tests/test_unifi.py`; `test_config.py`, `test_collect_main.py` and `test_chwriter.py` also name the old settings

**Interfaces:** Produces `UnifiCollector(controller: str)` from `UNIFI_CONTROLLER`. `UNIFI_DEVICE_MACS` and `UNIFI_SITE_ID` are no longer read: the report covers every device.

- [ ] **Step 1: Failing tests:** `test_calls_the_current_tools` (`unifi_site_health_report` with `controller`, `limit`, `offset`); `test_cpu_and_memory_gauges`; `test_temperatures_when_present` and `test_no_temperatures_is_not_an_error`; `test_offline_device_gives_no_gauge` (`state` other than `ONLINE`); `test_devices_on_a_second_page_are_collected` (follow `total`); `test_missing_stats_are_an_error` (devices online but none has `stats` raises, naming the report's `omitted`, so the pass logs it).
- [ ] **Step 2: Implement.** Keep `parse_device`, and give it the device's `stats`. `raw` keeps only the value or the one temperature entry: the report also holds the site's public address, which must never be stored or logged.
- [ ] **Step 3: Run** `cd services/health && uv run pytest -m "not integration" -q`. Expected: pass. Commit: `fix(health): read the current UniFi MCP server`

### Task 5: Temperatures in the UniFi MCP server

A separate pull request in `mechubsec/rustunifimcp`, under that repo's own rules. Tasks 3 and 4 do not wait for it.

**Files:** Modify `rustunifimcp-core/src/redact.rs`. Test: beside the existing tests of `project_device_stats`, and `rustunifimcp/tests/redaction_sweep.rs`

- [ ] **Step 1: Failing test** `device_stats_keep_temperatures_and_nothing_else`: a record with `temperatures: [{"name": "CPU", "type": "cpu", "value": 41.5, "x_secret": "s"}]` keeps `name`, `type` and `value`, and drops `x_secret`.
- [ ] **Step 2: Implement.** Add `temperatures` to `DEVICE_STATS_FIELDS`, and narrow each entry to `name`, `type`, `value` as `WAN_PORT_FIELDS` does for the WAN ports.
- [ ] **Step 3: Run** `cargo test --workspace`, `cargo clippy` and `cargo fmt --check`. Expected: pass. Commit: `feat: keep device temperatures in the site health report`

### Task 6: Vendor access and rollout (live, after the deploy plan's Task 5)

- [ ] **Step 1 (operator):** on the Proxmox and UniFi vendor servers, issue a token named `ssdf-collector`, limited to `get_nodes`, `get_vms`, `get_containers`, `get_vm_config` on the first and to `unifi_list_resources`, `unifi_site_health_report` on the second. Put each straight into 704's `ENV.local`, not into a chat.
- [ ] **Step 2 (operator):** allow `show system resources` for `ssdf-collector` on the PAN-OS server, and `show lldp neighbors` on the Junos server.
- [ ] **Step 3:** on 704, set the two URLs to `https` and the servers' names, add `PROXMOX_CLUSTER` and `UNIFI_CONTROLLER`, and remove the three Junos devices the vendor server no longer knows from all three `JUNOS_DEVICES` lists.
- [ ] **Step 4:** `scripts/deploy.sh 704`.
- [ ] **Step 5 (operator):** release Task 5 and upgrade the UniFi server, test rig first. If the test rig's report shows no temperatures for any device, the controller does not send them: drop them from the plan.
- [ ] **Step 6: Done when**, two timer runs later, Junos, Proxmox, PAN-OS and UniFi have health rows under 15 minutes old, Proxmox and UniFi have topology rows under 15 minutes old, and the journal shows no `not found in device mapping` and no `Client failed to connect`. PAN-OS is exempt while its firewall is switched off.
