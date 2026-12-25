# OPNsense firewall log → SSDF

OPNsense sends its packet-filter log (`filterlog`) and its system logs to one
remote syslog target. SSDF receives them on **port 519**, the generic host-log
port, and splits them by program name:

| Lines | Stored in |
|---|---|
| `filterlog` (block and pass) | `ssdf.events`, `event_provider = 'opnsense'` |
| everything else, warning and worse | `ssdf.host_logs`, `source = 'syslog'` |

Validated against OPNsense 26.7. The parser is positional: re-run `vector test`
with fresh samples after a major OPNsense upgrade.

**Data classification:** internal network metadata (addresses, ports, rule ids).
No payloads and no user names.

## 1. Allow the sender

- Add the firewall's address to the TCP and UDP 519 rules of the ingest host's
  allow-list (`infra/firewall/ct102-ingest.nft` is the template). Give the
  firewall a fixed address or a DHCP reservation: lines from an address that is
  not listed are dropped silently.
- Add the firewall's host name (first label, lowercase) to
  `OBSERVER_HOSTNAME_RE` on the ingest host. Without it the events are stored
  with an empty `observer_hostname`.

## 2. Add the log target on OPNsense

System → Settings → Logging → Remote → **+**:

| Field | Value |
|---|---|
| Transport | TCP(4) |
| Applications, Levels, Facilities | leave empty (send everything) |
| Hostname | the ingest host, for example `198.51.100.150` |
| Port | `519` |
| RFC5424 | **on**. Off sends local time with no offset |

Save, then **Apply**.

## 3. What the events look like

| Firewall action | `event_action` | `event_outcome` |
|---|---|---|
| block (and reject) | `flow_deny` | `failure` |
| pass | `flow_start` | `success` |
| anything else, or a cut-off line | `unknown` | `unknown` |

- **Only rules with logging enabled produce events.** pf logs a pass once, when
  the connection opens. It never logs the close, so there are no byte counts;
  the size of the logged packet is in `ext['opnsense.packet_length']`.
- `rule_name` holds the rule id OPNsense logs (a UUID or a hash), not the rule's
  description, which is not in the log.
- OPNsense has no zones, so the interface name (`vtnet0`) fills
  `observer_ingress_zone` for inbound and `observer_egress_zone` for outbound.
- The typed address columns hold IPv4 only. IPv6 addresses are in
  `ext['opnsense.source_ip']` and `ext['opnsense.destination_ip']`.
- Default-deny logging also records multicast and broadcast noise from the local
  segment. Turn off "Log packets matched from the default block rules" if you do
  not want it stored.

## 4. Verify

    SELECT event_action, network_transport, count()
    FROM ssdf.events
    WHERE event_provider = 'opnsense' AND timestamp > now() - INTERVAL 5 MINUTE
    GROUP BY 1, 2

## Remove or roll back

Delete the target on OPNsense and apply, then take the address out of the
allow-list. Stored events expire with the table's 30-day retention.
