# SSDF operational trust: make failures loud, and the live system match the repo

**Status:** approved by the operator on 2026-12-24
**Plans:** W1 and W6 in `plans/2026-12-24-ssdf-resolver-fix-and-main-guard.md`, W4 in
`plans/2026-12-24-ssdf-evidence-chain-verification.md`, W0 in a private note. The rest are written once
the work they depend on has landed.
**Date:** 2026-12-24
**Baseline:** `main` at 4749ea2, v0.2.0, live fabric inspected read-only on 2026-12-24
**Predecessors:** fabric_status (2026-08-19), M17 audit checkpoints, #85 trixie upgrade, #103/#104 plan

This repo is public. Access-control findings from the same review are workstream W0 and live in a
gitignored note, `docs/security/2026-12-24-access-findings.local`. W0 ships first.

## Problem

The code is in good shape. All 1,396 unit tests pass, ruff is clean, `pip-audit` finds nothing in
any of the eight lockfiles, and GitHub shows no open code, secret or dependency alerts. The
running system is not in the same shape, and nothing says so:

| # | Observed live | How long | Who was told |
|---|---|---|---|
| 1 | Entity resolver crashes on every run; no new assets or `communicated_with` edges | since 2026-12-23 00:07 UTC | nobody |
| 2 | `fabric_status` reported that resolver fresh (0.09 h) during the outage | same | n/a |
| 3 | Proxmox, UniFi and PAN-OS health collection writes nothing | at least 30 days (the table's TTL) | nobody |
| 4 | Three evidence audit chains get no checkpoints; the daily job exits 1 | last evidence checkpoint 2026-11-12 | nobody |
| 5 | One firewall logged 6.7M events in three days, almost all successful logins from the shared Junos MCP host | 2026-12-18 to 12-20 | nobody |
| 6 | `rule_usage_hourly` and `flow_tuples_daily` are empty: their timers were never installed | since the features merged | nobody |
| 7 | Both MCP hosts lag `main`; migration 029 is not applied; `migrations_applied` does not exist | since 2026-11-24 at least | nobody |
| 8 | `enforcement_points` returned `not_found` on 23 of 23 calls by the SOC agent | 2026-11-12 to 12-20 | visible only in `ssdf.audit` |

These share one cause: SSDF records its own health but never pushes it to anyone, and its health
signal has blind spots. A security agent that queries a silently stale fabric gets confident wrong
answers, which is worse than an error.

## Goal

1. No single event can stop a resolver.
2. A stale or failed component reaches the operator within 30 minutes, without anyone asking.
3. One command deploys a guest, and one command proves that it matches a commit.
4. The audit evidence chains verify again, and stay verifiable as rows age.
5. `main` cannot take a change that failed CI.

## Non-goals

- No dashboard, no metrics stack and no new datastore. The watcher is one script on a timer.
- No change to any existing MCP tool's name or arguments. Response changes are additive.
- No event aggregation at ingest. Junos auth events are 98% of Junos volume, but the whole events
  table is 524 MiB for 30 days. W2 alerts on storms instead. Revisit if storage or query cost bites.
- #105 (segments and sites) and #106 (paging and as-of) stay open and are not designed here.
- SSDF stays read-only towards security products.

**Anti-goal:** a noisy alerter. If it sends more than a handful of messages a week in steady state,
it will be muted, and we are back where we started.

---

## W1. One bad row must not stop a resolver

**Cause.** `build_flow_agg_sql` in `services/entity/src/ssdf_entity/chwriter.py` selects
`sum(network_bytes)`. The column is Nullable, so a group whose rows all lack a byte count returns
NULL. `resolve_entities.py:178` then calls `int(None)`. The trigger is a UniFi `flow_deny` event
that carries both IPs and no bytes. About one a day arrives, and each one breaks every run until it
leaves the 24-hour window. Four other queries over this column already use `ifNull` or `coalesce`.

**Change.**

1. Use `sum(ifNull(network_bytes, 0))` in the entity query and in
   `services/topo/src/ssdf_topo/resolver/flows.py`. Topo does not crash, but it stores the string
   `"None"` as the edge's byte count.
2. Add `contract`-marked tests in `services/entity` and `services/topo` that run both queries on
   real ClickHouse with an all-NULL group. Extend the `sql-contract` CI job to run them. That job
   covers only `mcp-query` SQL today, which is why this shipped.
3. After deploy, run the entity resolver once with `ENTITY_WINDOW_HOURS` large enough to cover the
   gap. Raw events are kept for 30 days, so nothing is lost if this happens before 2027-01-21.

**Done when:** the new tests fail on the old SQL and pass on the new; `ssdf-entity.service` has 24
hours of clean runs; the newest `observed` edge is under 15 minutes old.

## W2. Tell the operator

### W2a. Fix the blind spots in `fabric_manifest.py`

A probe must match only rows that its own subject writes, and must read a write time. Two fail:

- **`ssdf-entity`** probes `max(last_seen)` over all of `ssdf.entity_edges`. The hourly policy
  resolver writes that table too, so a dead entity resolver looks healthy for 15 minutes after each
  policy run. Filtering on `source = 'observed'` is not enough: on those rows `last_seen` is the
  newest *event* time, not the run time, although the manifest's note says otherwise. The longest
  gap between flow events in the last 14 days was 22 minutes, so that probe would raise false alarms.
  - Add `inserted_at DateTime64(3, 'UTC') DEFAULT toDateTime64(0, 3, 'UTC')` to `entity_edges` in a
    new migration. The entity writer sets it explicitly. Probe `max(inserted_at)` with
    `source = 'observed'`, and correct the note.
  - Do not default to `now64()`. ClickHouse computes a missing column's default at read time, so
    every old row would look freshly written.
  - The #103 plan provisionally claims number 030. Whichever lands first takes it.
- **`ssdf-health`** probes all of `ssdf.health_metrics`, so one live vendor hides three dead ones.
  Replace it with one subject per provider: `juniper`, `paloalto` and `proxmox`. The existing
  `unifi` source subject already covers the fourth.

Add `ssdf-rule-usage` and `ssdf-flow-tuples` once W3c turns them on. Write both rules into the
manifest's header comment, and add a unit test asserting that no two resolver subjects share the
same table and filter.

### W2b. `ssdf-watch`: a 10-minute timer on guest 702

One module in `services/mcp-query` that reuses `FabricTools`. Guest 702 already holds the reader
credentials and the token file, and it is separate from guest 704, where the resolvers fail.

Each pass evaluates:

- every `fabric_status` subject;
- **audit checkpoints, per chain:** a chain is stale when it has rows newer than its latest
  checkpoint and that checkpoint is over 36 hours old. A chain with rows and no checkpoint at all is
  stale too. Chains come from the rows themselves, so a new writer is covered without a config
  change. This check lives in the watcher and uses the `ssdf_audit_verify` identity. It is not a
  `fabric_status` subject, because the MCP query identity must not read the audit tables;
- **event storms:** any provider whose last full hour exceeds 10 times its trailing 7-day hourly
  median, with a floor of 50,000 events;
- **token expiry:** any token that expires within 14 days. Four active agent tokens expire between
  2027-01-05 and 2027-02-10, and their agents will simply start getting `forbidden`.

Behaviour:

- Notify on **state change only** (ok to bad, bad to ok), after two consecutive bad passes. State
  is a JSON file in the unit's `StateDirectory`.
- Send one daily summary at a fixed hour, even when all is well. Its absence is the sign that the
  watcher itself is dead.
- Deliver by HTTP POST of `{title, body, severity}` to `SSDF_ALERT_URL`. If it is unset, the unit
  fails at start. A failed delivery exits non-zero and keeps the old state, so the next pass
  retries.
- Send subject names, ages and counts only. Never send IP addresses, rule names or raw log text.

Per-unit `OnFailure=` hooks are rejected: the entity outage alone would have sent 273 messages a day.

**Done when:** stopping `ssdf-topo.timer` produces one alert within 30 minutes and one recovery
after restart; replaying the 2026-12-19 hourly counts in a unit test raises the storm alert; a week
of steady state sends only the daily summaries.

## W3. Make the live system match the repo

### W3a. `scripts/deploy.sh <guest> [--check]`

Deploys are hand-run rsyncs described in prose, and they have drifted. Guest 704 matches `main`
exactly. Guest 702 differs in five files and lacks three; guest 703 differs in six and lacks three.

The script holds one table that maps each guest to its services, units and venvs. For a deploy it:

1. refuses a commit that is not on `origin/main`, and ships `git archive` of it, so local edits
   cannot reach a guest;
2. syncs source, reinstalls hash-pinned dependencies if a lock changed, and installs **every** unit
   and timer the repo defines for that guest;
3. writes the commit SHA to `/opt/src/REVISION`;
4. restarts, then checks that units are active and the MCP edge answers.

`--check` changes nothing. It compares source hashes, unit files and enabled timers, lists the
differences and exits 1 if there are any. Secrets and `ENV.local` files are never copied or
printed; `--check` reports only variable names that the example file has and the host lacks.

`fabric_status` gains an additive `revision` field, so an agent can report what it is talking to.

### W3b. Adopt the migration runner

`scripts/run_migrations.py` has never run against the live database. A trial on an empty one found two
defects: it hangs when standard input is a pipe, and a fresh install stops at 005. Fix both and run
every migration in CI. Then compare the live schema with a freshly built one, close any difference,
run `--baseline 028`, and do a plain run to apply 029. After that, `deploy.sh`
refuses to deploy code to a guest while numbered migrations are pending.

### W3c. Turn on what was built

- Install the `ssdf-rule-usage` and `ssdf-flow-tuples` timers and backfill the 30 days of events
  still held. Until then `unused_rules` answers `unknown` for every rule. That is safe but useless.
- `rule_usage` returns `total_sessions: 0` with no hint that the rollup is empty. Add the
  `log_coverage` flag that `unused_rules` already computes.

### W3d. Repair the health collectors

- **UniFi:** the vendor MCP server was replaced. It speaks TLS and has other tools. Topology can be
  rebuilt on them, without ports and VLANs. CPU and memory come from its site health report.
  Temperatures need one more field in that server.
- **Proxmox:** the vendor MCP server was replaced. It has a new address and answers JSON, not text.
- **PAN-OS:** the vendor server refuses `show system resources` as not allowlisted. The fix is an
  allowlist entry on that server, outside this repo.
- **Junos:** three configured devices no longer exist in the vendor server's inventory. Remove them.
  `show lldp neighbors` is also refused by an allowlist, so topology gets no LLDP data.

**Done when:** `deploy.sh --check` exits 0 for 702, 703 and 704; `migrations_applied` lists 029; all
four providers have health rows under 15 minutes old; `unused_rules` returns a verdict other than
`unknown` for at least one rule.

## W4. Audit evidence chains that survive ageing

**Diagnosis: not tampering.** Across `ssdf.audit` and `ssdf.audit_evidence` together, all six
evidence chains have exactly one genesis row, no dangling links and no forks. (This checks linkage
only. SSDF cannot recompute content for rows hashed by an external writer.)

**Cause.** Live rows expire after 90 days, and older ones survive in `audit_evidence`. When a
chain's genesis expires, the verifier tries to reach a signed checkpoint by walking back through
archived rows. It refuses to walk through externally hashed rows (`_anchor_dangling_hash`), so an
evidence chain can anchor only if a checkpoint at least 88 days old sits on exactly the last expired
row. The job then refuses to checkpoint the unverified chain, so that checkpoint is never created.
**The failure cannot heal itself, and every evidence chain will hit it.**

**Change.** For the evidence tier, verify the union of `audit` and `audit_evidence`, deduplicated by
`row_hash` within each chain. The chain then runs from its real genesis, and no bridge is needed.
Archived rows get exactly the trust that live evidence rows already get: linkage, reachability and
signed checkpoints. The union must not hide tampering, so also report an archived copy that differs
from its live row, and an archived row that left the live table before it was 88 days old.
Sovereign and public chains keep the current path, because SSDF can recompute their content.

- `verify_audit` and `services/mcp-query/scripts/checkpoint_audit.py` must share this row loader, or
  they will disagree. Both cap archived rows at about 120 days today. For the evidence tier, load the
  whole archive: it holds 69 rows (29 KiB) now, so a plain query is enough. Both database identities
  already have the grants they need.
- `row_count` stays cumulative: `compute_next_checkpoint` walks forward from the previous head, so
  existing checkpoints remain valid and no chain needs a bootstrap.
- A checkpoint's head must still be present in the union, and `row_count` must not fall.
- **Known limit:** the archive's TTL is 410 days. The oldest evidence rows are from August 2026, so
  the same problem returns around October 2027. Leave a `shortcut:` comment naming that date.

**Related:** on 2026-12-24 one evidence writer recorded three approvals with an empty `principal`.
An approval nobody can be held to defeats the evidence tier. Add an `unattributed_approval` finding
to the verifier, reported but not blocking, and raise the cause with the writer's project.

**Done when:** `verify_audit` exits 0 on the live fabric; the job checkpoints every evidence chain
two days running; tests prove that deleting an archived row, or a live row, is still detected.

## W5. Answer "which firewall does this cross?"

The SOC agent has asked `enforcement_points` this 23 times and has never had an answer. All but one
of those calls were plain IP pairs, and at least one IP was not in the topology graph. The events
often do know. For all three distinct pairs asked in December, no firewall had logged that exact
pair, but one firewall had logged traffic for at least one of the endpoints.

1. **Now, small.** When `enforcement_points` cannot resolve an endpoint:
   - add `missing: ["src" | "dst"]`, and keep `error: "not_found"` so existing callers still work;
   - add `observed`: for each endpoint that is an IP, the firewalls that logged traffic for it in the
     window. Reuse `build_observers_for_ips_sql`, querying by IP. `observed_by` cannot be called
     directly, because it fails first when no entity exists;
   - say in the docstring that `observed` is evidence about one endpoint, **not** a proven path;
   - add `security_log` to the tool's data classes. It is already sovereign-only.

   `find_path` gets the same `missing` field. Device names given as an FQDN also miss in `get_entity`
   and `locate` (two calls), so let `find_node` retry a non-IP name by its first DNS label. That is
   new code; nothing does it for endpoint lookups today.
2. **Then #103, directed paths,** using Part B of
   `docs/superpowers/plans/2026-11-24-ssdf-drift-and-directed-paths.md`. That plan already lists its
   open decisions, and this spec does not repeat them.

**Done when:** replaying the December pairs returns the firewall that logged each known endpoint,
and every miss names the missing endpoint.

## W6. Guard `main`

- Add a ruleset on `main`: require the CI and gitleaks checks, and block force-push and deletion.
  Do not require reviews. This has one maintainer, and a rule that is always bypassed is noise.
- Add `.github/dependabot.yml`, weekly and grouped, for `uv` and `github-actions`.
- Pin actions by commit SHA, as the shared gitleaks workflow already is.
- Run the `sql-contract` job on ClickHouse 26.9, the live major version. CI tests on 24.8 today.

**Done when:** a pull request with a failing test cannot be merged.

## W7. Clear temporary state

Operator-approved, one guest at a time, after W1 to W3 have been stable for a week:

- three to six stacked snapshots on each of 700 to 704, the oldest from 2026-09-13;
- the Python 3.11 `/opt/*.prev` venvs, about 800 MB on 704 alone, and old `/opt/src.bak-*` copies;
- superseded `tokens.json.bak-*` files on 702 and `vector.toml.bak*` files on 700;
- httpx INFO logging on 704, which fills the journal's size cap in under three days and evicts the
  history needed to date an outage. Set the `httpx` and `mcp` loggers to WARNING.
  (Done in code in `ssdf_common.mcp_client`; takes effect at the next deploy.)

---

## Order and size

| Order | Work | Size | Depends on |
|---|---|---|---|
| 0 | W0 access hardening (private note) | config, one new DB user | nothing |
| 1 | W1 resolver fix | under 100 lines, mostly tests | nothing |
| 2 | W6 guard `main` | config only | nothing |
| 3 | W3a, W3b deploy and migrations | one script, about 200 lines | W0 |
| 4 | W2a manifest fixes | under 150 lines, one migration | W3b |
| 5 | W3c, W3d rollups and collectors | mostly config | W3a |
| 6 | W4 audit verifier | about 150 lines plus tests | nothing |
| 7 | W2b watcher | about 200 lines plus tests | W2a, W4, alert destination |
| 8 | W5 step 1, then #103 | small, then large | W3a |
| 9 | W7 cleanup | operator actions | W1 to W3 stable |

Each row is at least one pull request, small enough to review in one sitting. #103 needs several.

## Decisions for the operator

1. **Alert destination: decided 2026-12-24.** A self-hosted ntfy server, which is being set up
   separately. W2b waits for it, and must send ntfy's own field names.
2. **PAN-OS and Junos allowlists: decided 2026-12-24.** `show system resources` and
   `show lldp neighbors` may be allowed for the SSDF collector on the vendor MCP servers. Both are
   read-only. The change is part of W3d.
3. **Quiet vSRXs: decided 2026-12-24.** Many of them are meant to be off, so a quiet firewall is not
   a fault. The watcher leaves devices out, as designed, and `ingest_status` stays as it is.

## Calls made in this design

- The watcher runs on 702, not 704, and alerts on state changes rather than per failure.
- Evidence chains are verified over the union of both tables, rather than by changing the external
  checkpoint signer's payload.
- The deploy tool is a shell script in the style of `scripts/apply_*.sh`, not Ansible.
- Entity liveness gets a real write-time column rather than a longer budget on event time.
- `enforcement_points` falls back to log evidence, labelled as such, rather than guessing a path.
- Rule-usage and flow-tuple rollups are switched on rather than deleted, since the code is tested
  and the MCP tools that read them are already served.
