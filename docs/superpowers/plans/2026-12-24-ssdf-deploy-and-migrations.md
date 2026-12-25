# Deploy script and migrations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One command makes a guest run exactly what a commit on `main` says, and one command says whether it does.

**Architecture:** `scripts/deploy.sh` ships `git archive` of a commit to a guest through `pct exec`, installs hash-pinned dependencies and units, swaps the source directory and verifies. `scripts/run_migrations.py` gets two fixes and is then adopted on the live database. The rule-usage and flow-tuple timers are switched on through the same script.

**Tech Stack:** bash, Python 3.12+, uv 0.11, pytest, systemd, ClickHouse 26.9.

**Spec:** `docs/superpowers/specs/2026-12-24-ssdf-operational-trust-design.md`, W3a to W3c

## Global Constraints

- Public repo: only the placeholder host `root@pve2.example.com`, overridden by `PVE_HOST_SSH`. No real addresses.
- Never copy, print or compare the contents of `/etc/ssdf-*`. `--check` reports variable **names** only.
- `--check` changes nothing on the guest.
- MCP tool changes are additive. No tool or field is renamed or removed.
- Lint with ruff 0.12.4. `main` accepts changes only through a pull request with 12 passing checks.
- Implementers do not touch live guests. Task 5 is run by the controller.

## Facts checked live on 2026-12-24

- Guests have pip 25.1 and Python 3.13, no uv. The venvs hold editable installs of `/opt/src/<service>`.
- 702 and 703 share one venv, `/opt/ssdf-mcp` (common, policy, mcp-query). 704 has one venv per service, `/opt/ssdf-<service>`, each with common.
- Ten or more source and lock files on 702 and on 703 are behind `main`. 704's source matches; its lock files and two `pyproject.toml` files do not.
- `ssdf-archiver` and `ssdf-checkpoint` (service and timer) run on 702 but are not in the repo.
- The repo's two MCP units set `CH_HOST` to a placeholder address, because the repo is public. `EnvironmentFile` overrides `Environment`, but 702 and 703 don't set `CH_HOST` there yet.
- 704 has `runtime-max.conf` drop-ins. The repo's units already set `TimeoutStartSec`, so they are redundant.
- All 28 migrations were run on an empty ClickHouse 26.9 and compared with live. Two runner defects showed up (Task 1). Live matches, apart from 029 and one database user that a later pull request adds to the repo.

## Review Focus

1. The new dependencies fail to install halfway: the running source must still be the old one. (Task 2, `test_failed_install_leaves_the_old_source`)
2. The script is run from a checkout with local edits: none of them may reach the guest. (Task 2, `test_local_edits_are_not_shipped`)
3. The migration check itself cannot reach the database: the deploy must stop, not assume nothing is pending. (Task 2, `test_unreachable_database_blocks_the_deploy`)
4. A stray `.py` file on the guest that the repo doesn't have, such as a hand-made backup: `--check` must list it. (Task 2, `test_check_lists_extra_files`)
5. A new unit file is added to the repo but to no guest: it would silently never run. (Task 2, `test_every_unit_is_deployed_exactly_once`)

---

### Task 1: Migration runner works on an empty database and over a pipe

**Files:**
- Modify: `scripts/run_migrations.py`, `infra/clickhouse/005_entity_user.sql`, `infra/clickhouse/README.md`, `.github/workflows/ci.yml`
- Test: `services/mcp-query/tests/test_run_migrations.py`

Defects found: `record_migration` runs `clickhouse-client --query "INSERT …"` with the parent's stdin, so it waits forever when stdin is an open pipe (`ssh`, `pct exec`). And 005 grants to `ssdf_ro`, which only 018 creates, so a fresh install stops at 005.

- [ ] **Step 1: Write the failing test** `test_run_closes_stdin_unless_input_is_given`: with `subprocess.run` patched, `_run("x", ["true"], "")` passes `stdin=subprocess.DEVNULL`; `_run("x", ["true"], "", input="SELECT 1")` passes `input` and no `stdin`.
- [ ] **Step 2: Run it.** `cd services/mcp-query && uv run pytest tests/test_run_migrations.py -q`. Expected: 1 failed.
- [ ] **Step 3: Fix `_run`** so that it sets `stdin=subprocess.DEVNULL` when `input` is absent.
- [ ] **Step 4: Fix 005.** Before its first grant to `ssdf_ro`, add the same line 018 has: `CREATE USER IF NOT EXISTS ssdf_ro IDENTIFIED WITH sha256_password BY '${RO_PW}';`. Add `RO_PW` to the README's row for 005.
- [ ] **Step 5: Add a CI step** to the SQL contract job, after the contract tests: run `python3 scripts/run_migrations.py` twice against an empty ClickHouse, every `${VAR}` set to `12345`. Use a second service container, `clickhouse-migrations`, and a two-line `clickhouse-client` wrapper around `docker exec -i -e CLICKHOUSE_PASSWORD`. The first run must print `Successfully applied`, the second `All migrations already applied`. Do not close stdin in the step: that is the regression.
- [ ] **Step 6: Run the unit tests and lint.** Expected: all pass. Commit: `fix(migrations): run on an empty database and without a terminal`

### Task 2: `scripts/deploy.sh`

**Files:**
- Create: `scripts/deploy.sh`, `services/common/tests/test_deploy_script.py`
- Create: `services/mcp-query/infra/ssdf-archiver.{service,timer}`, `services/mcp-query/infra/ssdf-checkpoint.{service,timer}` (the controller attaches the live files, which hold paths but no secrets; copy them unchanged)
- Modify: `services/{entity,topo,health,policy,public-metrics}/pyproject.toml` only if `uv export` needs it; `justfile` (`deploy guest *args`)

**Interfaces:**
- Produces: `scripts/deploy.sh <702|703|704> [--check] [--rev <commit>]`. Exit 0 done or no drift, 1 drift or failed deploy, 2 usage or refused. `--rev` defaults to `origin/main`.
- Produces on the guest: `/opt/src/REVISION`, one line, the full commit SHA. `/opt/src.prev` is the previous source.

The table, as bash functions at the top of the file:

| Guest | venv: services | Units |
|---|---|---|
| 702 | `/opt/ssdf-mcp`: common policy mcp-query | `ssdf-mcp-query.service`, `ssdf-archiver.*`, `ssdf-checkpoint.*` |
| 703 | `/opt/ssdf-mcp`: common policy mcp-query | `ssdf-mcp-public.service` |
| 704 | `/opt/ssdf-<s>`: common + s, for entity, topo, health, policy, public-metrics | `ssdf-<s>.*` for each, plus `ssdf-rule-usage.*`, `ssdf-flow-tuples.*` |

Deploy, in this order:

1. Fetch `origin`. Refuse (exit 2) a commit that is not an ancestor of `origin/main`.
2. Read `migration_file` from `ssdf.migrations_applied` on 701. Refuse if a numbered migration in the commit is missing from it, or if the query fails. Refuse if a unit to be installed names an `EnvironmentFile` that the guest lacks, or sets a variable to a placeholder address or host that this file doesn't override.
3. Extract `git archive <commit>` for the guest's services into `/opt/src.new`, and write `REVISION`. The working tree is never read.
4. For each venv: `uv export --locked --no-dev --no-emit-project --no-emit-local` from the archived tree, locally. If its hash plus the hash of the services' `pyproject.toml` files differs from `<venv>/.ssdf-requirements`, run `pip install --require-hashes -r` on the guest. Record the new hash only after success.
5. Swap: remove `/opt/src.prev`, rename `/opt/src` to it, rename `/opt/src.new` to `/opt/src`. If a `pyproject.toml` changed, run `pip install --no-deps -e` for the venv's services.
6. Install the guest's units, `daemon-reload`, `enable --now` its timers, restart its long-running services.
7. Verify: each venv imports its packages; long-running services are active; on 702 and 703 the MCP edge answers 401 without a token; every timer is active. On failure print the rollback command, `deploy.sh <guest> --rev <previous REVISION>`, and exit 1.

`--check` prints one line per difference: `differs|missing|extra <path>` for files in `src/`, `scripts/` and `infra/`, `pyproject.toml` and `uv.lock` (ignoring `__pycache__` and `*.egg-info`), `unit <name> differs|missing`, `drop-in <path>` for any drop-in except `edge.conf`, `timer <name> not enabled`, `env <file> missing`, `env <file> lacks <NAME>` for names the example has or a unit sets to a placeholder, and `migration <file> pending`.

- [ ] **Step 1: Write the test harness.** Fixtures put `ssh`, `pct`, `systemctl`, `pip` and `clickhouse-client` stubs first on `PATH`. `ssh` runs its command locally, `pct exec <id> --` runs the rest, and the others log their arguments. `SSDF_DEPLOY_ROOT` (default empty) prefixes every guest path, so a temp directory stands in for the guest. The repo under test is a temp clone with its own `origin`.
- [ ] **Step 2: Write the failing tests:** the five named in Review Focus, plus `test_refuses_a_commit_not_on_main`, `test_pending_migration_blocks_the_deploy`, `test_check_changes_nothing` (temp guest is byte-identical before and after, no stub logged a mutating call), `test_check_is_clean_after_a_deploy` (exit 0), `test_env_check_prints_names_only` (a value placed in the fake `ENV.local` never appears in the output).
- [ ] **Step 3: Run them.** `cd services/common && uv run pytest tests/test_deploy_script.py -q`. Expected: all fail, script missing.
- [ ] **Step 4: Write `scripts/deploy.sh`**, `set -euo pipefail`, in the style of `scripts/apply_mcp_edge.sh`. Aim for 200 lines.
- [ ] **Step 5: Run the tests and `shellcheck scripts/deploy.sh`.** Expected: pass, no warnings.
- [ ] **Step 6: Commit:** `feat(deploy): one script to deploy a guest and to show drift`

### Task 3: `fabric_status` reports the revision

**Files:** Modify `services/mcp-query/src/ssdf_mcp_query/fabric_tools.py`. Test: `services/mcp-query/tests/test_fabric_tools.py`

- [ ] **Step 1: Failing tests:** `test_revision_is_reported` (a temp file holding `abc123\n` gives `result["revision"] == "abc123"`) and `test_missing_revision_is_null` (`None`, and `healthy` is unaffected).
- [ ] **Step 2: Implement** `_read_revision(path: str = "/opt/src/REVISION") -> str | None`, returning `None` on `OSError`. `FabricTools.__init__` takes `revision_file` with the same default. Add the field to the docstrings in `fabric_tools.py` and `server.py`.
- [ ] **Step 3: Run** `uv run pytest -m "not integration" -q`. Expected: pass. Commit: `feat(mcp): report the deployed revision in fabric_status`

### Task 4: `rule_usage` says when it has no data

**Files:** Modify `services/mcp-query/src/ssdf_mcp_query/rule_tools.py`. Test: `services/mcp-query/tests/test_rule_tools.py`

- [ ] **Step 1: Failing tests:** `test_rule_usage_reports_log_coverage_false_on_an_empty_rollup` (`total_sessions == 0`, `log_coverage is False`) and `test_rule_usage_reports_log_coverage_true_when_covered`.
- [ ] **Step 2: Implement:** resolve the window as `build_rule_usage_sql` does (default 24 hours), call the existing `_log_coverage`, and add `"log_coverage": bool` to the result. Say in the docstring that 0 sessions means nothing when it is false.
- [ ] **Step 3: Run the unit tests.** Expected: pass. Commit: `feat(mcp): rule_usage reports log coverage`

### Task 5: Roll out (controller, live, after Tasks 1 to 4 are merged)

Each step stops the rollout if its check fails.

- [ ] **Step 1: Repeat the schema comparison.** Only `029`, `migrations_applied` and the one user may differ.
- [ ] **Step 2: Baseline.** On 701, run `run_migrations.py --baseline 028`, then a plain run with a new `DRIFT_PW` to apply 029. Pass: a second plain run prints `All migrations already applied`.
- [ ] Before the first deploy of each guest, take a snapshot of it. Until a guest has one verified deploy, `pct rollback` is the way back: `deploy.sh` can't restore a hand-copied source together with its old units and packages. Remove the snapshots after a day without faults.
- [ ] **Step 3: Add `CH_HOST`** to `/etc/ssdf-mcp/secrets.env` on 703 and 702. **Deploy 703**, then **702**. Pass on 702: a tool call by an existing client is audited, and `ssdf-checkpoint.service` succeeds for every chain. The repo's units set `MCP_AUDIT_REQUIRED=1`, so a server without a working audit login refuses to start: roll back if that happens.
- [ ] **Step 4: Set new passwords** for `ssdf_ruleusage` and `ssdf_flowtuples` (no query by either is on record) and write `/etc/ssdf-rule-usage/ENV.local` and `/etc/ssdf-flow-tuples/ENV.local`, mode 600, on 704, with the same `CH_HOST`, `CH_PORT`, `CH_SECURE` and `CH_CA_FILE` as `/etc/ssdf-policy/ENV.local`. Run each service once by hand after the deploy: a timer looks healthy even when its runs fail.
- [ ] **Step 5: Deploy 704**, remove the five `runtime-max.conf` drop-ins, and reload systemd. Pass: every resolver's next run succeeds.
- [ ] **Step 6: Backfill once** with `RULE_USAGE_LOOKBACK_HOURS=720` and `FLOW_TUPLES_LOOKBACK_DAYS=30`. Both tables replace on re-insert, so a repeat is safe. If either hits a memory or time limit, use smaller windows.
- [ ] **Step 7: Done when** `deploy.sh --check` exits 0 for all three guests, and `unused_rules` gives a verdict other than `unknown` for at least one rule.
