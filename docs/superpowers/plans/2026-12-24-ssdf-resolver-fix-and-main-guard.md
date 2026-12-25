# Resolver NULL-bytes fix and `main` guard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop one byte-less event from killing the entity resolver, recover the missing edges, and make CI a gate that `main` cannot bypass.

**Architecture:** Fix the aggregate in the two SQL builders that lack `ifNull`. Prove it with contract tests against a real ClickHouse, in the CI job that already exists for `mcp-query`. Then pin CI, add Dependabot, and put a ruleset on `main`.

**Tech Stack:** Python 3.12+, uv, pytest, ruff 0.12.4, ClickHouse 26.9 (contract tests), GitHub Actions and rulesets.

**Spec:** `docs/superpowers/specs/2026-12-24-ssdf-operational-trust-design.md`, W1 and W6

## Global Constraints

- No change to any MCP tool, and no new dependency.
- Per service: `cd services/<svc> && uv run pytest -m "not integration" -q`. Lint: `uvx ruff@0.12.4 check services` and `uvx ruff@0.12.4 format --check services`.
- Contract tests skip when `CH_CONTRACT_HOST` is unset, so the unit legs stay green without a database.
- This repo is public: no real addresses, hostnames or rule names in code, tests or commit messages.
- Branch from `origin/main`. Never push `main` directly. Steps marked **[operator]** change a live host or a GitHub setting and need the operator's go-ahead at that moment.

## Review Focus

1. A pair with some byte-less events and some normal ones must keep the real byte total, not become 0. (Task 1, `test_mixed_group_keeps_real_total`)
2. An edge written by the 24-hour run after the backfill must not lose pairs that only the backfill saw. (Task 3, step 5)
3. A contract test file that exists but is not listed in the CI job never runs. (Task 2, step 3 checks the job log for the test count)
4. A required check whose name changes blocks every merge forever. (Task 5, step 3 compares the names)
5. A Dependabot bump of one lockfile must not break the shared-version test. (Task 4, step 3)

---

### Task 1: Byte totals are never NULL

**Files:**
- Modify: `services/entity/src/ssdf_entity/chwriter.py:62`
- Modify: `services/topo/src/ssdf_topo/resolver/flows.py:21`
- Modify: `services/topo/tests/test_flows.py:9`
- Modify: `services/entity/pyproject.toml`, `services/topo/pyproject.toml` (pytest `markers`)
- Create: `services/entity/tests/test_flow_agg_contract.py`
- Create: `services/topo/tests/test_flow_agg_contract.py`

**Interfaces:**
- Consumes: `build_flow_agg_sql(window_hours: int, tenant: str) -> tuple[str, dict]` (both services), `resolve_entities(flow_aggregates, bindings, tenant)`, `flow_to_edges(agg, tenant)`.
- Produces: the same functions, whose `bytes` column is now always a `UInt64`. Task 2 runs the two new test files.

- [ ] **Step 1: Start a throwaway ClickHouse and load the schema**

```bash
docker run -d --rm --name ssdf-contract -e CLICKHOUSE_SKIP_USER_SETUP=1 -p 127.0.0.1:18123:8123 clickhouse/clickhouse-server:26.9-alpine
python3 scripts/apply_contract_schema.py --host 127.0.0.1 --port 18123
```

Expected: `13 statements applied`.

- [ ] **Step 2: Register the marker** in both `pyproject.toml` files, next to `integration`:
`"contract: requires only a throwaway ClickHouse; runs in CI against a service container"`

- [ ] **Step 3: Write the failing tests**

Both files use `pytestmark = pytest.mark.contract` and a module-scoped `raw` fixture copied from `services/mcp-query/tests/test_sql_contract.py` (skips without `CH_CONTRACT_HOST`). Use tenant `t_flowagg_entity` or `t_flowagg_topo`. The fixture deletes that tenant's rows from `ssdf.events`, then inserts these with a timezone-aware `timestamp` of now:

| source_ip | destination_ip | event_provider | network_bytes |
|---|---|---|---|
| 203.0.113.1 | 203.0.113.2 | unifi | NULL |
| 203.0.113.3 | 203.0.113.4 | juniper | NULL |
| 203.0.113.3 | 203.0.113.4 | juniper | 100 |

A helper `_rows(raw)` runs `build_flow_agg_sql(24, TENANT)` and returns a list of dicts keyed by column name.

Entity:

```python
def test_all_null_group_sums_to_zero(raw):
    row = next(r for r in _rows(raw) if r["src_ip"] == "203.0.113.1")
    assert row["bytes"] == 0

def test_mixed_group_keeps_real_total(raw):
    row = next(r for r in _rows(raw) if r["src_ip"] == "203.0.113.3")
    assert (row["bytes"], row["flows"]) == (100, 2)

def test_resolver_survives_a_flow_without_bytes(raw):
    _, edges = resolve_entities(_rows(raw), [], TENANT)
    totals = {e["attrs"]["bytes"] for e in edges if e["edge_type"] == "communicated_with"}
    assert totals == {"0", "100"}
```

Topo: the same first two tests, plus:

```python
def test_talked_to_edge_never_stores_the_string_none(raw):
    edges = flow_to_edges(_rows(raw), TENANT)
    assert {e["attrs"]["bytes"] for e in edges if e["edge_type"] == "talked_to"} == {"0", "100"}
```

If `COMMUNICATED_WITH` or `TALKED_TO` is not that literal string, import the constant.

- [ ] **Step 4: Run them and see them fail**

```bash
cd services/entity && CH_CONTRACT_HOST=127.0.0.1 CH_CONTRACT_PORT=18123 uv run pytest tests/test_flow_agg_contract.py -m contract -q
cd services/topo && CH_CONTRACT_HOST=127.0.0.1 CH_CONTRACT_PORT=18123 uv run pytest tests/test_flow_agg_contract.py -m contract -q
```

Expected: the all-NULL tests fail with `None != 0`, the entity resolver test raises `TypeError: int() argument must be ... not 'NoneType'`, and `test_mixed_group_keeps_real_total` passes already.

- [ ] **Step 5: Fix both builders.** Replace `sum(network_bytes) AS bytes` with `sum(ifNull(network_bytes, 0)) AS bytes`. Change the assertion at `test_flows.py:9` to `"sum(ifNull(network_bytes, 0))"`. Leave `resolve_entities.py:178` alone: the query is the root cause, and it is the only producer of that column.

- [ ] **Step 6: Run step 4 again, then both unit suites and ruff.** Expected: all pass.

- [ ] **Step 7: Commit** `fix(entity,topo): treat a flow without a byte count as zero bytes`

### Task 2: CI runs those tests, on the live ClickHouse version

**Files:**
- Modify: `.github/workflows/ci.yml` (job `sql-contract`)

**Interfaces:**
- Consumes: the two test files from Task 1.
- Produces: the job name `SQL contract (real ClickHouse)`, unchanged. Task 5 requires it by that name.

- [ ] **Step 1: Change the service image** from `clickhouse/clickhouse-server:24.8-alpine` to `clickhouse/clickhouse-server:26.9-alpine`. Checked on 2026-12-24: the 57 existing contract tests pass on 26.9.59.

- [ ] **Step 2: Add a step after `SQL contract tests`**

```yaml
      - name: Resolver SQL contract tests
        working-directory: .
        env:
          CH_CONTRACT_HOST: 127.0.0.1
          CH_CONTRACT_PORT: "8123"
        run: |
          for service in entity topo; do
            (cd "services/$service" && uv sync --extra dev && uv run pytest tests/test_flow_agg_contract.py -m contract -q)
          done
```

GitHub runs this with `bash -e`, so a failure in either service fails the step.

- [ ] **Step 3: Push the branch, open the pull request, and read the job log.** Expected: `3 passed` for each service, not `skipped`.

- [ ] **Step 4: Commit** `ci: run resolver SQL against ClickHouse 26.9`

### Task 3: Deploy to guest 704 and recover the gap **[operator]**

Starts after the pull request for Tasks 1 and 2 is merged. Must finish before **2027-01-21**, when the first missing events expire. `deploy.sh` (W3a) does not exist yet, so this is a one-off. Guest 704 matched `main` exactly on 2026-12-24, so nothing else changes.

- [ ] **Step 1: Back up the two source trees**

```bash
ssh root@pve2.example.com "pct exec 704 -- tar -C /opt/src -czf /root/src-pre-nullbytes.tgz entity topo"
```

- [ ] **Step 2: Copy the merged source.** The installs are editable, and the services are one-shot timers, so nothing needs a restart.

```bash
git fetch origin && git archive origin/main services/entity/src services/topo/src | ssh root@pve2.example.com "pct exec 704 -- tar -x --strip-components=1 -C /opt/src"
```

- [ ] **Step 3: Run one normal pass.** `systemctl start ssdf-entity.service` on 704. Expected: `Result=success`.

- [ ] **Step 4: Run one long pass** covering the gap plus a day. `env` is needed because `EnvironmentFile` would otherwise win. On 704:

```bash
HOURS=$(( ($(date +%s) - $(date -ud '2026-12-23 00:00' +%s)) / 3600 + 24 ))
systemd-run --wait --pipe -p DynamicUser=yes -p EnvironmentFile=/etc/ssdf-entity/ENV.local env ENTITY_WINDOW_HOURS=$HOURS /opt/ssdf-entity/bin/python -m ssdf_entity.resolve_main
```

- [ ] **Step 5: Check the result** on guest 701, after at least one more timer run:

```sql
SELECT count(), max(entity_edges.last_seen) FROM ssdf.entity_edges FINAL
WHERE source = 'observed' AND edge_type = 'communicated_with' AND entity_edges.last_seen >= '2026-12-23 00:07:00';
```

Expected: a non-zero count, a maximum under 15 minutes old, and a count that does not drop after the next timer run.

- [ ] **Step 6: Check again after 24 hours.** `journalctl -u ssdf-entity.service --since -24h` shows no `TypeError` and no failed run.

**Rollback:** `tar -C /opt/src -xzf /root/src-pre-nullbytes.tgz` on 704.

### Task 4: Pin actions and add Dependabot

**Files:**
- Modify: `.github/workflows/ci.yml` (four `checkout` and three `setup-uv` lines)
- Create: `.github/dependabot.yml`

- [ ] **Step 1: Pin by commit.** These were the commits behind `v4` and `v5` on 2026-12-24. Resolve them again with `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha` and use the newer one if it moved.

```yaml
uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86 # v5
```

- [ ] **Step 2: Create `.github/dependabot.yml`**

```yaml
version: 2
updates:
  - package-ecosystem: uv
    directories: ["/services/*"]
    schedule: {interval: weekly}
    groups:
      python: {patterns: ["*"]}
  - package-ecosystem: github-actions
    directory: /
    schedule: {interval: weekly}
    groups:
      actions: {patterns: ["*"]}
```

- [ ] **Step 3: After merge, check the first run** under Insights, Dependency graph, Dependabot. Expected: all eight service directories are listed without errors. Any pull request it opens must pass `services/common/tests/test_version_consistency.py`; if it does not, fix the Dependabot config, not the test.

- [ ] **Step 4: Commit** `ci: pin actions by commit and add dependabot`

### Task 5: Require green CI on `main` **[operator]**

A GitHub setting, so there is no file. Do this after Tasks 2 and 4 are merged.

- [ ] **Step 1: Create the ruleset.** `15368` is the GitHub Actions app, so no other app can report these checks. CodeQL's two `Analyze` checks are left out, because GitHub's default setup owns them and may rename or skip them.

```bash
gh api -X POST repos/mechubsec/ssdf/rulesets --input - <<'JSON'
{
  "name": "main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "required_status_checks", "parameters": {
      "strict_required_status_checks_policy": false,
      "required_status_checks": [
        {"context": "ruff (check + format)", "integration_id": 15368},
        {"context": "pytest (common)", "integration_id": 15368},
        {"context": "pytest (entity)", "integration_id": 15368},
        {"context": "pytest (evals)", "integration_id": 15368},
        {"context": "pytest (health)", "integration_id": 15368},
        {"context": "pytest (mcp-query)", "integration_id": 15368},
        {"context": "pytest (policy)", "integration_id": 15368},
        {"context": "pytest (public-metrics)", "integration_id": 15368},
        {"context": "pytest (topo)", "integration_id": 15368},
        {"context": "SQL contract (real ClickHouse)", "integration_id": 15368},
        {"context": "vector test (VRL unit tests)", "integration_id": 15368},
        {"context": "secrets / gitleaks", "integration_id": 15368}
      ]}}
  ]
}
JSON
```

This also stops direct pushes of untested commits, so every change now goes through a pull request.

- [ ] **Step 2: Prove it blocks.** Open a pull request that adds `assert False` to one test. Expected: `gh pr view <n> --json mergeStateStatus` reports `BLOCKED`. Close the pull request and delete its branch.

- [ ] **Step 3: Prove it allows.** Every required name must match a check on the latest `main` commit:

```bash
gh api "repos/mechubsec/ssdf/commits/main/check-runs?per_page=50" --jq '.check_runs[].name' | sort
```

Expected: all 12 names from step 1 appear. A name that does not appear would block every merge.

**Rollback:** `gh api -X DELETE repos/mechubsec/ssdf/rulesets/<id>`.
