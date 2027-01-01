# SSDF ClickHouse Database

This directory contains ClickHouse DDL and configuration for SSDF.

## Migrations

- `001_events.sql` - Core events table
- `002_topology.sql` - Topology graph schema
- `003_topo_user.sql` - Read-only user for topology queries
- `004_entities.sql` - Entity table
- `005_entity_user.sql` - Read-only user for entity queries (also needs `RO_PW`: creates `ssdf_ro`)
- `006_observer_hostname.sql` - Observer hostname mapping
- `007_audit.sql` - Audit log table
- `008_public_views.sql` - Public views
- `009_audit_hash_chain.sql` - Hash chain for audit integrity
- `010_ro_settings_constraints.sql` - Read-only settings
- `011_entity_maint_user.sql` - Maintenance user for entities
- `012_backfill_paloalto_utc.sql.example` - Example backfill script (not auto-applied)
- `013_public_metrics.sql` - Public metrics tables
- `014_health_metrics.sql` - Health metrics tables
- `015_health_user.sql` - Health metrics user
- `016_audit_insert_dedup.sql` - Deduplication for audit inserts
- `017_audit_attribution.sql` - Audit attribution tracking
- `018_ssdf_ro_grants.sql` - Read-only grants
- `019_rule_usage_hourly.sql` - Hourly rule usage rollup
- `020_policy_versions.sql` - Policy version tracking
- `021_object_book_hash.sql` - Object-book hash tracking
- `022_audit_checkpoints.sql` - Signed audit-chain checkpoints
- `023_audit_evidence.sql` - Long-retention evidence tier
- `024_audit_ocsf_export.sql` - OCSF export for the audit chain
- `025_flow_tuples_daily.sql` - Daily flow-tuple rollup
- `026_events_ocsf_export.sql` - OCSF Network Activity export for events
- `027_events_ocsf_authentication.sql` - OCSF Authentication export for events
- `028_host_logs.sql` - Host logs table and per-minute sender liveness
- `029_policy_drift.sql` - Hash-chained policy-drift verdicts and insert-only writer
- `030_public_views_hide_segments.sql` - Public views without segment/site rows
- `031_ingest_user.sql` - Insert-only user for Vector

Run migrations from the repository root with:
`python3 scripts/run_migrations.py` (see
[`MIGRATION_RUNNER.md`](../../scripts/MIGRATION_RUNNER.md)). The `ssdf.migrations_applied` tracking table
is created by the runner itself, not by a numbered migration file, so a
fresh install always has somewhere to record migration 1's completion.
Migrations that create `CREATE USER ... BY '${VAR}'` service accounts (003,
005, 007, 008, 009, 011, 013, 015, 018, 019, 022-027, 029, 031) need the matching
`*_PW` environment variable set; the runner substitutes `${VAR}` /
`${VAR:-default}` placeholders itself and refuses to run if a required
variable is unset or empty. The full set of required variables (every
placeholder with no `:-default` across `infra/clickhouse/*.sql`) is:

```
ARCHIVER_PW, AUDIT_EXPORT_PW, AUDIT_PW, AUDIT_VERIFY_PW, CHECKPOINT_PW,
DEFINER_PW, DRIFT_PW, ENTITY_MAINT_PW, ENTITY_PW, EVENTS_EXPORT_PW,
EVENTS_OCSF_DEFINER_PW, FLOWTUPLES_PW, HEALTH_PW, INGEST_PW, OCSF_DEFINER_PW,
PUBLIC_PW, PUBMETRICS_PW, RO_PW, RULEUSAGE_PW, TOPO_PW, VIEW_PSEUDONYM_KEY_HI,
VIEW_PSEUDONYM_KEY_LO
```

`EVENTS_OCSF_DEFINER_PW` (026, 027) is deliberately a separate variable from
`OCSF_DEFINER_PW` (024): the two `*_ocsf_definer` users sit over different
base tables (`events` vs. `audit_evidence`/`audit_checkpoints`) and must not
share a credential across those privilege domains.

(`HEALTH_TTL_DAYS` has a default of 30 and is optional.)
`services/mcp-query/tests/test_run_migrations.py::test_readme_lists_every_required_placeholder`
fails if a new migration adds a placeholder without a matching README entry.

## Server config

Copy the files in `config.d/` to `/etc/clickhouse-server/config.d/` and restart
the server. `ssdf-tls.xml` enables HTTPS; `zz-ssdf-listeners.xml` turns off the
listeners SSDF does not use.

## systemd

### Single-Host Profile

The `ssdf-single-host.target` unit pulls in ClickHouse, the migration runner
and the MCP query service, in that order. It is a `.target`, not a service
with its own `ExecStart`: the ordering comes from each unit's own
`After=`/`Before=`/`Requires=`, so there is no single wrapper process whose
exit can be mistaken for "done" and tear the other two down (the
`ssdf-single-host.service` this replaced had that bug).

It runs everything on one machine, listening on `127.0.0.1` only.

You need:

- Linux with systemd, `sudo`, bash, `git`, `curl`, `openssl`, Python 3.11 or
  later with `venv` (Debian and Ubuntu: `python3-venv`) and
  [uv](https://docs.astral.sh/uv/).
- `clickhouse-server` and `clickhouse-client` from the
  [official packages](https://clickhouse.com/docs/install). Leave the
  `default` password empty if the installer asks. Step 3 sets it.

Run the steps once, in order, in bash, from the root of your clone. Running
step 3 again makes new passwords, but the database accounts keep the old ones.

1. Install the code under `/opt`.

```bash
umask 022
sudo mkdir -p /opt/ssdf
git archive HEAD | sudo tar -x -C /opt/ssdf
sudo python3 -m venv /opt/ssdf
sudo env UV_PROJECT_ENVIRONMENT=/opt/ssdf-mcp UV_PYTHON_DOWNLOADS=never \
  "$(command -v uv)" sync --locked --no-dev --no-editable \
  --python /usr/bin/python3 --project /opt/ssdf/services/mcp-query
```

2. Install the units. The drop-in points the MCP query service at this machine.
   The packaged ClickHouse service is turned off because it would use the same
   ports.

```bash
sudo systemctl disable --now clickhouse-server
sudo cp infra/clickhouse/ssdf-clickhouse.service infra/clickhouse/ssdf-migrate.service \
  infra/clickhouse/ssdf-single-host.target services/mcp-query/infra/ssdf-mcp-query.service \
  /etc/systemd/system/
sudo install -D -m 0644 infra/clickhouse/ssdf-mcp-query.single-host.conf \
  /etc/systemd/system/ssdf-mcp-query.service.d/single-host.conf
```

3. Make the secrets. All these files are owned by root, mode 0600, except the
   ClickHouse user file, which holds only a password hash.

```bash
sudo mkdir -p /etc/ssdf /etc/ssdf-mcp

# Password of the ClickHouse admin account (default), used by the migration runner.
sudo sh -c 'umask 077; openssl rand -hex 24 > /etc/ssdf/ch-migrate-password'

# Give ClickHouse the hash, and let that account create users.
sudo sh -c 'umask 027
hash=$(tr -d "\n" < /etc/ssdf/ch-migrate-password | sha256sum | cut -d" " -f1)
file=/etc/clickhouse-server/users.d/zz-ssdf-admin.xml
cat > "$file" <<EOF
<clickhouse><users><default>
  <password remove="1"/>
  <password_sha256_hex>$hash</password_sha256_hex>
  <access_management>1</access_management>
</default></users></clickhouse>
EOF
chgrp clickhouse "$file"'

# One password per database account. The VIEW_PSEUDONYM_KEY_* values must be
# unsigned 64-bit integers.
sudo sh -c 'umask 077
{ for name in ARCHIVER AUDIT_EXPORT AUDIT AUDIT_VERIFY CHECKPOINT DEFINER DRIFT ENTITY_MAINT ENTITY \
    EVENTS_EXPORT EVENTS_OCSF_DEFINER FLOWTUPLES HEALTH INGEST OCSF_DEFINER PUBLIC PUBMETRICS RO RULEUSAGE TOPO
  do echo "${name}_PW=$(openssl rand -hex 24)"; done
  for half in HI LO; do echo "VIEW_PSEUDONYM_KEY_$half=$(od -An -N8 -tu8 /dev/urandom | tr -d " ")"; done
} > /etc/ssdf/migrate-secrets.env'

# The passwords the MCP query service needs. With the verify account it continues
# the audit chain after a restart instead of starting a new one.
sudo sh -c 'umask 077; . /etc/ssdf/migrate-secrets.env
printf "CH_PASSWORD=%s\nCH_AUDIT_PASSWORD=%s\nCH_AUDIT_VERIFY_PASSWORD=%s\n" \
  "$RO_PW" "$AUDIT_PW" "$AUDIT_VERIFY_PW" > /etc/ssdf-mcp/secrets.env'

# A bearer token for your MCP client. The server gets only its digest.
# local_only says this token drives a model on hardware you control.
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/ssdf-mcp/client-token
digest=$(tr -d "\n" < /etc/ssdf-mcp/client-token | sha256sum | cut -d" " -f1)
printf "{\"sha256:%s\": {\"principal\": \"agent\", \"local_only\": true}}\n" "$digest" > /etc/ssdf-mcp/tokens.json'
```

4. Enable and start.

```bash
sudo systemctl daemon-reload
sudo systemctl enable ssdf-single-host.target
sudo systemctl start ssdf-single-host.target
```

5. Check it. After a few seconds this prints `401`: the server is up and
   refuses callers without the token.

```bash
curl -s -o /dev/null -w '%{http_code}\n' --retry 30 --retry-connrefused --retry-delay 1 \
  -X POST http://127.0.0.1:30032/mcp
```

Point your MCP client at `http://127.0.0.1:30032/mcp` and send the token in
`/etc/ssdf-mcp/client-token` as `Authorization: Bearer <token>`. See the
[token format](../../services/mcp-query/infra/tokens.README.md) to limit or
rotate tokens.

### Individual Services

The single-host profile depends on:
- `ssdf-clickhouse.service` - ClickHouse database
- `ssdf-migrate.service` - idempotent migration runner, one-shot
- `ssdf-mcp-query.service` - MCP query service

## The audit chain after a restart

At startup the MCP server links its next audit record to its last one. It looks in
this order, as `ssdf_audit_verify`:

1. `ssdf.audit`, which keeps 90 days.
2. `ssdf.audit_evidence`, the archive.
3. The newest checkpoint in `ssdf.audit_checkpoints`, when the archive no longer
   holds the record that checkpoint signed.

If `ssdf.audit` has no records and either of the other two tables cannot be read,
the server does not start, because it could begin a second chain without anyone
noticing. The error names the tables; check that they exist and that
`ssdf_audit_verify` has `SELECT` on them (migrations 022 and 023). A new chain
starts only when none of the three has a record, and the server logs it.

`verify_audit` accepts a chain that continues past expired records only with a
signed checkpoint. Without checkpoints it reports `missing_predecessor` and
`unreachable`.

## Configuration

See [`MIGRATION_RUNNER.md`](../../scripts/MIGRATION_RUNNER.md) for migration runner usage.
