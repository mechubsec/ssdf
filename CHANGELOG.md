# Changelog

Release details are on the [releases page](https://github.com/mechubsec/ssdf/releases).

## Unreleased

- Hardening: migration 031 adds an insert-only ClickHouse user for Vector (needs `INGEST_PW`), and a ClickHouse drop-in turns off unused listeners.
- MCP: `observed_flows` returns the protocols and ports seen between sources and destinations, per firewall, from the daily flow rollup (sovereign tier only).
- The single-host systemd profile works as documented; a drop-in points the MCP server at the local ClickHouse.
- The MCP servers start on newer systemd, such as 257 in Debian 13. They refused the token file because systemd shows a loaded credential as mode 0440.
- The collectors log `httpx` and `mcp` at WARNING, so request lines no longer fill the journal.
- OPNsense firewall logs are parsed into `ssdf.events`.
- `scripts/deploy.sh` deploys a guest from `origin/main` and shows drift; dependencies are hash-pinned wheels.
- MCP: `rule_usage` reports log coverage, `fabric_status` reports the deployed revision, and the server accepts the names its nginx edge serves.
- Audit evidence: verification covers live and archived rows and reports more kinds of gaps.
- Audit chain: a server that was quiet for more than 90 days continues its chain from the archive or the newest checkpoint instead of starting a new one. It does not start if it cannot read them.
- Audit verification: a chain of which only the oldest records have expired is clean when a later, signed record links back to them and the archive still holds the last expired one.
- Migrations run on an empty database and without a terminal.
- Fixes to Junos global and full-hostname rule matching, the policy rollups, policy-drift queries and flows without a byte count.
- Hardening: migration 008 sends the view pseudonym key to ClickHouse as insert data, not as query text.

## 0.2.0 - 2026-08-27

- Token files store SHA-256 digests; `mint_token` creates tokens. Re-mint plaintext tokens.
- Optional per-principal call and concurrency limits.
- Audit rows record client name, model and actor type.

## 0.1.2 - 2026-08-27

- SQL builders run against a real ClickHouse in CI.
- Fixed a `DateTime64` type mismatch on ClickHouse 24.8.
- Eval questions for four more tools.

## 0.1.1 - 2026-08-26

- CI covers every service.
- Eval tool registry and three deploy scripts brought up to date.

## 0.1.0 - 2026-08-26

- First tagged release.
- Fixed short time windows silently returning no results.
