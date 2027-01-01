<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">ssdf</h1>

<p align="center">
  <a href="https://github.com/mechubsec/ssdf/releases"><img alt="ssdf version" src="https://img.shields.io/github/v/release/mechubsec/ssdf?label=ssdf&color=BA3909"></a>
  <a href="https://github.com/mechubsec/ssdf/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/ssdf/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

SSDF (Sovereign Security Data Fabric) is a self-hosted data platform for firewall and security logs. Vector normalizes the logs, ClickHouse stores them, and LLM agents query them through read-only MCP tools.

## How to install

These steps give you a trial on one machine: the database schema and the MCP query server on `127.0.0.1`, with no log data. A production install puts each component on its own host under systemd; see [deployment](docs/reference.md#deployment).

### Manual

You need Linux, bash, `git`, `openssl`, Python 3.11 or later, [uv](https://docs.astral.sh/uv/), and a ClickHouse server on the same machine (tested with 26.9, HTTP on 8123 and native on 9000) with `clickhouse-client` and an admin account that may create users. Run the commands in bash.

```bash
git clone https://github.com/mechubsec/ssdf && cd ssdf
(cd services/mcp-query && uv sync --locked)

# Passwords for the database accounts and the server token, in a file only you can read.
# Run this once: the accounts keep the passwords from the first migration run.
(umask 077; mkdir -p ~/.config/ssdf
 { for name in ARCHIVER AUDIT_EXPORT AUDIT AUDIT_VERIFY CHECKPOINT DEFINER DRIFT ENTITY_MAINT ENTITY \
     EVENTS_EXPORT EVENTS_OCSF_DEFINER FLOWTUPLES HEALTH OCSF_DEFINER PUBLIC PUBMETRICS RO RULEUSAGE TOPO
   do echo "${name}_PW=$(openssl rand -hex 24)"; done
   for half in HI LO; do echo "VIEW_PSEUDONYM_KEY_$half=$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')"; done
   echo "MCP_AUTH_TOKEN=$(openssl rand -hex 32)"
 } > ~/.config/ssdf/secrets.env)

# Create the schema and accounts. CH_USER is your admin account.
set -a; . ~/.config/ssdf/secrets.env; set +a
read -rsp 'ClickHouse admin password: ' admin_password; echo
CH_USER=default CH_PASSWORD="$admin_password" python3 scripts/run_migrations.py

# Start the server.
set -a; . ~/.config/ssdf/secrets.env; set +a
cd services/mcp-query
CH_PASSWORD="$RO_PW" CH_AUDIT_PASSWORD="$AUDIT_PW" CH_AUDIT_VERIFY_PASSWORD="$AUDIT_VERIFY_PW" \
  MCP_AUDIT_REQUIRED=1 MCP_AUTH_TOKEN_LOCAL_ONLY=1 MCP_BIND=127.0.0.1 \
  uv run --locked python -m ssdf_mcp_query.server
```

From another terminal, `curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:30032/mcp` prints `401`: the server is up and refuses callers without the token.

### With an AI agent

Paste this into your AI coding agent:

```text
Set up a trial of SSDF from https://github.com/mechubsec/ssdf on this machine: the
ClickHouse schema and the MCP query server on 127.0.0.1, with no log ingest.
It needs Linux, bash, git, openssl, Python 3.11 or later, uv, and a ClickHouse server on
this machine with clickhouse-client and an admin account that may create users.
Check these first and tell me what is missing.
Clone the repository and follow "Manual" in its README, in bash. Create
~/.config/ssdf/secrets.env only if it does not exist, and never print it or its values.
Never ask me for a password or key in this chat. Give me the "Create the schema and
accounts" commands to run in my own terminal, because they ask for the admin password.
Wait until I tell you what the last line of the output was.
Ask for my approval, then start the server in the background and run the curl check.
It must print 401. Do not use the server's token or connect to it as an MCP client:
it is for models that run on my own hardware.
```

## How to use

Point an MCP client at `http://127.0.0.1:30032/mcp` (streamable HTTP) and send `Authorization: Bearer <MCP_AUTH_TOKEN>`. This is the **sovereign** tier: use it only from a model running on hardware you control. To connect from another host, see [remote access](docs/remote-access.md).

| Tools | What they answer |
| --- | --- |
| `describe_schema`, `query_flows`, `top_talkers`, `zone_matrix`, `observed_flows`, `run_sql` | Traffic and log queries; `run_sql` takes guarded `SELECT` only |
| `get_entity`, `locate`, `neighbors`, `find_path`, `topology_snapshot` | Who and where |
| `explain_access`, `configured_policies`, `rule_usage`, `unused_rules`, `change_impact`, `policy_drift` | What the firewall rules allow and do |
| `ingest_status`, `fabric_status`, `whoami` | Health and your own token |

| Setting | Effect |
| --- | --- |
| `MCP_PORT`, `MCP_BIND` | Listen address; default `0.0.0.0:30032` |
| `MCP_TOKENS_FILE` | One token per agent instead of `MCP_AUTH_TOKEN`; see [token format](services/mcp-query/infra/tokens.README.md) |
| `MCP_TIER=public` | Restricted tier; exposes only `whoami` until you [mark data shareable](docs/reference.md#mcp-tiers) |
| `CH_HOST`, `CH_SECURE=1` | ClickHouse on another host, which requires TLS |

The tools return data once logs arrive: see [ingest sources](docs/reference.md#ingest-sources) and the [onboarding guides](onboarding). The design, deployment, ingest ports, tiers and benchmarks are in the [reference](docs/reference.md).

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Hewlett Packard Enterprise, Juniper Networks, Palo Alto Networks, Ubiquiti, Proxmox Server Solutions or Deciso. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
