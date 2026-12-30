"""Append-only audit of MCP tool calls (M7a) with a per-tier hash chain (M3).

Best-effort by design: an audit write failure is logged to stderr and never fails
the tool call. Rows are inserted by a dedicated INSERT-only ``ssdf_audit`` CH user
on a connection separate from the ``ssdf_ro`` query path. Each row carries
``prev_hash``/``row_hash`` linking it to the previous row of the SAME tier written
by this process, so tampering (edits, deletions, reorders) is later detectable by
``verify_audit``. The chain head is kept in-process and seeded at startup via the
read-only ``ssdf_audit_verify`` identity (``_seed_last_hash``); the insert path
itself never reads.
"""

from __future__ import annotations

import datetime as _dt
import json
import sys
import threading
from typing import Any, Callable, Iterable

from .audit_chain import compute_row_hash
from .config import ch_tls_kwargs
from ssdf_common.config import ConfigError

# The nine stored business fields (what build_audit_row produces).
AUDIT_BASE_COLUMNS: list[str] = [
    "ts",
    "principal",
    "tier",
    "tool",
    "args",
    "data_classes",
    "decision",
    "row_count",
    "error",
]
# Attribution (issue #9, migration 017). Listed separately from the base nine
# because audit_chain.canonical() treats them as a conditional tail, not as
# part of the original fixed form.
AUDIT_ATTRIBUTION_COLUMNS: list[str] = ["client_name", "model_id", "actor_type"]
# Full insert column order MUST match infra/clickhouse/007_audit.sql +
# 009_audit_hash_chain.sql + 017_audit_attribution.sql.
AUDIT_COLUMNS: list[str] = (
    AUDIT_BASE_COLUMNS + AUDIT_ATTRIBUTION_COLUMNS + ["prev_hash", "row_hash"]
)


def build_audit_row(
    *,
    principal: str,
    tier: str,
    tool: str,
    args: Any,
    data_classes: Iterable[str],
    decision: str,
    row_count: int,
    error: Any,
    ts: _dt.datetime | None = None,
    client_name: str = "",
    model_id: str = "",
    actor_type: str = "",
) -> dict:
    """Build the business fields of an audit row (pure; no hashes, no I/O).

    The three attribution fields (issue #9) default to empty, which is what an
    unattributed call genuinely is -- and what keeps such a row hashing exactly
    as it did before the columns existed.
    """
    return {
        "ts": ts or _dt.datetime.now(_dt.timezone.utc),
        "principal": principal,
        "tier": tier,
        "tool": tool,
        "args": json.dumps(args, default=str, sort_keys=True),
        "data_classes": list(data_classes),
        "decision": decision,
        "row_count": int(row_count),
        "error": str(error or ""),
        "client_name": str(client_name or ""),
        "model_id": str(model_id or ""),
        "actor_type": str(actor_type or ""),
    }


class Auditor:
    """Wraps a row-insert callable; chains hashes per process and swallows failures."""

    def __init__(self, insert: Callable[[dict], None], last_hash: str = ""):
        self._insert = insert
        self._last_hash = last_hash
        self._lock = threading.Lock()

    def record(self, **fields: Any) -> None:
        """Build, hash-chain, and insert one audit row; never raises."""
        row = build_audit_row(**fields)
        with self._lock:
            prev = self._last_hash
            row_hash = compute_row_hash(prev, row)
            row["prev_hash"] = prev
            row["row_hash"] = row_hash
            try:
                self._insert(row)
            except Exception as exc:  # best-effort: audit must not block a tool call
                print(f"[audit] insert failed: {exc}", file=sys.stderr)
                return
            self._last_hash = row_hash  # advance only after a successful insert


def _noop_insert(_row: dict) -> None:
    return None


def _chain_end_sql(table: str) -> str:
    """The newest row no other row in ``table`` points back to. ``ts`` alone can name an
    earlier row: concurrent calls stamp it before they take the chain lock."""
    return (
        f"SELECT row_hash, ts FROM {table} WHERE tier = {{tier:String}} AND row_hash != '' "
        f"AND row_hash NOT IN (SELECT prev_hash FROM {table} WHERE tier = {{tier:String}}) "
        "ORDER BY ts DESC LIMIT 1"
    )


# row_count orders a bootstrap checkpoint before the ordinary one signed in the same run.
_LATEST_CHECKPOINT_SQL = (
    "SELECT head_row_hash, parseDateTime64BestEffort(checkpoint_ts, 3, 'UTC'), "
    "head_row_hash IN (SELECT row_hash FROM ssdf.audit_evidence WHERE tier = {tier:String}) "
    "FROM ssdf.audit_checkpoints WHERE tier = {tier:String} AND server_id = '' "
    "ORDER BY checkpoint_ts DESC, row_count DESC LIMIT 1"
)


def _seed_last_hash(config, tier: str) -> str:
    """Find the hash this tier's next row must link to (read-only identity).

    ``ssdf.audit`` keeps 90 days, so a tier that was quiet for longer has no row left
    there. Its chain then continues from ``ssdf.audit_evidence``, or from the newest
    checkpoint when the archive no longer holds the row that checkpoint signed. The
    checkpoint's signature is not checked here: ``verify_audit`` checks it, and reports
    a chain that continues from a forged one.

    Raises ``RuntimeError``, so the server does not start, when ``ssdf.audit`` has no row
    and either of the others cannot be read. Only a tier with no record in any of the
    three starts a new chain.
    """
    if not config.ch_audit_verify_password:
        print(
            "[audit] CH_AUDIT_VERIFY_PASSWORD unset; chain starts fresh (not seeded from history)",
            file=sys.stderr,
        )
        return ""
    import clickhouse_connect

    verify_client = clickhouse_connect.get_client(
        host=config.ch_host,
        port=config.ch_port,
        username="ssdf_audit_verify",
        password=config.ch_audit_verify_password.get(),
        database=config.ch_database,
        **ch_tls_kwargs(config),
    )
    parameters = {"tier": tier}
    live = verify_client.query(_chain_end_sql("ssdf.audit"), parameters=parameters).result_rows
    if live:
        return live[0][0]
    try:
        archived = verify_client.query(
            _chain_end_sql("ssdf.audit_evidence"), parameters=parameters
        ).result_rows
        checkpoints = verify_client.query(_LATEST_CHECKPOINT_SQL, parameters=parameters).result_rows
    except Exception as exc:
        raise RuntimeError(
            f"[audit] ssdf.audit has no rows for tier {tier!r}, and ssdf.audit_evidence or "
            "ssdf.audit_checkpoints could not be read; refusing to start rather than begin a "
            "second chain (ssdf_audit_verify needs SELECT on both: migrations 022 and 023)"
        ) from exc
    if checkpoints:
        head, signed_at, head_is_archived = checkpoints[0]
        if not head_is_archived and (not archived or signed_at > archived[0][1]):
            return head
    if archived:
        return archived[0][0]
    print(f"[audit] no earlier records; starting a new chain for tier {tier!r}", file=sys.stderr)
    return ""


def make_ch_auditor(config, tier: str = "sovereign") -> Auditor:
    """Build a CH-backed Auditor, or a no-op one when no audit password is set.

    M16f: a missing audit password used to fail OPEN -- the server started
    anyway with every call going unrecorded. When ``MCP_AUDIT_REQUIRED`` is
    set, that becomes a startup failure instead, since an unaudited sovereign
    MCP server is a silent gap an operator should have to opt out of, not
    default into.
    """
    if not config.ch_audit_password:
        if config.audit_required:
            raise ConfigError(
                "MCP_AUDIT_REQUIRED is set but CH_AUDIT_PASSWORD is unset; "
                "refusing to start with audit disabled"
            )
        print("[audit] CH_AUDIT_PASSWORD unset; audit disabled (no-op)", file=sys.stderr)
        return Auditor(_noop_insert)
    import clickhouse_connect

    client = clickhouse_connect.get_client(
        host=config.ch_host,
        port=config.ch_port,
        username=config.ch_audit_user,
        password=config.ch_audit_password.get(),
        database=config.ch_database,
        **ch_tls_kwargs(config),
    )

    def insert(row: dict) -> None:
        client.insert(
            "ssdf.audit",
            [[row[col] for col in AUDIT_COLUMNS]],
            column_names=AUDIT_COLUMNS,
        )

    last_hash = _seed_last_hash(config, tier)
    return Auditor(insert, last_hash=last_hash)
