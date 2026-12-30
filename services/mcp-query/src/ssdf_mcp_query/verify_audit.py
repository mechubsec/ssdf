"""Offline tamper-evidence verifier for the ssdf.audit hash chain (M3).

Reads as the read-only ``ssdf_audit_verify`` identity, groups rows by
**(tier, server_id)**, and follows each chain's prev_hash -> row_hash linkage
from genesis (prev_hash == "").

Why per writer rather than per tier: the ``evidence`` tier has fifteen MCP
servers writing it. A single chain per tier would require every writer to
serialise against a shared head, and there is no such lock — so each seeds
``prev_hash=""`` and the tier acquires one accepted root per server. With many
roots, deleting an entire run removes a whole independent root and leaves
nothing unreachable, so the verifier reports clean on missing evidence. Grouped
by writer, each server has exactly one root, and a run that continues its
predecessor makes a wholesale deletion visible as ``missing_predecessor``
(ssdf#47). Rows without a ``server_id`` — every ``sovereign`` row — group by
tier alone and verify exactly as before.
Detects: content edits (recomputed hash != stored), deletions (a prev_hash naming
a missing row), and insertions/reorders (rows unreachable from genesis). Follows
the linkage, NOT ts ordering, so same-millisecond ts ties never false-positive.

Checkpoint signatures verify against a keyring (``CH_CHECKPOINT_VERIFY_KEY_PATHS``),
not a single key — see docs/checkpoint-key-rotation.md for how to rotate the
verifying key without making every pre-rotation checkpoint unverifiable.

Finding types (the ``type`` field of each reported issue):

- ``content_edit`` — a stored row_hash no longer matches its recomputed hash,
  or two copies of an evidence row (live/archive) differ (``chain_inputs``).
- ``missing_predecessor`` — a row's prev_hash names no present row and no
  trusted anchor.
- ``unreachable`` — a row is not reachable from genesis or a trusted anchor.
- ``duplicate_row`` — the same row_hash appears more than once in a tier.
- ``fork`` — two or more rows share the same prev_hash.
- ``unverifiable_checkpoint`` — a checkpoint's signature does not verify
  against the configured keyring.
- ``checkpoint_head_missing`` — a still-young checkpoint's head row is absent
  from both ``ssdf.audit`` and a vouching bridge row. Evidence-tier heads are
  required at any age.
- ``stale_checkpoint`` — a chain has rows newer than its latest verified
  checkpoint, and that checkpoint is itself overdue on the nominal schedule.
- ``checkpoint_count_regression`` — a chain's verified checkpoints do not
  have strictly increasing ``row_count`` in checkpoint_ts order.
- ``checkpoint_count_mismatch`` — an evidence checkpoint's head is present and
  links back to genesis, but not through ``row_count`` rows. BLOCKING.
- ``invalid_bootstrap`` — a signature-verified ``row_count == 0`` (bootstrap)
  checkpoint that is not the chain's earliest verified checkpoint. BLOCKING;
  it is not honoured as an anchor. A bootstrap that IS the earliest is an
  operator-attested trust-on-first-use anchor (scripts/checkpoint_audit.py
  ``--bootstrap``): exempt from the age and head-presence rules, and noted
  as ``anchor=attested(<checkpoint_ts>)`` by the CLI, not reported as an issue.
- ``unidentified_writer`` — an evidence-tier row's ``args`` carry no usable
  ``server_id`` to group it by writer.
- ``unattributed_approval`` — informational: an ``evidence:approval`` row names
  no principal (``approval_note``). Printed as a ``note`` line; it does not
  count as an issue or change the status or exit code.
- ``backdated_archive_row`` — an evidence row found only in the archive is old
  enough to have expired, but the row its prev_hash names is not. Expiry takes
  the oldest rows first, so honest archiving cannot produce this.
- ``premature_truncation`` — something looks younger than the TTL schedule
  says it should. Three distinct triggers share this type. The first two are
  informational to the checkpoint job; the third, from ``chain_inputs``, blocks
  it (an evidence row found only in the archive while still too young to have
  expired from ``ssdf.audit``). The other two:
  (1) the checkpoint being used as an anchor is itself not old enough that
  the rows it stands in for could have legitimately expired (see
  ``_is_old_enough_to_anchor``), and no archived copy of its head shows that
  they did; (2) the first evidence-tier row the bridge
  walk had to traverse to reach that anchor has a ``ts`` newer than the TTL
  schedule would allow for a row no longer in ``ssdf.audit`` (see
  ``_anchor_dangling_hash``) — the bridge still succeeds and no data is
  lost, but the row left the live table earlier than its normal retention
  age, which is itself worth surfacing (a misconfigured retention job, or an
  attempt to shrink the live table's forensic window).

Usage: python -m ssdf_mcp_query.verify_audit
Exit code 0 = all tiers clean; 1 = at least one issue (or 2 = config error).
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sys
from collections import defaultdict
from collections.abc import Iterable

from .audit_chain import compute_row_hash
from .checkpoint_verify import (
    Checkpoint,
    CheckpointVerificationError,
    is_bootstrap,
    verify_checkpoint_signature_from_keyring,
)
from .config import ch_tls_kwargs, load_config

# ssdf.audit's TTL (007_audit.sql / 009_audit_hash_chain.sql). A checkpoint
# can only legitimately stand in for rows that have actually had time to
# expire -- see _is_old_enough_to_anchor.
_AUDIT_TTL_DAYS = 90

# How much slack to give the checkpoint schedule (nominally daily) against
# _AUDIT_TTL_DAYS: a checkpoint taken up to this many days before the TTL
# boundary is still trusted, so an anchor is not rejected purely because the
# checkpoint job ran a little early relative to the exact expiry instant.
_CHECKPOINT_INTERVAL_SLACK_DAYS = 2

_VERIFY_COLUMNS = [
    "ts",
    "principal",
    "tier",
    "tool",
    "args",
    "data_classes",
    "decision",
    "row_count",
    "error",
    # Attribution (issue #9). MUST be selected: canonical() folds these into the
    # hash when present, so a verifier that ignored them would recompute the
    # nine-field form for an attributed row and report a false mismatch.
    "client_name",
    "model_id",
    "actor_type",
    "prev_hash",
    "row_hash",
]


def group_key(row: dict) -> tuple[str, str]:
    """The chain a row belongs to: its tier, and its writer when it names one.

    ``server_id`` lives inside the JSON ``args`` payload rather than in a
    column, so this parses defensively: a row whose args are absent, malformed
    or lack the field falls back to tier-only grouping, which is the historical
    behaviour and the right answer for sovereign rows.

    For an **evidence** row that fallback is a defect rather than a default, and
    :func:`writer_issue` reports it — see the note there.
    """
    raw = row.get("args") or ""
    server_id = ""
    if raw:
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            value = parsed.get("server_id")
            if isinstance(value, str):
                server_id = value
    return (row["tier"], server_id)


def writer_issue(row: dict) -> dict | None:
    """Report an evidence row that does not name the chain it belongs to.

    Evidence chains are keyed ``(tier, server_id)``. A row whose ``args`` are
    malformed, omit ``server_id``, or carry a non-string or empty one has no
    usable key, and grouping it under the tier alone is not harmless: several
    such rows share that bucket, each contributes its own root, and the whole
    set verifies as clean. That is precisely the deletion blind spot per-writer
    grouping was introduced to close, arrived at from the other direction.

    Only the evidence tier is held to this. Sovereign rows never carried a
    writer — all 20,193 of them predate the field — so requiring one there would
    turn every historical row into an issue over a rule that was never made
    about them.
    """
    if row.get("tier") != "evidence":
        return None
    _, server_id = group_key(row)
    if server_id:
        return None
    return {"type": "unidentified_writer", "row_hash": row.get("row_hash", "")}


def approval_note(row: dict) -> dict | None:
    """Informational note for an evidence approval that names no principal."""
    if row.get("tier") != "evidence" or row.get("tool") != "evidence:approval":
        return None
    if (row.get("principal") or "").strip():
        return None
    return {"type": "unattributed_approval", "row_hash": row.get("row_hash", "")}


def _parse_checkpoint_ts(checkpoint_ts: str) -> dt.datetime:
    """Parse a checkpoint's RFC3339 ``checkpoint_ts`` (millisecond precision,
    literal 'Z' -- the exact shape scripts/checkpoint_audit.py's
    ``format_checkpoint_ts`` produces)."""
    return dt.datetime.strptime(checkpoint_ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
        tzinfo=dt.timezone.utc
    )


_WRITER_HASH = re.compile(r"^sha256:[0-9a-f]{64}$")


def _content_recomputable(row: dict) -> bool:
    """Whether SSDF can recompute this row's ``row_hash`` from its stored columns.

    Evidence-tier rows are written by mecmcp-audit, whose ``row_hash`` digests the
    whole EvidenceRecord. That includes a nanosecond ``timestamp`` and fields
    (``kind``, ``outcome``, ...) that ssdf.audit never stores, so no reader can
    recompute it. Their integrity here rests on linkage, reachability and signed
    checkpoints; content integrity lives in the writer's own signed segments.
    See docs/audit-evidence-contract-v1.md, "Hash Chain Integrity".

    ``tier`` is itself mutable stored content, so it alone must not switch the
    check off: only an evidence row that also carries the writer's hash shape
    (``sha256:<hex>``; SSDF's own rows are bare hex) is exempt. A sovereign row
    relabelled ``evidence`` keeps its bare-hex hash and is still recomputed.
    """
    return not (row.get("tier") == "evidence" and _WRITER_HASH.match(row.get("row_hash") or ""))


def _is_old_enough_to_anchor(checkpoint_ts: str, now: dt.datetime) -> bool:
    """Whether the rows a checkpoint stands in for could actually have
    expired by ``now``.

    A checkpoint taken moments after a recent, not-yet-TTL-expired prefix of
    the chain was removed would otherwise verify just as cleanly as one
    anchoring a genuinely expired genesis, which would make an
    otherwise-detectable early deletion indistinguishable from ordinary TTL
    expiry. A checkpoint is only trusted as an anchor once it is old enough
    that the rows up to its head are past (or almost past) the TTL boundary
    on their own.
    """
    try:
        checkpoint_time = _parse_checkpoint_ts(checkpoint_ts)
    except ValueError:
        return False
    age = now - checkpoint_time
    return age >= dt.timedelta(days=_AUDIT_TTL_DAYS - _CHECKPOINT_INTERVAL_SLACK_DAYS)


def _verify_checkpoint_anchor(
    checkpoint: Checkpoint,
    keyring: dict[str, bytes] | None,
    now: dt.datetime,
    honoured_bootstraps: frozenset[Checkpoint] = frozenset(),
    archived_head: dict | None = None,
) -> dict | None:
    """Whether ``checkpoint`` may be trusted as an anchor: its signature must
    verify against ``keyring``, and it must be old enough that the rows
    it stands in for could actually have expired. Returns the issue to report
    when it fails either check, or ``None`` when it passes.

    A checkpoint can be much younger than the head it signs, when the chain had
    been quiet for a while. ``archived_head``, the archived copy of that head,
    then proves the age instead: its ``ts`` is covered by the signed hash.

    A signature-verified bootstrap in ``honoured_bootstraps`` (the chain's
    earliest verified checkpoint, ``row_count == 0``) skips the age rule: it
    attests that the rows before its head are already gone. Any other
    bootstrap anchors nothing.
    """
    if keyring is None:
        return {"type": "unverifiable_checkpoint", "row_hash": checkpoint.head_row_hash}
    try:
        verify_checkpoint_signature_from_keyring(checkpoint, keyring)
    except CheckpointVerificationError:
        return {"type": "unverifiable_checkpoint", "row_hash": checkpoint.head_row_hash}
    if is_bootstrap(checkpoint):
        if checkpoint in honoured_bootstraps:
            return None
        return {"type": "invalid_bootstrap", "row_hash": checkpoint.head_row_hash}
    if archived_head is not None and _bridge_row_vouches_for_head(archived_head, now):
        return None
    if not _is_old_enough_to_anchor(checkpoint.checkpoint_ts, now):
        return {"type": "premature_truncation", "row_hash": checkpoint.head_row_hash}
    return None


def _anchor_dangling_hash(
    prev_hash: str,
    checkpoints_by_head: dict[str, list[Checkpoint]],
    bridge_by_hash: dict[str, dict],
    keyring: dict[str, bytes] | None,
    now: dt.datetime,
    honoured_bootstraps: frozenset[Checkpoint] = frozenset(),
    anchors_used: list[Checkpoint] | None = None,
) -> tuple[bool, list[dict], list[dict]]:
    """Try to anchor one dangling ``prev_hash``: either directly against a
    checkpoint whose ``head_row_hash`` matches it, or by walking backward
    through evidence-tier rows (``bridge_by_hash``) until reaching one that
    does.

    A checkpoint taken on a fixed schedule does not generally sit at exactly
    the row that has just aged out of ``ssdf.audit`` -- it sits wherever the
    chain tip was when the job last ran, which under a per-row TTL is almost
    always a different row from whichever one expired most recently. The gap
    between the two is bridged through ``ssdf.audit_evidence``
    (023_audit_evidence.sql), which retains rows for far longer than
    ``ssdf.audit``'s TTL. Each bridge row's own content is recomputed and
    checked before its ``prev_hash`` is trusted to continue the walk, so a
    tampered bridge row cannot be used to extend the anchor further back. The
    direct-match case is simply a walk of length zero.

    Bounded by the number of distinct bridge rows available, so a cyclic or
    unresolvable bridge terminates rather than looping forever.

    Returns ``(anchored, issues, info_issues)``. ``issues`` follows the
    caller's existing discard-on-success convention (a failed earlier
    candidate's issue is noise once a later one succeeds, so the caller only
    keeps it when ``anchored`` is False). ``info_issues`` is returned
    regardless of ``anchored`` and is always reported by the caller: on a
    successful bridge (walk length > 0), it holds the TTL check
    ``_premature_bridge_departure_issue`` runs against the first bridge row
    traversed -- the one nearest the dangling hash, i.e. the row that most
    recently left ``ssdf.audit``. A direct match (walk length zero, no bridge
    row involved) has nothing to check there.
    """
    current = prev_hash
    visited: set[str] = set()
    issues: list[dict] = []
    first_bridge_row: dict | None = None
    for _ in range(len(bridge_by_hash) + 1):
        candidates = checkpoints_by_head.get(current)
        if candidates:
            for checkpoint in candidates:
                issue = _verify_checkpoint_anchor(
                    checkpoint, keyring, now, honoured_bootstraps, bridge_by_hash.get(current)
                )
                if issue is None:
                    if anchors_used is not None:
                        anchors_used.append(checkpoint)
                    return True, issues, _premature_bridge_departure_issue(first_bridge_row, now)
                issues.append(issue)
            return False, issues, []
        if current in visited:
            return False, issues, []
        visited.add(current)
        bridge_row = bridge_by_hash.get(current)
        if bridge_row is None:
            return False, issues, []
        if first_bridge_row is None:
            first_bridge_row = bridge_row
        if not _content_recomputable(bridge_row):
            # Its prev_hash is covered only by a digest SSDF cannot recompute, so
            # the link is unauthenticated: never extend an anchor through it.
            return False, issues, []
        if compute_row_hash(bridge_row["prev_hash"], bridge_row) != bridge_row["row_hash"]:
            issues.append({"type": "content_edit", "row_hash": bridge_row["row_hash"]})
            return False, issues, []
        current = bridge_row["prev_hash"]
    return False, issues, []


def _younger_than_ttl(row: dict, now: dt.datetime) -> bool:
    """Whether ``row`` is too young for ssdf.audit's TTL to have evicted it.
    A naive ``ts`` is UTC."""
    ts = row["ts"]
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    return now - ts < dt.timedelta(days=_AUDIT_TTL_DAYS - _CHECKPOINT_INTERVAL_SLACK_DAYS)


def _premature_bridge_departure_issue(
    first_bridge_row: dict | None, now: dt.datetime
) -> list[dict]:
    """Whether the row nearest the dangling predecessor — the first one a
    successful bridge walk actually had to traverse — left ``ssdf.audit``
    earlier than the TTL schedule would have evicted it.

    The bridge having succeeded already means no data was lost; this is a
    separate, informational signal about *why* the row was already gone from
    the live table: ordinary TTL expiry, or something else worth knowing
    about (a misconfigured retention job, or an attempt to shrink the live
    table's forensic window). ``first_bridge_row is None`` covers the
    walk-length-zero case — a dangling hash matching a checkpoint head
    directly, with no bridge row in between — which has nothing to check.
    """
    if first_bridge_row is None:
        return []
    if _younger_than_ttl(first_bridge_row, now):
        return [{"type": "premature_truncation", "row_hash": first_bridge_row["row_hash"]}]
    return []


# shortcut: the archive's TTL is 410 days, so a genesis from August 2026 expires in September 2027.
# Before then, evidence chains must be anchored on a signed checkpoint AND _checkpoint_head_issues
# must stop requiring heads older than the archive TTL (today it requires every evidence head).
def chain_inputs(
    chain: tuple[str, str], live: list[dict], archived: list[dict], now: dt.datetime
) -> tuple[list[dict], list[dict], list[dict]]:
    """(rows, bridge_rows, issues) to verify one chain with.

    Evidence chains are verified over the union of ``ssdf.audit`` (``live``)
    and ``ssdf.audit_evidence`` (``archived``): their writer hashes cannot be
    recomputed, so they can never be bridged. Live duplicates are kept for
    ``duplicate_row``; an archived copy is added only when its hash is not
    already present. Every other tier is returned unchanged.
    """
    if chain[0] != "evidence":
        return live, archived, []
    first_copy: dict[str, dict] = {}
    for row in live:
        first_copy.setdefault(row["row_hash"], row)
    rows = list(live)
    archive_only: list[dict] = []
    edited: set[str] = set()
    issues: list[dict] = []
    for row in archived:
        row_hash = row["row_hash"]
        if not row_hash:  # legacy rows share the empty hash and are never linked
            continue
        known = first_copy.get(row_hash)
        if known is None:
            first_copy[row_hash] = row
            rows.append(row)
            archive_only.append(row)
            if _younger_than_ttl(row, now):
                issues.append({"type": "premature_truncation", "row_hash": row_hash})
            continue
        differs = any(row.get(column) != known.get(column) for column in _VERIFY_COLUMNS)
        if differs and row_hash not in edited:
            edited.add(row_hash)
            issues.append({"type": "content_edit", "row_hash": row_hash})
    # After the loop, so a predecessor listed later in ``archived`` is still found.
    for row in archive_only:
        predecessor = first_copy.get(row["prev_hash"])
        if predecessor is None or _younger_than_ttl(row, now):
            continue
        if _younger_than_ttl(predecessor, now):
            issues.append({"type": "backdated_archive_row", "row_hash": row["row_hash"]})
    return rows, [], issues


def _depth_from_genesis(
    head: str, by_hash: dict[str, dict], depths: dict[str, int | None]
) -> int | None:
    """Rows from ``head`` back along ``prev_hash`` to genesis, inclusive; ``None``
    when the walk ends on an absent hash or loops. ``depths`` memoizes walks."""
    path: dict[str, None] = {}  # insertion-ordered set
    current = head
    while current not in depths and current in by_hash and current not in path:
        path[current] = None
        current = by_hash[current]["prev_hash"]
    depth = depths.get(current)
    for row_hash in reversed(path):
        depth = None if depth is None else depth + 1
        depths[row_hash] = depth
    return depths.get(head)


def _checkpoint_head_issues(
    checkpoints: list[Checkpoint],
    by_hash: dict[str, dict],
    bridge_by_hash: dict[str, dict],
    keyring: dict[str, bytes] | None,
    now: dt.datetime,
    honoured_bootstraps: frozenset[Checkpoint] = frozenset(),
) -> list[dict]:
    """Every checkpoint's signature is verified regardless of age; age only
    gates the head-presence check, and never for the evidence tier, whose rows
    all stay on disk (archive) far longer than ssdf.audit's TTL. An honoured
    bootstrap is exempt: its head is by definition already gone.

    A present evidence head must also sit ``row_count`` rows from genesis: its
    writer hashes cannot be recomputed, so a removed row with a relinked
    successor shows up only in the count."""
    if keyring is None:
        return []
    issues: list[dict] = []
    depths: dict[str, int | None] = {"": 0}
    for checkpoint in checkpoints:
        try:
            verify_checkpoint_signature_from_keyring(checkpoint, keyring)
        except CheckpointVerificationError:
            issues.append({"type": "unverifiable_checkpoint", "row_hash": checkpoint.head_row_hash})
            continue
        if checkpoint in honoured_bootstraps:
            continue
        if checkpoint.tier != "evidence" and _is_old_enough_to_anchor(
            checkpoint.checkpoint_ts, now
        ):
            continue
        if checkpoint.head_row_hash in by_hash:
            if checkpoint.tier != "evidence":
                continue
            depth = _depth_from_genesis(checkpoint.head_row_hash, by_hash, depths)
            if depth is not None and depth != checkpoint.row_count:
                issues.append(
                    {"type": "checkpoint_count_mismatch", "row_hash": checkpoint.head_row_hash}
                )
            continue
        bridge_row = bridge_by_hash.get(checkpoint.head_row_hash)
        if bridge_row is None or not _bridge_row_vouches_for_head(bridge_row, now):
            issues.append({"type": "checkpoint_head_missing", "row_hash": checkpoint.head_row_hash})
    return issues


def _bridge_row_vouches_for_head(bridge_row: dict, now: dt.datetime) -> bool:
    """Whether a bridge-tier (``ssdf.audit_evidence``) row may stand in as
    proof that a still-young checkpoint's head continues to exist.

    Requires both that the row is old enough to have legitimately reached
    this tier through the normal archival path, and that its content still
    recomputes to its stored hash.
    """
    if _younger_than_ttl(bridge_row, now):
        return False
    if not _content_recomputable(bridge_row):
        return False  # unauthenticated link, as in _anchor_dangling_hash
    return compute_row_hash(bridge_row["prev_hash"], bridge_row) == bridge_row["row_hash"]


# How old (as a multiple of the nominally-daily checkpoint schedule) the
# newest verified checkpoint for a chain may be, once that chain has rows
# newer than it, before the gap is itself reported. A module constant, not a
# config value: the default assumes the daily schedule documented alongside
# _CHECKPOINT_INTERVAL_SLACK_DAYS.
_STALE_CHECKPOINT_THRESHOLD_DAYS = 2


def _verified_checkpoints(
    checkpoints: list[Checkpoint], keyring: dict[str, bytes] | None
) -> list[Checkpoint]:
    """Checkpoints whose signature actually verifies. Checks that depend on
    a checkpoint's own claims (``checkpoint_ts``, ``row_count``) rather than
    just its presence must only trust ones that pass this -- an unverified
    claim is exactly as trustworthy as one fabricated by whoever has INSERT
    on ``audit_checkpoints``."""
    if keyring is None:
        return []
    verified = []
    for checkpoint in checkpoints:
        try:
            verify_checkpoint_signature_from_keyring(checkpoint, keyring)
        except CheckpointVerificationError:
            continue
        verified.append(checkpoint)
    return verified


def _stale_checkpoint_issue(
    rows: list[dict], verified_checkpoints: list[Checkpoint], now: dt.datetime
) -> dict | None:
    """A chain with rows newer than its latest checkpoint, where that
    checkpoint is itself more than ``_STALE_CHECKPOINT_THRESHOLD_DAYS`` past
    due on the nominal schedule.

    Nothing else in this module would ever notice a stopped checkpoint job,
    or a deletion of its rows: there would simply be no recent checkpoint
    left to check reachability or a head against, and every row written
    since quietly reverts to the pre-checkpoint (pre-MEC-565) blind spot.
    This flags that silence directly rather than waiting for a tamper that
    depends on it.
    """
    if not verified_checkpoints or not rows:
        return None
    latest = max(verified_checkpoints, key=lambda c: c.checkpoint_ts)
    try:
        latest_ts = _parse_checkpoint_ts(latest.checkpoint_ts)
    except ValueError:
        return None
    newest_row_ts = max(r["ts"] for r in rows)
    if newest_row_ts.tzinfo is None:
        newest_row_ts = newest_row_ts.replace(tzinfo=dt.timezone.utc)
    if newest_row_ts <= latest_ts:
        return None
    if now - latest_ts <= dt.timedelta(days=_STALE_CHECKPOINT_THRESHOLD_DAYS):
        return None
    return {"type": "stale_checkpoint", "row_hash": latest.head_row_hash}


def _checkpoint_order(checkpoint: Checkpoint) -> tuple[str, int]:
    """Chronological order; row_count breaks a checkpoint_ts tie so a bootstrap
    (0) deterministically precedes the ordinary checkpoint signed in its run."""
    return (checkpoint.checkpoint_ts, checkpoint.row_count)


def _bootstrap_checkpoints(
    verified_checkpoints: list[Checkpoint],
) -> tuple[frozenset[Checkpoint], list[dict]]:
    """Split verified bootstrap checkpoints into the one that may be honoured
    (it is the chain's EARLIEST verified checkpoint and not evidence-tier) and ``invalid_bootstrap``
    issues for every other. A bootstrap vouches for rows expired before
    checkpointing began, so it can only ever be the first checkpoint."""
    if not verified_checkpoints:
        return frozenset(), []
    earliest = min(verified_checkpoints, key=_checkpoint_order)
    # Evidence chains are verified from genesis over ssdf.audit and
    # ssdf.audit_evidence (chain_inputs), so none needs a bootstrap: never honour one.
    honoured = (
        frozenset([earliest])
        if is_bootstrap(earliest) and earliest.tier != "evidence"
        else frozenset()
    )
    issues = [
        {"type": "invalid_bootstrap", "row_hash": c.head_row_hash}
        for c in verified_checkpoints
        if is_bootstrap(c) and c not in honoured
    ]
    return honoured, issues


def _checkpoint_count_regression_issues(verified_checkpoints: list[Checkpoint]) -> list[dict]:
    """A legitimate checkpoint job's signed ``row_count`` is cumulative and
    must only grow between consecutive checkpoints for the same chain.
    Deleting checkpoint rows, or restarting the job against a stale
    baseline, can make the surviving sequence go flat or backward without
    ever touching ``ssdf.audit`` -- a tamper none of the other checks here
    can see, since they only look at ``ssdf.audit`` itself.
    """
    ordered = sorted(verified_checkpoints, key=_checkpoint_order)
    issues: list[dict] = []
    for prev, cur in zip(ordered, ordered[1:]):
        if cur.row_count <= prev.row_count:
            issues.append({"type": "checkpoint_count_regression", "row_hash": cur.head_row_hash})
    return issues


def _select_checkpoint_anchors(
    checkpoints: list[Checkpoint],
    keyring: dict[str, bytes] | None,
    dangling_prev_hashes: set[str],
    bridge_rows: list[dict],
    now: dt.datetime,
    honoured_bootstraps: frozenset[Checkpoint] = frozenset(),
    anchors_used: list[Checkpoint] | None = None,
) -> tuple[set[str], list[dict]]:
    """Pick which dangling predecessors can be anchored, either directly
    against a checkpoint or by bridging through evidence-tier rows
    (``_anchor_dangling_hash``).

    Only a dangling ``prev_hash`` is ever considered as a starting point --
    not simply "the most recent checkpoint for this chain". With a regular
    checkpoint schedule, the most recent checkpoint's head sits at or near
    the current chain tip, which is never what an expired genesis's
    successor points to; selecting it anyway would mean every chain reports
    tamper indefinitely once its genesis ages out.

    A checkpoint reached by neither a direct match nor a bridge walk from any
    dangling hash is never even verified: it is irrelevant to this chain's
    reachability and would only add a spurious ``unverifiable_checkpoint``
    issue for a signature nobody needed.
    """
    checkpoints_by_head: dict[str, list[Checkpoint]] = defaultdict(list)
    for checkpoint in checkpoints:
        checkpoints_by_head[checkpoint.head_row_hash].append(checkpoint)
    bridge_by_hash = {r["row_hash"]: r for r in bridge_rows}

    anchors: set[str] = set()
    issues: list[dict] = []
    for prev_hash in dangling_prev_hashes:
        anchored, hash_issues, info_issues = _anchor_dangling_hash(
            prev_hash,
            checkpoints_by_head,
            bridge_by_hash,
            keyring,
            now,
            honoured_bootstraps,
            anchors_used,
        )
        issues.extend(info_issues)
        if anchored:
            anchors.add(prev_hash)
        else:
            issues.extend(hash_issues)
    return anchors, issues


def _signed_predecessors(
    verified_checkpoints: list[Checkpoint], by_hash: dict[str, dict]
) -> set[str]:
    """The ``prev_hash`` where each signed, still-live head's own history leaves
    ``ssdf.audit``. Every row on the way back must recompute to its stored hash, so
    the signature on the head covers that ``prev_hash`` too. A bootstrap signs a head
    that is already gone, so it has no live history to follow."""
    ends: set[str] = set()
    visited: set[str] = set()
    for checkpoint in verified_checkpoints:
        row = None if is_bootstrap(checkpoint) else by_hash.get(checkpoint.head_row_hash)
        while row is not None and row["row_hash"] not in visited:
            visited.add(row["row_hash"])
            if compute_row_hash(row["prev_hash"], row) != row["row_hash"]:
                break
            if row["prev_hash"] not in by_hash:
                ends.add(row["prev_hash"])
            row = by_hash.get(row["prev_hash"])
    return ends


def verify_tier(
    rows: list[dict],
    checkpoints: list[Checkpoint] = (),
    bridge_rows: list[dict] = (),
    keyring: dict[str, bytes] | None = None,
    now: dt.datetime | None = None,
    check_freshness: bool = True,
) -> list[dict]:
    """Verify one tier's rows; see :func:`verify_tier_detailed`."""
    return verify_tier_detailed(rows, checkpoints, bridge_rows, keyring, now, check_freshness)[0]


def verify_tier_detailed(
    rows: list[dict],
    checkpoints: list[Checkpoint] = (),
    bridge_rows: list[dict] = (),
    keyring: dict[str, bytes] | None = None,
    now: dt.datetime | None = None,
    check_freshness: bool = True,
) -> tuple[list[dict], str | None]:
    """Verify one tier's rows. Returns ``(issues, attested_ts)``: ``attested_ts``
    is the ``checkpoint_ts`` of the bootstrap checkpoint the chain's anchoring
    relied on, else ``None`` (a note, not an issue).

    The issue list is empty when clean. Returns a list of issue dicts (empty == clean).

    Rows written before migration 009 carry prev_hash='' / row_hash='' (column
    DEFAULT) and are excluded: the first hashed row per tier is that tier's
    chain start. A blanked-hash tamper on a chained row is still caught — its
    successor's prev_hash names a now-missing row_hash (missing_predecessor).

    ``checkpoints`` and ``keyring`` are only consulted when this
    chain's genesis row is absent from ``rows`` -- i.e. it has expired past
    the 90-day TTL. Callers that never pass them get exactly today's
    behaviour: an expired genesis makes every surviving row ``unreachable``.

    ``bridge_rows`` are this chain's archived rows (``ssdf.audit_evidence``);
    evidence chains pass none (see ``chain_inputs``). They outlive
    ``ssdf.audit``'s TTL by a wide margin and let a dangling predecessor be
    traced back to a checkpoint that does not sit exactly at the row the TTL
    most recently evicted -- see ``_anchor_dangling_hash``.
    Callers that never pass them get only the direct-match case: a dangling
    hash anchors only when some checkpoint's ``head_row_hash`` matches it
    exactly.

    ``now`` is when "old enough to have expired" is measured from; defaults
    to the real current time. Only matters together with ``checkpoints`` --
    see ``_is_old_enough_to_anchor``.

    ``check_freshness`` gates the ``stale_checkpoint`` issue only -- every
    other check still runs. The checkpoint job itself is the only remedy for
    a stale checkpoint, so it calls this with ``check_freshness=False``;
    otherwise a lapsed checkpoint can never be renewed, since the job skips
    any chain ``verify_tier`` reports an issue for. Callers that only
    observe (never write) a checkpoint keep the default and see the issue.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    rows = [r for r in rows if r["row_hash"] != ""]
    issues: list[dict] = []
    by_hash = {r["row_hash"]: r for r in rows}
    bridge_by_hash = {r["row_hash"]: r for r in bridge_rows}

    # 0. Duplicates. A retry after an ambiguous INSERT timeout can land the same
    #    row twice: the sink cannot tell whether the timed-out request committed,
    #    its high-water read can answer "nothing landed", and the original then
    #    commits alongside the retry. The pair is invisible to every check below
    #    -- identical content means an identical row_hash, so `by_hash` collapses
    #    them into one entry and linkage and reachability both pass. Counting is
    #    the only thing that sees it.
    seen: dict[str, int] = defaultdict(int)
    for r in rows:
        seen[r["row_hash"]] += 1
    for row_hash, count in seen.items():
        if count > 1:
            issues.append({"type": "duplicate_row", "row_hash": row_hash})

    # 0.5 Forks: two rows naming the same prev_hash (including two genesis
    #     rows, prev_hash == "") split the chain into branches that each still
    #     link and reach correctly on their own -- neither the content-
    #     integrity check below nor reachability (3) sees anything wrong with
    #     either branch, so this has to be checked on its own. Grouped by
    #     distinct row_hash so an exact duplicate (already reported above) is
    #     never also counted as a fork.
    children_by_prev: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        children_by_prev[r["prev_hash"]].add(r["row_hash"])
    for children in children_by_prev.values():
        if len(children) > 1:
            for child_hash in children:
                issues.append({"type": "fork", "row_hash": child_hash})

    # 1. Content integrity: each stored row_hash must equal H(prev_hash, fields),
    #    for every row SSDF can recompute (not evidence; see _content_recomputable).
    for r in rows:
        if _content_recomputable(r) and compute_row_hash(r["prev_hash"], r) != r["row_hash"]:
            issues.append({"type": "content_edit", "row_hash": r["row_hash"]})

    # 1.5 Checkpoint head presence: every checkpoint still within its recent
    # window must have its head findable, independent of whether this
    # chain's genesis survives -- see _checkpoint_head_issues.
    verified_checkpoints = _verified_checkpoints(list(checkpoints), keyring)
    honoured_bootstraps, bootstrap_issues = _bootstrap_checkpoints(verified_checkpoints)
    issues.extend(bootstrap_issues)
    # A bootstrap's head is exempt from presence checks, so with no ordinary
    # checkpoint behind it and no rows at all, deleting everything would read
    # as clean. (With rows present, partial deletion is missing_predecessor.)
    if not rows and verified_checkpoints and all(is_bootstrap(c) for c in verified_checkpoints):
        issues.extend(
            {"type": "checkpoint_head_missing", "row_hash": c.head_row_hash}
            for c in honoured_bootstraps
        )
    issues.extend(
        _checkpoint_head_issues(
            list(checkpoints), by_hash, bridge_by_hash, keyring, now, honoured_bootstraps
        )
    )

    # 1.6 Checkpoint freshness and count continuity, both independent of
    # whether any particular row or head is currently reachable -- see
    # _stale_checkpoint_issue and _checkpoint_count_regression_issues.
    if check_freshness:
        stale_issue = _stale_checkpoint_issue(rows, verified_checkpoints, now)
        if stale_issue is not None:
            issues.append(stale_issue)
    issues.extend(_checkpoint_count_regression_issues(verified_checkpoints))

    # Genesis-or-checkpoint anchor selection, done once up front so both the
    # linkage check (2) and reachability (3) below agree on what counts as a
    # legitimate root. A checkpoint (direct or bridged) is only consulted
    # when this chain's own genesis row (prev_hash == "") is absent -- a
    # chain that still has its genesis needs no anchor and MUST ignore any
    # checkpoint it is handed (stale or even malformed), since consulting one
    # it does not need would let a bad checkpoint affect a chain it has
    # nothing to do with.
    has_genesis = any(r["prev_hash"] == "" for r in rows)
    anchor_hashes: set[str] = set()
    anchors_used: list[Checkpoint] = []
    if not has_genesis and rows:
        dangling = {
            r["prev_hash"] for r in rows if r["prev_hash"] != "" and r["prev_hash"] not in by_hash
        }
        anchor_hashes, anchor_issues = _select_checkpoint_anchors(
            list(checkpoints),
            keyring,
            dangling,
            list(bridge_rows),
            now,
            honoured_bootstraps,
            anchors_used,
        )
        # While a chain is only partly expired, the one checkpoint over the expired rows
        # can sit on a row that is still live, where walking back from the gap never
        # meets it. Its signature covers the expired row's hash; the archived copy of
        # that row must still show that it was old enough to expire.
        unanchored = dangling - anchor_hashes
        if unanchored:
            anchor_hashes |= {
                row_hash
                for row_hash in unanchored & _signed_predecessors(verified_checkpoints, by_hash)
                if row_hash in bridge_by_hash
                and _bridge_row_vouches_for_head(bridge_by_hash[row_hash], now)
            }
        # Already reported once above, from the verified list.
        issues.extend(i for i in anchor_issues if i["type"] != "invalid_bootstrap")

    # 2. Linkage: a non-genesis prev_hash must name a present row, UNLESS it
    #    is itself a trusted anchor -- a hash that stands in for a row that
    #    once existed but has since expired out of ssdf.audit.
    for r in rows:
        if (
            r["prev_hash"] != ""
            and r["prev_hash"] not in by_hash
            and r["prev_hash"] not in anchor_hashes
        ):
            issues.append({"type": "missing_predecessor", "row_hash": r["row_hash"]})

    # 3. Reachability from genesis (prev_hash == ""), extended by any row
    #    chaining directly from a trusted anchor.
    children: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        children[r["prev_hash"]].append(r)
    reachable: set[str] = set()
    stack = list(children.get("", []))
    for anchor_hash in anchor_hashes:
        stack.extend(children.get(anchor_hash, []))
    while stack:
        r = stack.pop()
        if r["row_hash"] in reachable:
            continue
        reachable.add(r["row_hash"])
        stack.extend(children.get(r["row_hash"], []))
    for r in rows:
        if r["row_hash"] not in reachable:
            issues.append({"type": "unreachable", "row_hash": r["row_hash"]})

    attested = [c.checkpoint_ts for c in anchors_used if c in honoured_bootstraps]
    return issues, (min(attested) if attested else None)


_CHECKPOINT_COLUMNS = [
    "tier",
    "server_id",
    "row_count",
    "head_row_hash",
    "checkpoint_ts",
    "signature",
    "key_id",
]


def _make_client(config):
    import clickhouse_connect

    return clickhouse_connect.get_client(
        host=config.ch_host,
        port=config.ch_port,
        username="ssdf_audit_verify",
        password=config.ch_audit_verify_password.get(),
        database=config.ch_database,
        **ch_tls_kwargs(config),
    )


def _fetch_rows(config) -> list[dict]:
    client = _make_client(config)
    res = client.query(f"SELECT {', '.join(_VERIFY_COLUMNS)} FROM ssdf.audit ORDER BY ts ASC")
    return [dict(zip(_VERIFY_COLUMNS, row)) for row in res.result_rows]


# How far back to read ssdf.audit_evidence for bridge rows. The walk only
# ever needs to reach from the current TTL boundary to the nearest
# checkpoint, which under a daily schedule is at most a few days -- this
# bound is generous relative to that, so it never limits what a real
# deployment can anchor while keeping the query's result set small.
_EVIDENCE_BRIDGE_LOOKBACK_DAYS = 120

# Evidence chains are verified from genesis (chain_inputs), so their archived
# rows are never cut off; only bridge material for other tiers is windowed.
ARCHIVE_WHERE = "tier = 'evidence' OR ts >= {since:DateTime64(3)}"


def bridge_window_start(
    now: dt.datetime, checkpoints: Iterable[Checkpoint], keyring: dict[str, bytes] | None
) -> dt.datetime:
    """Earliest ``ts`` to load from ``ssdf.audit_evidence`` as bridge material.

    Normally ``now`` minus ``_EVIDENCE_BRIDGE_LOOKBACK_DAYS``. A bootstrapped
    chain must still bridge back to the bootstrap head D; the archived rows
    between were already in ssdf.audit at bootstrap time, so are at most
    ``_AUDIT_TTL_DAYS + _CHECKPOINT_INTERVAL_SLACK_DAYS`` older than the
    bootstrap's ``checkpoint_ts``. Widen the window to cover the earliest one.

    Runs before any verification, on rows an attacker with INSERT may have
    forged, so only a bootstrap that is signature-verified against ``keyring``
    AND honoured (``_bootstrap_checkpoints``, per chain) widens it; with no
    keyring nothing does. An unparsable or out-of-range ``checkpoint_ts`` is
    skipped, never raised.
    """
    start = now - dt.timedelta(days=_EVIDENCE_BRIDGE_LOOKBACK_DAYS)
    reach = dt.timedelta(days=_AUDIT_TTL_DAYS + _CHECKPOINT_INTERVAL_SLACK_DAYS)
    by_chain: dict[tuple[str, str], list[Checkpoint]] = defaultdict(list)
    for checkpoint in checkpoints:
        by_chain[(checkpoint.tier, checkpoint.server_id)].append(checkpoint)
    for chain_checkpoints in by_chain.values():
        honoured, _ = _bootstrap_checkpoints(_verified_checkpoints(chain_checkpoints, keyring))
        for checkpoint in honoured:
            try:
                start = min(start, _parse_checkpoint_ts(checkpoint.checkpoint_ts) - reach)
            except (ValueError, OverflowError):
                continue
    return start


def _fetch_evidence_rows(config, since: dt.datetime) -> dict[tuple[str, str], list[dict]]:
    """Each chain's archived rows (``ARCHIVE_WHERE``): all of an evidence
    chain's, recent bridge material for the rest, grouped by ``group_key``.
    Requires ``ssdf_audit_verify`` to hold SELECT on ``ssdf.audit_evidence``
    (022_audit_checkpoints.sql / 023_audit_evidence.sql)."""
    client = _make_client(config)
    res = client.query(
        f"SELECT {', '.join(_VERIFY_COLUMNS)} FROM ssdf.audit_evidence "
        f"WHERE {ARCHIVE_WHERE} ORDER BY ts ASC",
        parameters={"since": since},
    )
    by_chain: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for values in res.result_rows:
        row = dict(zip(_VERIFY_COLUMNS, values))
        by_chain[group_key(row)].append(row)
    return by_chain


def _fetch_checkpoints(config) -> dict[tuple[str, str], list[Checkpoint]]:
    client = _make_client(config)
    res = client.query(
        f"SELECT {', '.join(_CHECKPOINT_COLUMNS)} FROM ssdf.audit_checkpoints "
        "ORDER BY checkpoint_ts ASC"
    )
    by_chain: dict[tuple[str, str], list[Checkpoint]] = defaultdict(list)
    for values in res.result_rows:
        row = dict(zip(_CHECKPOINT_COLUMNS, values))
        checkpoint = Checkpoint(
            tier=row["tier"],
            server_id=row["server_id"],
            row_count=int(row["row_count"]),
            head_row_hash=row["head_row_hash"],
            checkpoint_ts=row["checkpoint_ts"],
            signature=row["signature"],
            key_id=row["key_id"],
        )
        by_chain[(checkpoint.tier, checkpoint.server_id)].append(checkpoint)
    return by_chain


def _load_verifying_keyring(config) -> dict[str, bytes] | None:
    """Load the checkpoint verifying keyring, or None when checkpoint-based
    verification is not configured (fail closed to today's behaviour, not to
    an exception, since most deployments will not have rolled this out yet)."""
    if not config.ch_checkpoint_verify_key_paths:
        return None
    from .checkpoint_verify import load_verifying_keyring

    try:
        return load_verifying_keyring(config.ch_checkpoint_verify_key_paths)
    except CheckpointVerificationError as exc:
        print(f"warning: could not load checkpoint verifying keyring: {exc}", file=sys.stderr)
        return None


def main() -> int:
    config = load_config()
    if not config.ch_audit_verify_password:
        print("CH_AUDIT_VERIFY_PASSWORD is required to verify the audit chain", file=sys.stderr)
        return 2
    rows = _fetch_rows(config)
    checkpoints_by_chain = _fetch_checkpoints(config)
    keyring = _load_verifying_keyring(config)
    now = dt.datetime.now(dt.timezone.utc)
    evidence_by_chain = _fetch_evidence_rows(
        config,
        bridge_window_start(
            now, [c for cps in checkpoints_by_chain.values() for c in cps], keyring
        ),
    )
    by_chain: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in rows:
        by_chain[group_key(r)].append(r)
    total = 0
    # Iterate every chain that has EITHER surviving rows OR a checkpoint --
    # not just `by_chain`'s keys. A chain whose rows were all removed from
    # ssdf.audit has no entry in `by_chain` at all, and skipping it here
    # would skip verify_tier()'s checkpoint-head check for it too.
    # An evidence chain may survive only in the archive.
    all_chains = set(by_chain) | set(checkpoints_by_chain)
    all_chains |= {chain for chain in evidence_by_chain if chain[0] == "evidence"}
    for tier, server_id in sorted(all_chains):
        chain = (tier, server_id)
        chain_rows, bridge_rows, input_issues = chain_inputs(
            chain, by_chain.get(chain, []), evidence_by_chain.get(chain, []), now
        )
        issues, attested_ts = verify_tier_detailed(
            chain_rows,
            checkpoints=checkpoints_by_chain.get(chain, []),
            bridge_rows=bridge_rows,
            keyring=keyring,
            now=now,
        )
        issues = input_issues + issues
        # An evidence row with no usable writer cannot be chained to anything,
        # so it is reported rather than quietly folded into the tier bucket.
        issues.extend(issue for row in chain_rows if (issue := writer_issue(row)))
        total += len(issues)
        legacy = sum(1 for r in chain_rows if r["row_hash"] == "")
        status = "OK" if not issues else f"{len(issues)} ISSUE(S)"
        writer = f" server={server_id}" if server_id else ""
        # Say so rather than let OK imply the rows' content was checked.
        content = " content=writer-hashed(not-recomputed)" if tier == "evidence" else ""
        attested = f" anchor=attested({attested_ts})" if attested_ts else ""
        print(
            f"tier={tier}{writer} rows={len(chain_rows)} legacy_unhashed={legacy}{content}"
            f"{attested} {status}"
        )
        for issue in issues:
            print(f"  {issue['type']}: row_hash={issue['row_hash'][:16]}…")
        # Keyed by hash so a row duplicated live is noted once; never counted in total.
        notes = {n["row_hash"]: n for row in chain_rows if (n := approval_note(row))}
        for note in notes.values():
            print(f"  note {note['type']}: row_hash={note['row_hash'][:16]}…")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
