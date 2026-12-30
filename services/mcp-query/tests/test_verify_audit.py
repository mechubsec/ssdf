import base64
import datetime as dt
import hashlib

from ssdf_mcp_query.audit_chain import compute_row_hash
from ssdf_mcp_query.checkpoint_verify import Checkpoint, key_fingerprint
from ssdf_mcp_query.verify_audit import approval_note, chain_inputs, verify_tier


def _keyring(verifying_key: bytes) -> dict[str, bytes]:
    return {key_fingerprint(verifying_key): verifying_key}


def _chain(n, tier="sovereign", first_prev=""):
    """Build n correctly-chained rows for one tier."""
    rows = []
    prev = first_prev
    for i in range(n):
        row = dict(
            ts=dt.datetime(2026, 6, 10, 12, 0, i, 0, tzinfo=dt.timezone.utc),
            principal="agent",
            tier=tier,
            tool=f"t{i}",
            args="{}",
            data_classes=["topology"],
            decision="allow",
            row_count=i,
            error="",
        )
        row["prev_hash"] = prev
        row["row_hash"] = compute_row_hash(prev, row)
        prev = row["row_hash"]
        rows.append(row)
    return rows


def test_clean_chain_has_no_issues():
    assert verify_tier(_chain(4)) == []


def test_detects_content_edit():
    rows = _chain(4)
    rows[2]["tool"] = "TAMPERED"  # stored row_hash no longer matches recomputed
    issues = verify_tier(rows)
    assert any(i["type"] == "content_edit" for i in issues)


def test_detects_deletion_of_predecessor():
    rows = _chain(4)
    del rows[1]  # row[2].prev_hash now names a missing row_hash
    issues = verify_tier(rows)
    assert any(i["type"] == "missing_predecessor" for i in issues)


def test_legacy_unhashed_rows_are_not_issues():
    """Rows written before migration 009 have prev_hash='' / row_hash='' (column
    DEFAULT). The first *hashed* row per tier is that tier's chain start; legacy
    rows must not be flagged."""
    legacy = dict(
        ts=dt.datetime(2026, 6, 9, 12, 0, 0, 0, tzinfo=dt.timezone.utc),
        principal="agent",
        tier="sovereign",
        tool="old",
        args="{}",
        data_classes=["topology"],
        decision="allow",
        row_count=0,
        error="",
        prev_hash="",
        row_hash="",
    )
    rows = [legacy] + _chain(3)
    assert verify_tier(rows) == []


def test_detects_unreachable_orphan():
    rows = _chain(3)
    orphan = dict(
        ts=dt.datetime(2026, 6, 10, 13, 0, 0, 0, tzinfo=dt.timezone.utc),
        principal="agent",
        tier="sovereign",
        tool="x",
        args="{}",
        data_classes=["topology"],
        decision="allow",
        row_count=0,
        error="",
        prev_hash="deadbeef",
        row_hash="feedface",
    )
    rows.append(orphan)
    issues = verify_tier(rows)
    assert any(i["type"] in ("unreachable", "missing_predecessor") for i in issues)


def _evidence_chain(n, server_id, first_prev=""):
    """Build n correctly-chained evidence rows for one writer."""
    rows = []
    prev = first_prev
    for i in range(n):
        row = dict(
            ts=dt.datetime(2026, 8, 20, 12, 0, i, 0, tzinfo=dt.timezone.utc),
            principal="agent:mecmcp",
            tier="evidence",
            tool="evidence:proposal",
            args=('{"server_id":"' + server_id + '","run_id":"run-1","segment_seq":0}'),
            data_classes=["device:vsrx-ci"],
            decision="",
            row_count=1,
            error="",
        )
        row["prev_hash"] = prev
        row["row_hash"] = compute_row_hash(prev, row)
        prev = row["row_hash"]
        rows.append(row)
    return rows


def test_two_writers_are_verified_as_separate_chains():
    """The evidence tier has many writers; one chain per tier cannot work.

    Fifteen MCP servers write ``tier='evidence'``. Chaining per tier would need
    every writer to serialise against a shared head — there is no such lock, so
    each seeds ``prev_hash=""`` and the tier acquires one accepted root per
    server. Grouping by writer gives each exactly one root, which is what makes
    a deleted run detectable (ssdf#47).
    """
    from ssdf_mcp_query.verify_audit import group_key

    rows = _evidence_chain(3, "mecmcp-950") + _evidence_chain(3, "mecmcp-960")

    keys = {group_key(r) for r in rows}
    assert keys == {
        ("evidence", "mecmcp-950"),
        ("evidence", "mecmcp-960"),
    }, "each writer must be its own chain"

    for key in keys:
        subset = [r for r in rows if group_key(r) == key]
        assert verify_tier(subset) == [], f"{key} must verify clean on its own"


def test_a_deleted_run_leaves_a_missing_predecessor():
    """The failure this whole mechanism exists to catch.

    A run that continues its writer's chain (``resume_from``) means deleting
    that run outright breaks the link its successor names — rather than removing
    an entire independent root, which leaves nothing to notice.
    """
    first_run = _evidence_chain(2, "mecmcp-950")
    second_run = _evidence_chain(2, "mecmcp-950", first_prev=first_run[-1]["row_hash"])

    surviving = second_run  # the first run is deleted wholesale

    issues = verify_tier(surviving)
    assert any(i["type"] == "missing_predecessor" for i in issues), (
        "deleting a whole run must be visible; it is only visible because the "
        "later run chained onto the earlier one"
    )


def test_rows_without_a_server_id_group_by_tier_alone():
    """Sovereign rows carry no server_id and must keep verifying as they did."""
    from ssdf_mcp_query.verify_audit import group_key

    assert group_key(_chain(1)[0]) == ("sovereign", "")


def test_an_evidence_row_without_a_writer_is_a_violation():
    """An evidence row must name the chain it belongs to.

    Grouping such a row under the tier alone is not a harmless default: several
    malformed writers land in one bucket, each contributes its own root, and the
    result verifies as clean. That is the deletion blind spot the per-writer
    grouping exists to close, reached from the other side — so an evidence row
    with no usable ``server_id`` has to be an issue, not a fallback.
    """
    from ssdf_mcp_query.verify_audit import writer_issue

    assert writer_issue({"tier": "evidence", "args": "", "row_hash": "sha256:a"})
    assert writer_issue({"tier": "evidence", "args": "not json", "row_hash": "sha256:b"})
    assert writer_issue({"tier": "evidence", "args": '{"server_id": 7}', "row_hash": "sha256:c"})
    assert writer_issue({"tier": "evidence", "args": '{"server_id": ""}', "row_hash": "sha256:d"})
    assert not writer_issue(
        {"tier": "evidence", "args": '{"server_id": "junos-950"}', "row_hash": "sha256:e"}
    )


def test_a_sovereign_row_without_a_writer_is_not_a_violation():
    """The 20,193 existing sovereign rows name no writer and never did.

    Requiring one of them would turn every historical row into an issue, which
    is a rule about a different tier applied where it was never promised.
    """
    from ssdf_mcp_query.verify_audit import writer_issue

    assert not writer_issue({"tier": "sovereign", "args": "", "row_hash": "sha256:f"})


def test_detects_a_replayed_duplicate_row():
    """A retry after an ambiguous timeout lands the same row twice.

    An HTTP INSERT that times out while ClickHouse is still committing leaves
    the sink unable to tell whether the row landed. Its pre-retry high-water
    read can say "nothing", the retry inserts, and the original commits too --
    two identical rows in a plain MergeTree.

    The chain checks alone cannot see this: the duplicate carries the *same*
    row_hash, so hash-keyed lookups collapse the pair into one entry and every
    linkage and reachability check passes. Counting occurrences is what makes
    it visible.
    """
    rows = _chain(4)
    rows.append(dict(rows[2]))  # the replayed row, byte-for-byte

    issues = verify_tier(rows)

    duplicates = [i for i in issues if i["type"] == "duplicate_row"]
    assert len(duplicates) == 1, issues
    assert duplicates[0]["row_hash"] == rows[2]["row_hash"]


def test_a_clean_chain_reports_no_duplicates():
    """Guards the counting against firing on ordinary chains."""
    assert not [i for i in verify_tier(_chain(6)) if i["type"] == "duplicate_row"]


def test_dedup_token_counts_utf8_bytes_not_code_points():
    """The token must be byte-identical to the Rust sink's, or dedup fails open.

    Python's ``len()`` counts code points and Rust's ``str::len()`` counts UTF-8
    bytes. For an ASCII identifier they agree, which is why this went unnoticed;
    for anything else they diverge, and a retry issued by the other
    implementation carries a different token. ClickHouse then sees a new block
    and the duplicate lands -- the failure the token exists to prevent, arrived
    at by disagreeing about how to spell it.
    """
    from ssdf_mcp_query.audit_chain import dedup_token

    # Known-answer vectors, shared with the Rust `dedup_token` and with
    # scripts/verify_evidence_contract.py. Changing either side alone breaks
    # deduplication silently, so these are pinned rather than computed.
    assert dedup_token("junos-950", "run-7", 42) == "9:junos-950:5:run-7:42"
    assert dedup_token("café", "run-7", 0) == "5:café:5:run-7:0"

    # The encoding is injective even when an identifier contains the separator.
    assert dedup_token("a:b", "c", 1) != dedup_token("a", "b:c", 1)


# MEC-565: checkpoint-anchored verification. The fixtures below (key +
# signature) were produced by the actual Rust `mecmcp-audit-checkpoint`
# binary (mechubsec/mecmcp, v0.26.0) against the exact `head_row_hash` used
# here -- see test_checkpoint_verify.py's module docstring for the generation
# commands. This is the same precedent as the dedup_token known-answer
# vectors: an independently "equivalent-looking" fixture is exactly the thing
# that would hide a real cross-implementation mismatch.
_VERIFYING_KEY = base64.b64decode("eq9vdjiCq9yRMn3C7MQmI6QFOkxq52Bb4PRExbLQ0GM=")
_OTHER_KEY = base64.b64decode("AtqHG8dIiOhQanjTfmfJcED8/U6XfQLxeyANTVzwusk=")
_VERIFYING_KEYRING = _keyring(_VERIFYING_KEY)
_OTHER_KEYRING = _keyring(_OTHER_KEY)


def _expired_genesis_scenario():
    """A chain whose genesis has aged out of ssdf.audit: two fresh rows
    continuing from a first_run whose own rows are no longer present. Returns
    (surviving_rows, checkpoint_for_the_expired_genesis_run)."""
    first_run = _chain(2)
    surviving = _chain(2, first_prev=first_run[-1]["row_hash"])
    checkpoint = Checkpoint(
        tier="sovereign",
        server_id="",
        row_count=2,
        head_row_hash=first_run[-1]["row_hash"],
        checkpoint_ts="2026-09-15T00:00:00.000Z",
        signature=(
            "YpCXYBv7x5nVgoxe8z2HFu5jAKUQIb8xrAhJ/9TP20bMwm20AqgEB0b4"
            "fsRpshlCUAFFYSXzhnYNwGhAIzLYBg=="
        ),
        key_id="7b5c53a1eeb8048b",
    )
    return surviving, checkpoint


# "now" instants used by the fixed MEC-565 checkpoint fixture above
# (checkpoint_ts="2026-09-15T00:00:00.000Z"). The anchor-selection logic only
# trusts a checkpoint once it is old enough that the rows it stands in for
# could have actually expired past the 90-day TTL (minus the schedule's
# slack) -- see _is_old_enough_to_anchor.
_NOW_CHECKPOINT_OLD_ENOUGH = dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc)  # ~91 days later
_NOW_CHECKPOINT_TOO_FRESH = dt.datetime(2026, 9, 20, tzinfo=dt.timezone.utc)  # 5 days later


def test_expired_genesis_with_no_checkpoint_is_still_unreachable():
    """Unchanged legacy behaviour: no checkpoint configured means an expired
    genesis still reports every surviving row as unreachable (plus
    missing_predecessor for the row whose prev_hash names the now-gone
    genesis -- both are legitimate without a checkpoint to vouch for it)."""
    surviving, _ = _expired_genesis_scenario()
    issues = verify_tier(surviving)
    assert {i["type"] for i in issues} == {"unreachable", "missing_predecessor"}
    assert len([i for i in issues if i["type"] == "unreachable"]) == len(surviving)


def test_expired_genesis_with_valid_checkpoint_verifies_clean():
    surviving, checkpoint = _expired_genesis_scenario()
    issues = verify_tier(
        surviving,
        checkpoints=[checkpoint],
        keyring=_VERIFYING_KEYRING,
        now=_NOW_CHECKPOINT_OLD_ENOUGH,
    )
    assert issues == []


def test_expired_genesis_with_checkpoint_but_no_verifying_key_stays_unreachable():
    """A checkpoint exists but there is nothing to verify it against -- must
    fail closed to 'unverifiable', not silently trust it."""
    surviving, checkpoint = _expired_genesis_scenario()
    issues = verify_tier(
        surviving, checkpoints=[checkpoint], keyring=None, now=_NOW_CHECKPOINT_OLD_ENOUGH
    )
    assert any(i["type"] == "unverifiable_checkpoint" for i in issues)
    assert all(
        i["type"] in ("unverifiable_checkpoint", "unreachable", "missing_predecessor")
        for i in issues
    )


def test_expired_genesis_with_checkpoint_signed_by_wrong_key_stays_unreachable():
    surviving, checkpoint = _expired_genesis_scenario()
    issues = verify_tier(
        surviving,
        checkpoints=[checkpoint],
        keyring=_OTHER_KEYRING,
        now=_NOW_CHECKPOINT_OLD_ENOUGH,
    )
    assert any(i["type"] == "unverifiable_checkpoint" for i in issues)
    assert all(
        i["type"] in ("unverifiable_checkpoint", "unreachable", "missing_predecessor")
        for i in issues
    )


def test_a_checkpoint_that_does_not_match_any_dangling_row_does_not_mask_a_gap():
    """A checkpoint that verifies but names a hash no surviving row's
    prev_hash actually points to (e.g. an entire later run was deleted after
    the checkpoint was taken) must not suppress the missing_predecessor it
    would otherwise report -- the anchor only exempts rows that actually
    chain from it."""
    _, checkpoint = _expired_genesis_scenario()
    unrelated = _chain(2, first_prev="some-other-already-expired-run-head")
    issues = verify_tier(
        unrelated,
        checkpoints=[checkpoint],
        keyring=_VERIFYING_KEYRING,
        now=_NOW_CHECKPOINT_OLD_ENOUGH,
    )
    assert any(i["type"] == "missing_predecessor" for i in issues)


def test_a_checkpoint_near_the_chain_tip_is_not_selected_over_the_matching_one():
    """With a daily checkpoint schedule, the *latest* checkpoint for a chain
    sits at or near the current tip, not at the expired genesis's successor.
    Selecting "the latest checkpoint" rather than "the checkpoint whose
    head_row_hash matches (directly or via a bridge) the actual dangling
    prev_hash" would mean every chain reports tamper indefinitely once its
    genesis ages out. A second, unrelated, validly-signed checkpoint that is
    more recent (by checkpoint_ts) but does not match any dangling prev_hash
    must not be selected as the anchor, and the one that does match must
    still be used.

    Both checkpoints are given real signatures here (MEC-565 F1 made every
    checkpoint's signature checked, not just the one selected as anchor, so
    a deliberately-unverifiable "irrelevant" checkpoint would otherwise make
    this test fail for an unrelated reason)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    first_run = _chain(2)
    surviving = _chain(2, first_prev=first_run[-1]["row_hash"])
    matching_checkpoint = _signed_checkpoint(
        signing_key, first_run[-1]["row_hash"], "2026-09-15T00:00:00.000Z", row_count=2
    )
    near_tip_checkpoint = _signed_checkpoint(
        signing_key, surviving[-1]["row_hash"], "2026-09-16T00:00:00.000Z", row_count=4
    )
    issues = verify_tier(
        surviving,
        checkpoints=[near_tip_checkpoint, matching_checkpoint],
        keyring=_keyring(verifying_key),
        now=_NOW_CHECKPOINT_OLD_ENOUGH,
    )
    assert issues == []


def test_a_checkpoint_too_fresh_to_have_expired_rows_is_premature_truncation():
    """A checkpoint taken only days ago cannot legitimately be standing in
    for rows that are supposed to survive another ~85 days under the 90-day
    TTL. Trusting it anyway would let a recent, unexpired prefix be deleted
    and immediately covered by a checkpoint anchoring the gap, defeating
    tamper-evidence entirely."""
    surviving, checkpoint = _expired_genesis_scenario()
    issues = verify_tier(
        surviving,
        checkpoints=[checkpoint],
        keyring=_VERIFYING_KEYRING,
        now=_NOW_CHECKPOINT_TOO_FRESH,
    )
    assert any(i["type"] == "premature_truncation" for i in issues)
    # The rejected anchor must not be substituted with silent trust either --
    # the surviving rows fall back to exactly the no-checkpoint behaviour.
    assert any(i["type"] == "unreachable" for i in issues)


def test_genesis_still_present_ignores_a_checkpoint_for_reachability_but_still_checks_its_signature():
    """Signature is checked even when genesis is present."""
    rows = _chain(4)
    malformed = Checkpoint(
        tier="sovereign",
        server_id="",
        row_count=1,
        head_row_hash="irrelevant",
        checkpoint_ts="2026-01-01T00:00:00.000Z",
        signature="not-valid-base64!!",
        key_id="deadbeef",
    )
    issues = verify_tier(rows, checkpoints=[malformed], keyring=_VERIFYING_KEYRING)
    assert issues == [{"type": "unverifiable_checkpoint", "row_hash": "irrelevant"}]


def test_genesis_still_present_and_no_verifying_key_ignores_a_malformed_checkpoint():
    """Without a verifying key there is nothing to check a checkpoint's
    signature against, so self-verification stays exactly as silent for a
    malformed checkpoint as it always has -- this is the one case where a
    checkpoint genuinely has zero effect."""
    rows = _chain(4)
    malformed = Checkpoint(
        tier="sovereign",
        server_id="",
        row_count=1,
        head_row_hash="irrelevant",
        checkpoint_ts="2026-01-01T00:00:00.000Z",
        signature="not-valid-base64!!",
        key_id="deadbeef",
    )
    issues = verify_tier(rows, checkpoints=[malformed])
    assert issues == []


def test_checkpoint_does_not_mask_a_real_tamper_on_the_surviving_rows():
    """A valid checkpoint anchors reachability; it must not blind the other
    checks (content_edit, missing_predecessor) to tampering within the rows
    that DO still survive."""
    surviving, checkpoint = _expired_genesis_scenario()
    surviving[1]["tool"] = "TAMPERED"
    issues = verify_tier(
        surviving,
        checkpoints=[checkpoint],
        keyring=_VERIFYING_KEYRING,
        now=_NOW_CHECKPOINT_OLD_ENOUGH,
    )
    assert any(i["type"] == "content_edit" for i in issues)


def _signed_checkpoint(
    signing_key, head_row_hash: str, checkpoint_ts: str, row_count: int = 1
) -> Checkpoint:
    from ssdf_mcp_query.checkpoint_verify import canonical_digest

    unsigned = Checkpoint(
        tier="sovereign",
        server_id="",
        row_count=row_count,
        head_row_hash=head_row_hash,
        checkpoint_ts=checkpoint_ts,
        signature="",
        key_id=key_fingerprint(signing_key.public_key().public_bytes_raw()),
    )
    signature = base64.b64encode(signing_key.sign(canonical_digest(unsigned))).decode()
    return Checkpoint(**{**unsigned.__dict__, "signature": signature})


def test_bridge_through_evidence_rows_anchors_a_predecessor_the_checkpoint_does_not_match():
    """Under a real row-level TTL, the row that has just aged out of
    ssdf.audit is a checkpoint head only when the TTL boundary happens
    to land exactly on a scheduled checkpoint. In general -- hourly rows,
    daily checkpoints, TTL expiry at an arbitrary time of day -- the
    predecessor that most recently expired sits between two checkpoints, not
    at one. Bridging through the evidence tier (which outlives ssdf.audit's
    TTL by a wide margin) is what lets the chain still anchor in that case."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    full_chain = _chain(5)  # ts base 2026-06-10, rows 12:00:00 .. 12:00:04
    checkpoint = _signed_checkpoint(
        # After the chain's own rows, so this fixture's surviving rows are
        # never "newer than the latest checkpoint" -- this test is about
        # bridging/anchoring, not about MEC-1634's stale_checkpoint check.
        signing_key,
        full_chain[0]["row_hash"],
        "2026-06-11T00:00:00.000Z",
    )
    bridge_rows = full_chain[1:3]  # rows between the checkpoint head and the TTL boundary
    surviving = full_chain[3:]  # all that remains in ssdf.audit
    now = dt.datetime(2026, 9, 19, tzinfo=dt.timezone.utc)  # ~100 days later: old enough

    issues_without_bridge = verify_tier(
        surviving, checkpoints=[checkpoint], keyring=_keyring(verifying_key), now=now
    )
    assert any(i["type"] == "missing_predecessor" for i in issues_without_bridge), (
        "the checkpoint head does not match the dangling prev_hash directly, "
        "so without a bridge the gap must still be reported"
    )

    issues_with_bridge = verify_tier(
        surviving,
        checkpoints=[checkpoint],
        bridge_rows=bridge_rows,
        keyring=_keyring(verifying_key),
        now=now,
    )
    assert issues_with_bridge == []


def test_bridge_rejects_a_tampered_intermediate_row():
    """A bridge row's own content is recomputed and checked before its
    prev_hash is trusted to continue the walk -- a row changed after it was
    archived must not be usable to extend an anchor past where it actually
    reaches."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    full_chain = _chain(5)
    checkpoint = _signed_checkpoint(
        signing_key, full_chain[0]["row_hash"], "2026-01-01T00:00:00.000Z"
    )
    bridge_rows = [dict(full_chain[1]), dict(full_chain[2])]
    bridge_rows[0]["tool"] = "TAMPERED"  # content changed after row_hash was stored
    surviving = full_chain[3:]
    now = dt.datetime(2026, 4, 15, tzinfo=dt.timezone.utc)

    issues = verify_tier(
        surviving,
        checkpoints=[checkpoint],
        bridge_rows=bridge_rows,
        keyring=_keyring(verifying_key),
        now=now,
    )
    assert any(i["type"] == "content_edit" for i in issues)
    assert any(i["type"] == "missing_predecessor" for i in issues)


def _custom_row(ts, prev_hash, row_count=0):
    """Like ``_chain``'s per-row construction, but with a caller-chosen
    ``ts`` -- needed to put a bridge row at an arbitrary distance from
    ``now`` without disturbing the hash (``ts`` is itself part of the
    canonical form, so it cannot be patched onto an already-hashed row)."""
    row = dict(
        ts=ts,
        principal="agent",
        tier="sovereign",
        tool="t",
        args="{}",
        data_classes=["topology"],
        decision="allow",
        row_count=row_count,
        error="",
    )
    row["prev_hash"] = prev_hash
    row["row_hash"] = compute_row_hash(prev_hash, row)
    return row


def test_bridge_flags_premature_truncation_when_the_bridged_row_left_early():
    """A row can be bridged in cleanly -- the chain still verifies, nothing
    is lost -- and still have left ssdf.audit long before its normal TTL
    would have evicted it. That is itself a signal worth surfacing (e.g. a
    misconfigured retention job, or an attempt to shrink the live table's
    forensic window), separate from the chain-integrity verdict."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    genesis = _custom_row(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc), "")
    # Left ssdf.audit only 9 days before `now` -- far short of the ~88-day
    # TTL-minus-slack a row must reach before its absence is ordinary.
    bridge_row = _custom_row(dt.datetime(2026, 9, 10, tzinfo=dt.timezone.utc), genesis["row_hash"])
    surviving_row = _custom_row(
        dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc), bridge_row["row_hash"]
    )
    checkpoint = _signed_checkpoint(signing_key, genesis["row_hash"], "2026-06-01T00:00:00.000Z")
    now = dt.datetime(2026, 9, 19, tzinfo=dt.timezone.utc)

    issues = verify_tier(
        [surviving_row],
        checkpoints=[checkpoint],
        bridge_rows=[bridge_row],
        keyring=_keyring(verifying_key),
        now=now,
    )
    assert any(i["type"] == "premature_truncation" for i in issues)
    # The chain still verifies -- this is informational, not a failure.
    assert not any(i["type"] in ("missing_predecessor", "unreachable") for i in issues)


def test_bridge_does_not_flag_premature_truncation_on_ordinary_ttl_expiry():
    """The common case: a bridged row that left ssdf.audit right on the
    normal TTL schedule must not be flagged -- only an early departure is a
    signal, and false positives on routine expiry would make the finding
    noise rather than signal."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    genesis = _custom_row(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc), "")
    # ~110 days before `now`, well past the ~88-day TTL-minus-slack boundary.
    bridge_row = _custom_row(dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc), genesis["row_hash"])
    surviving_row = _custom_row(
        dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc), bridge_row["row_hash"]
    )
    checkpoint = _signed_checkpoint(signing_key, genesis["row_hash"], "2026-06-01T00:00:00.000Z")
    now = dt.datetime(2026, 9, 19, tzinfo=dt.timezone.utc)

    issues = verify_tier(
        [surviving_row],
        checkpoints=[checkpoint],
        bridge_rows=[bridge_row],
        keyring=_keyring(verifying_key),
        now=now,
    )
    assert issues == []


def test_recent_checkpoint_head_missing_is_detected():
    """A checkpoint anchored at the current chain tip followed by deletion
    of the rows at and after that head must be caught immediately, not only
    ~90 days later when genesis itself ages out. The chain's genesis is
    untouched here, so the existing anchor-selection path (which only runs
    once genesis is absent) never sees it; this check must run regardless of
    whether genesis survives."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    full_chain = _chain(5)
    checkpoint = _signed_checkpoint(
        signing_key, full_chain[-1]["row_hash"], "2026-04-01T00:00:00.000Z"
    )
    truncated = full_chain[:3]  # rows 4-5 (the checkpointed head) deleted
    now = dt.datetime(2026, 4, 15, tzinfo=dt.timezone.utc)  # 14 days later: not old enough

    issues = verify_tier(
        truncated, checkpoints=[checkpoint], keyring=_keyring(verifying_key), now=now
    )
    assert any(
        i["type"] == "checkpoint_head_missing" and i["row_hash"] == full_chain[-1]["row_hash"]
        for i in issues
    )


def test_old_enough_checkpoint_head_missing_is_not_flagged():
    """The same absent head is NOT reported once the checkpoint is old
    enough that its rows could have legitimately TTL-expired -- this check
    only covers the window where expiry cannot yet explain the gap."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    full_chain = _chain(5)
    checkpoint = _signed_checkpoint(
        signing_key, full_chain[-1]["row_hash"], "2026-01-01T00:00:00.000Z"
    )
    truncated = full_chain[:3]
    now = dt.datetime(2026, 4, 15, tzinfo=dt.timezone.utc)  # ~104 days later: old enough

    issues = verify_tier(
        truncated, checkpoints=[checkpoint], keyring=_keyring(verifying_key), now=now
    )
    assert not any(i["type"] == "checkpoint_head_missing" for i in issues)


def test_detects_a_forked_chain():
    """Two rows naming the same prev_hash each still link and reach
    correctly on their own -- neither content-integrity nor reachability
    sees anything wrong with either branch, so forks need their own check.
    An exact duplicate (identical row_hash) must not also count as a fork;
    that is already `duplicate_row`'s job."""
    rows = _chain(3)
    genuine_child = rows[-1]
    sibling = dict(genuine_child, tool="sibling", row_count=99)
    sibling["row_hash"] = compute_row_hash(sibling["prev_hash"], sibling)
    rows.append(sibling)

    issues = verify_tier(rows)

    forks = [i for i in issues if i["type"] == "fork"]
    assert {f["row_hash"] for f in forks} == {genuine_child["row_hash"], sibling["row_hash"]}


def test_two_genesis_rows_is_also_a_fork():
    """A second row with prev_hash == "" is the same shape of ambiguity as a
    fork deeper in the chain, and must be caught the same way."""
    rows = _chain(2)
    second_genesis = dict(rows[0], tool="other-genesis", row_count=100)
    second_genesis["row_hash"] = compute_row_hash("", second_genesis)
    rows.append(second_genesis)

    issues = verify_tier(rows)

    forks = [i for i in issues if i["type"] == "fork"]
    assert {f["row_hash"] for f in forks} == {rows[0]["row_hash"], second_genesis["row_hash"]}


def test_a_replayed_duplicate_is_not_also_reported_as_a_fork():
    rows = _chain(4)
    rows.append(dict(rows[2]))  # byte-for-byte replay, same row_hash

    issues = verify_tier(rows)

    assert not [i for i in issues if i["type"] == "fork"]


def test_recent_checkpoint_with_invalid_signature_is_not_skipped_silently():
    """A row in audit_checkpoints that fails signature verification means
    someone with INSERT on that table wrote something wrong -- that must be
    visible, not swallowed by `continue`."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    wrong_key = Ed25519PrivateKey.generate()
    verifying_key = wrong_key.public_key().public_bytes_raw()

    full_chain = _chain(5)
    checkpoint = _signed_checkpoint(
        signing_key, full_chain[-1]["row_hash"], "2026-04-01T00:00:00.000Z"
    )
    truncated = full_chain[:3]
    now = dt.datetime(2026, 4, 15, tzinfo=dt.timezone.utc)  # not old enough to anchor

    issues = verify_tier(
        truncated, checkpoints=[checkpoint], keyring=_keyring(verifying_key), now=now
    )

    assert any(
        i["type"] == "unverifiable_checkpoint" and i["row_hash"] == full_chain[-1]["row_hash"]
        for i in issues
    )


def test_checkpoint_head_missing_is_not_masked_by_a_replayed_but_too_young_bridge_row():
    """A bridge row that is not old enough to have legitimately reached the
    evidence tier must not be accepted as proof a checkpoint head survives."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    full_chain = _chain(5)
    checkpoint = _signed_checkpoint(
        signing_key, full_chain[3]["row_hash"], "2026-04-01T00:00:00.000Z"
    )
    now = dt.datetime(2026, 4, 15, tzinfo=dt.timezone.utc)  # 14 days later: not old enough

    replacement_tail = _chain(2, first_prev=full_chain[1]["row_hash"])
    live_rows = full_chain[:2] + replacement_tail

    issues_alone = verify_tier(
        live_rows, checkpoints=[checkpoint], keyring=_keyring(verifying_key), now=now
    )
    assert any(i["type"] == "checkpoint_head_missing" for i in issues_alone)

    original_tail = full_chain[2:4]  # the real rows 3-4, replayed verbatim
    issues_with_bridge = verify_tier(
        live_rows,
        checkpoints=[checkpoint],
        bridge_rows=original_tail,
        keyring=_keyring(verifying_key),
        now=now,
    )
    assert any(i["type"] == "checkpoint_head_missing" for i in issues_with_bridge), (
        "a too-young bridge row must not vouch for a checkpoint head it did not "
        "legitimately outlive"
    )


def test_checkpoint_head_missing_is_not_masked_by_a_content_tampered_bridge_row():
    """Even when a bridge row's age alone would pass, a content tamper must
    still be caught before it can vouch for a checkpoint head -- presence
    under the right dict key is not proof the stored content is genuine."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    full_chain = _chain(5)  # ts base 2026-06-10
    checkpoint = _signed_checkpoint(
        signing_key, full_chain[3]["row_hash"], "2026-09-05T00:00:00.000Z"
    )
    now = dt.datetime(2026, 9, 10, tzinfo=dt.timezone.utc)  # checkpoint itself only 5 days old

    live_rows = full_chain[:2]  # rows 3-5 no longer in ssdf.audit
    bridge_row = dict(full_chain[3])
    bridge_row["tool"] = "TAMPERED"  # dict key (row_hash) unchanged; content no longer matches

    issues = verify_tier(
        live_rows,
        checkpoints=[checkpoint],
        bridge_rows=[bridge_row],
        keyring=_keyring(verifying_key),
        now=now,
    )
    assert any(i["type"] == "checkpoint_head_missing" for i in issues)


def test_checkpoint_head_missing_is_not_flagged_when_bridge_row_is_genuinely_archived():
    """The positive case: a bridge row that is both old enough (per
    ``_AUDIT_TTL_DAYS - _CHECKPOINT_INTERVAL_SLACK_DAYS``) and unmodified
    must still vouch for a young checkpoint's head, exactly as before this
    fix -- the gate must not reject legitimate archived material."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    full_chain = _chain(5)  # ts base 2026-06-10, ~92 days before `now` below
    checkpoint = _signed_checkpoint(
        signing_key, full_chain[3]["row_hash"], "2026-09-05T00:00:00.000Z"
    )
    now = dt.datetime(2026, 9, 10, tzinfo=dt.timezone.utc)  # checkpoint only 5 days old

    live_rows = full_chain[:2]
    bridge_row = dict(full_chain[3])  # genuinely archived, unmodified

    issues = verify_tier(
        live_rows,
        checkpoints=[checkpoint],
        bridge_rows=[bridge_row],
        keyring=_keyring(verifying_key),
        now=now,
    )
    assert not any(i["type"] == "checkpoint_head_missing" for i in issues)


def test_stale_checkpoint_is_flagged_when_the_checkpoint_job_has_stalled():
    """MEC-1634 finding 2: if the checkpoint job stops, or its rows are
    deleted, nothing else here would ever notice -- there is simply no
    recent checkpoint left to check reachability or a head against. This
    must be flagged on its own rather than only showing up once some other,
    checkpoint-dependent tamper happens to occur."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    rows = _chain(3)  # ts 12:00:00, 12:00:01, 12:00:02 on 2026-06-10
    checkpoint = _signed_checkpoint(signing_key, rows[1]["row_hash"], "2026-06-10T12:00:01.500Z")
    now = dt.datetime(2026, 6, 14, 12, 0, 0, tzinfo=dt.timezone.utc)  # checkpoint ~4 days stale

    issues = verify_tier(rows, checkpoints=[checkpoint], keyring=_keyring(verifying_key), now=now)
    assert any(i["type"] == "stale_checkpoint" for i in issues)


def test_stale_checkpoint_is_not_flagged_when_the_checkpoint_covers_all_rows():
    """No row is newer than the latest checkpoint, so there is nothing for
    the checkpoint job to have fallen behind on -- an old checkpoint alone
    must not be enough to flag staleness."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    rows = _chain(3)
    checkpoint = _signed_checkpoint(signing_key, rows[-1]["row_hash"], "2026-06-10T12:00:02.000Z")
    now = dt.datetime(2026, 6, 20, tzinfo=dt.timezone.utc)

    issues = verify_tier(rows, checkpoints=[checkpoint], keyring=_keyring(verifying_key), now=now)
    assert not any(i["type"] == "stale_checkpoint" for i in issues)


def test_checkpoint_count_regression_is_flagged_when_row_count_does_not_increase():
    """MEC-1634 finding 2: a legitimate checkpoint job's signed row_count is
    cumulative. A later, validly-signed checkpoint reporting a row_count no
    greater than an earlier one means checkpoint rows were deleted or the
    job restarted against a stale baseline -- a tamper invisible to every
    other check here, since it never touches ssdf.audit."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    rows = _chain(5)
    earlier = _signed_checkpoint(
        signing_key, rows[1]["row_hash"], "2026-06-10T00:00:00.000Z", row_count=10
    )
    later = _signed_checkpoint(
        signing_key, rows[3]["row_hash"], "2026-06-11T00:00:00.000Z", row_count=8
    )

    issues = verify_tier(
        rows,
        checkpoints=[earlier, later],
        keyring=_keyring(verifying_key),
        now=dt.datetime(2026, 6, 12, tzinfo=dt.timezone.utc),
    )
    assert any(
        i["type"] == "checkpoint_count_regression" and i["row_hash"] == later.head_row_hash
        for i in issues
    )


def test_checkpoint_count_regression_is_not_flagged_when_row_count_increases():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    rows = _chain(5)
    earlier = _signed_checkpoint(
        signing_key, rows[1]["row_hash"], "2026-06-10T00:00:00.000Z", row_count=8
    )
    later = _signed_checkpoint(
        signing_key, rows[3]["row_hash"], "2026-06-11T00:00:00.000Z", row_count=10
    )

    issues = verify_tier(
        rows,
        checkpoints=[earlier, later],
        keyring=_keyring(verifying_key),
        now=dt.datetime(2026, 6, 12, tzinfo=dt.timezone.utc),
    )
    assert not any(i["type"] == "checkpoint_count_regression" for i in issues)


def test_main_still_reports_a_chain_whose_rows_are_all_gone(monkeypatch):
    """A chain can have zero surviving rows in ssdf.audit (every row
    removed) while still holding a recent checkpoint. main() must still walk
    it via checkpoints_by_chain, not only via rows parsed from ssdf.audit --
    otherwise the chain has no key in `by_chain` at all and is silently
    absent from the run, and ``_checkpoint_head_issues`` never gets a chance
    to flag its checkpoint."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ssdf_mcp_query import verify_audit

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()

    full_chain = _chain(2)
    recent = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
    recent_ts = recent.strftime("%Y-%m-%dT%H:%M:%S.") + f"{recent.microsecond // 1000:03d}Z"
    checkpoint = _signed_checkpoint(signing_key, full_chain[-1]["row_hash"], recent_ts)

    class _Config:
        ch_audit_verify_password = "pw"
        ch_checkpoint_verify_key_paths = ("unused",)

    monkeypatch.setattr(verify_audit, "load_config", lambda: _Config())
    monkeypatch.setattr(verify_audit, "_fetch_rows", lambda config: [])
    monkeypatch.setattr(
        verify_audit, "_fetch_checkpoints", lambda config: {("sovereign", ""): [checkpoint]}
    )
    monkeypatch.setattr(verify_audit, "_fetch_evidence_rows", lambda config, now: {})
    monkeypatch.setattr(
        verify_audit, "_load_verifying_keyring", lambda config: _keyring(verifying_key)
    )

    assert verify_audit.main() == 1


def test_keyring_verifies_checkpoint_signed_by_either_ring_member():
    """MEC-1610: a checkpoint verifies against whichever ring member's
    locally computed fingerprint matches its key_id -- not just the first
    or "primary" one. Order in the ring must not matter."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key_a = Ed25519PrivateKey.generate()
    key_b = Ed25519PrivateKey.generate()
    ring = {
        **_keyring(key_a.public_key().public_bytes_raw()),
        **_keyring(key_b.public_key().public_bytes_raw()),
    }

    rows = _chain(3)
    checkpoint_signed_by_b = _signed_checkpoint(
        key_b, rows[1]["row_hash"], "2026-06-10T12:00:01.500Z"
    )

    issues = verify_tier(
        rows,
        checkpoints=[checkpoint_signed_by_b],
        keyring=ring,
        now=dt.datetime(2026, 6, 10, 12, 0, 2, tzinfo=dt.timezone.utc),
    )
    assert not any(i["type"] == "unverifiable_checkpoint" for i in issues)


def test_keyring_rejects_a_checkpoint_whose_key_id_matches_no_local_key():
    """A checkpoint naming a key_id that is not in the locally loaded
    keyring must fail closed (unverifiable_checkpoint), never silently pass
    just because *some* key in the ring happens to verify a signature it
    was never actually checked against."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    unrelated_key = Ed25519PrivateKey.generate()
    ring = _keyring(unrelated_key.public_key().public_bytes_raw())

    rows = _chain(3)
    checkpoint = _signed_checkpoint(signing_key, rows[1]["row_hash"], "2026-06-10T12:00:01.500Z")

    issues = verify_tier(
        rows,
        checkpoints=[checkpoint],
        keyring=ring,
        now=dt.datetime(2026, 6, 10, 12, 0, 2, tzinfo=dt.timezone.utc),
    )
    assert any(i["type"] == "unverifiable_checkpoint" for i in issues)


def test_key_rotation_overlap_window_verifies_both_old_and_new_checkpoints():
    """MEC-1610's core scenario: during the overlap window where both the
    retiring key and its replacement are present in the ring, checkpoints
    signed before AND after the rotation must both still verify -- the
    exact failure mode (every pre-rotation checkpoint going
    unverifiable_checkpoint for its full ~90-day lifetime) that motivated
    moving from a single verifying key to a keyring."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    old_key = Ed25519PrivateKey.generate()
    new_key = Ed25519PrivateKey.generate()

    full_chain = _chain(5)
    pre_rotation_checkpoint = _signed_checkpoint(
        old_key, full_chain[0]["row_hash"], "2026-06-11T00:00:00.000Z"
    )
    post_rotation_checkpoint = _signed_checkpoint(
        new_key, full_chain[2]["row_hash"], "2026-06-12T00:00:00.000Z", row_count=3
    )
    surviving = full_chain[3:]
    now = dt.datetime(2026, 9, 19, tzinfo=dt.timezone.utc)  # old enough to anchor on the genesis

    overlap_ring = {
        **_keyring(old_key.public_key().public_bytes_raw()),
        **_keyring(new_key.public_key().public_bytes_raw()),
    }

    issues = verify_tier(
        surviving,
        checkpoints=[pre_rotation_checkpoint, post_rotation_checkpoint],
        bridge_rows=full_chain[1:3],
        keyring=overlap_ring,
        now=now,
    )
    assert issues == []

    # Once the old key is retired from the ring (e.g. after its checkpoints
    # have left the ~90-day retention window), the pre-rotation checkpoint
    # alone would go unverifiable again -- but that is expected, not this
    # test's concern. Here we only assert the overlap window itself is
    # clean for both checkpoints.
    new_only_issues = verify_tier(
        surviving,
        checkpoints=[pre_rotation_checkpoint, post_rotation_checkpoint],
        bridge_rows=full_chain[1:3],
        keyring=_keyring(new_key.public_key().public_bytes_raw()),
        now=now,
    )
    assert any(i["type"] == "unverifiable_checkpoint" for i in new_only_issues)


# Evidence rows carry mecmcp-audit's own digest (sha256 of the full EvidenceRecord,
# incl. a nanosecond timestamp ssdf.audit never stores), which SSDF cannot recompute.
# _evidence_chain above hashes them the Python way, which no real writer does.
def _writer_hashed_evidence_chain(n, server_id, ts0):
    import hashlib

    rows, prev = [], ""
    for i, row in enumerate(_evidence_chain(n, server_id)):
        row["ts"] = ts0 + dt.timedelta(seconds=i)
        row["prev_hash"] = prev
        row["row_hash"] = "sha256:" + hashlib.sha256(f"record-{server_id}-{i}".encode()).hexdigest()
        prev = row["row_hash"]
        rows.append(row)
    return rows


def test_writer_hashed_evidence_rows_verify_on_linkage():
    rows = _writer_hashed_evidence_chain(
        4, "junos-950", dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc)
    )
    assert compute_row_hash(rows[1]["prev_hash"], rows[1]) != rows[1]["row_hash"]  # really opaque
    assert verify_tier(rows) == []


def test_writer_hashed_evidence_rows_still_report_a_deleted_row():
    rows = _writer_hashed_evidence_chain(
        4, "junos-950", dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc)
    )
    del rows[1]
    types = {i["type"] for i in verify_tier(rows)}
    assert "missing_predecessor" in types and "unreachable" in types
    assert "content_edit" not in types


def test_sovereign_rows_are_still_content_checked():
    rows = _chain(3)
    rows[1]["tool"] = "TAMPERED"
    assert any(i["type"] == "content_edit" for i in verify_tier(rows))


def test_writer_hashed_evidence_rows_never_extend_a_bridge():
    """A bridge row's prev_hash is only as trustworthy as the hash covering it, and
    SSDF cannot recompute a writer hash, so an opaque row must not carry an anchor
    across deleted rows: the gap stays reported (fail closed)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from ssdf_mcp_query.checkpoint_verify import canonical_digest

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()
    full = _writer_hashed_evidence_chain(
        5, "junos-950", dt.datetime(2026, 6, 10, tzinfo=dt.timezone.utc)
    )
    unsigned = Checkpoint(
        tier="evidence",
        server_id="junos-950",
        row_count=1,
        head_row_hash=full[0]["row_hash"],
        checkpoint_ts="2026-06-11T00:00:00.000Z",
        signature="",
        key_id=key_fingerprint(verifying_key),
    )
    signature = base64.b64encode(signing_key.sign(canonical_digest(unsigned))).decode()
    checkpoint = Checkpoint(**{**unsigned.__dict__, "signature": signature})
    forged = dict(full[2], prev_hash=full[0]["row_hash"])  # skips the deleted full[1]
    issues = verify_tier(
        full[3:],
        checkpoints=[checkpoint],
        bridge_rows=[forged],
        keyring=_keyring(verifying_key),
        now=dt.datetime(2026, 9, 19, tzinfo=dt.timezone.utc),
    )
    assert any(i["type"] == "missing_predecessor" for i in issues)


def test_relabelling_rows_as_evidence_does_not_skip_the_content_check():
    """tier is mutable: a sovereign chain moved into an evidence group keeps its
    bare-hex hashes, so its rows are still recomputed and the edit is caught."""
    rows = _chain(3)
    for row in rows:
        row["tier"] = "evidence"
        row["args"] = '{"server_id":"junos-950"}'
    assert all(i["type"] == "content_edit" for i in verify_tier(rows))
    assert len(verify_tier(rows)) == 3


def test_relabelled_and_rehashed_chain_is_caught_by_its_checkpoint():
    """Rewriting every hash defeats any unanchored chain, Python-hashed ones too (the
    hash is unkeyed); the signed checkpoint is the defence. Moving a checkpointed
    sovereign chain into an evidence group with writer-shaped hashes leaves the
    checkpoint's head missing."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from ssdf_mcp_query.checkpoint_verify import canonical_digest

    signing_key = Ed25519PrivateKey.generate()
    verifying_key = signing_key.public_key().public_bytes_raw()
    original = _chain(3)
    unsigned = Checkpoint(
        tier="sovereign",
        server_id="",
        row_count=3,
        head_row_hash=original[-1]["row_hash"],
        checkpoint_ts="2026-06-10T13:00:00.000Z",
        signature="",
        key_id=key_fingerprint(verifying_key),
    )
    signature = base64.b64encode(signing_key.sign(canonical_digest(unsigned))).decode()
    checkpoint = Checkpoint(**{**unsigned.__dict__, "signature": signature})
    moved = _writer_hashed_evidence_chain(
        3, "junos-950", dt.datetime(2026, 6, 10, 12, tzinfo=dt.timezone.utc)
    )
    now = dt.datetime(2026, 6, 12, tzinfo=dt.timezone.utc)
    assert verify_tier(moved) == []  # the forged group alone looks clean...
    sovereign_issues = verify_tier(
        [], checkpoints=[checkpoint], keyring=_keyring(verifying_key), now=now
    )
    assert any(i["type"] == "checkpoint_head_missing" for i in sovereign_issues)  # ...this is not


# --- operator-attested bootstrap checkpoints (row_count == 0) -----------------

_BOOTSTRAP_NOW = dt.datetime(2026, 9, 20, tzinfo=dt.timezone.utc)
_BOOTSTRAP_TS = "2026-09-19T00:00:00.000Z"  # fresh: far younger than the 88-day rule


def _bootstrap_keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    return signing_key, _keyring(signing_key.public_key().public_bytes_raw())


def _truncated_chain(surviving_count=2, expired_count=2):
    """(expired rows, surviving rows) with the expired genesis gone."""
    expired = _chain(expired_count)
    return expired, _chain(surviving_count, first_prev=expired[-1]["row_hash"])


def test_fresh_bootstrap_anchors_an_expired_genesis_chain_clean():
    from ssdf_mcp_query.verify_audit import verify_tier_detailed

    key, ring = _bootstrap_keys()
    expired, surviving = _truncated_chain()
    bootstrap = _signed_checkpoint(key, expired[-1]["row_hash"], _BOOTSTRAP_TS, row_count=0)
    kwargs = dict(checkpoints=[bootstrap], keyring=ring, now=_BOOTSTRAP_NOW)

    assert verify_tier(surviving, **kwargs) == []  # no premature_truncation, no head_missing
    assert verify_tier_detailed(surviving, **kwargs)[1] == _BOOTSTRAP_TS


def test_same_checkpoint_with_nonzero_count_is_still_too_young_to_anchor():
    key, ring = _bootstrap_keys()
    expired, surviving = _truncated_chain()
    normal = _signed_checkpoint(key, expired[-1]["row_hash"], _BOOTSTRAP_TS, row_count=2)
    issues = verify_tier(surviving, checkpoints=[normal], keyring=ring, now=_BOOTSTRAP_NOW)
    assert {"premature_truncation", "checkpoint_head_missing"} <= {i["type"] for i in issues}


def test_unsigned_bootstrap_is_not_honoured():
    key, ring = _bootstrap_keys()
    expired, surviving = _truncated_chain()
    bootstrap = _signed_checkpoint(key, expired[-1]["row_hash"], _BOOTSTRAP_TS, row_count=0)
    unsigned = Checkpoint(
        **{**bootstrap.__dict__, "signature": base64.b64encode(b"x" * 64).decode()}
    )
    types = {
        i["type"]
        for i in verify_tier(surviving, checkpoints=[unsigned], keyring=ring, now=_BOOTSTRAP_NOW)
    }
    assert {"unverifiable_checkpoint", "missing_predecessor"} <= types


def test_wrong_key_bootstrap_is_not_honoured():
    key, _ = _bootstrap_keys()
    _, other_ring = _bootstrap_keys()
    expired, surviving = _truncated_chain()
    bootstrap = _signed_checkpoint(key, expired[-1]["row_hash"], _BOOTSTRAP_TS, row_count=0)
    types = {
        i["type"]
        for i in verify_tier(
            surviving, checkpoints=[bootstrap], keyring=other_ring, now=_BOOTSTRAP_NOW
        )
    }
    assert {"unverifiable_checkpoint", "missing_predecessor"} <= types


def test_bootstrap_whose_head_is_not_the_dangling_hash_leaves_the_gap():
    key, ring = _bootstrap_keys()
    _, surviving = _truncated_chain()
    bootstrap = _signed_checkpoint(key, "ab" * 32, _BOOTSTRAP_TS, row_count=0)
    issues = verify_tier(surviving, checkpoints=[bootstrap], keyring=ring, now=_BOOTSTRAP_NOW)
    assert any(i["type"] == "missing_predecessor" for i in issues)


def test_a_non_earliest_bootstrap_is_invalid_and_not_honoured():
    key, ring = _bootstrap_keys()
    expired, surviving = _truncated_chain()
    head = expired[-1]["row_hash"]
    first = _signed_checkpoint(key, head, "2026-09-10T00:00:00.000Z", row_count=0)
    second = _signed_checkpoint(key, head, "2026-09-12T00:00:00.000Z", row_count=0)
    issues = verify_tier(surviving, checkpoints=[first, second], keyring=ring, now=_BOOTSTRAP_NOW)
    assert [i["type"] for i in issues].count("invalid_bootstrap") == 1

    # Even a lone bootstrap later than an ordinary checkpoint is not honoured, and
    # it anchors nothing: the gap stays reported.
    normal = _signed_checkpoint(key, "cd" * 32, "2026-09-01T00:00:00.000Z", row_count=3)
    late = _signed_checkpoint(key, head, "2026-09-12T00:00:00.000Z", row_count=0)
    issues = verify_tier(surviving, checkpoints=[normal, late], keyring=ring, now=_BOOTSTRAP_NOW)
    types = {i["type"] for i in issues}
    assert {"invalid_bootstrap", "missing_predecessor"} <= types


def test_bootstrap_anchors_only_its_own_head():
    key, ring = _bootstrap_keys()
    expired, surviving = _truncated_chain(surviving_count=3)
    bootstrap = _signed_checkpoint(key, expired[-1]["row_hash"], _BOOTSTRAP_TS, row_count=0)
    del surviving[0]  # new dangling hash is surviving[0]'s hash, not D
    issues = verify_tier(surviving, checkpoints=[bootstrap], keyring=ring, now=_BOOTSTRAP_NOW)
    assert any(i["type"] == "missing_predecessor" for i in issues)


def test_content_edit_is_still_flagged_with_a_bootstrap_present():
    key, ring = _bootstrap_keys()
    expired, surviving = _truncated_chain()
    bootstrap = _signed_checkpoint(key, expired[-1]["row_hash"], _BOOTSTRAP_TS, row_count=0)
    surviving[1]["tool"] = "TAMPERED"
    issues = verify_tier(surviving, checkpoints=[bootstrap], keyring=ring, now=_BOOTSTRAP_NOW)
    assert any(i["type"] == "content_edit" for i in issues)


def test_bridge_through_archived_rows_reaches_a_bootstrap_head():
    key, ring = _bootstrap_keys()
    full = _chain(6)
    bootstrap = _signed_checkpoint(key, full[0]["row_hash"], _BOOTSTRAP_TS, row_count=0)
    # full[1:3] expired out of ssdf.audit too, but the archiver kept them.
    issues = verify_tier(
        full[3:],
        checkpoints=[bootstrap],
        bridge_rows=full[1:3],
        keyring=ring,
        now=_BOOTSTRAP_NOW,
    )
    assert issues == []
    # Without the archive the walk cannot reach D.
    assert any(
        i["type"] == "missing_predecessor"
        for i in verify_tier(full[3:], checkpoints=[bootstrap], keyring=ring, now=_BOOTSTRAP_NOW)
    )


def test_bootstrap_takes_part_in_count_continuity():
    key, ring = _bootstrap_keys()
    expired, surviving = _truncated_chain()
    head = expired[-1]["row_hash"]
    bootstrap = _signed_checkpoint(key, head, "2026-09-10T00:00:00.000Z", row_count=0)
    later = _signed_checkpoint(key, surviving[-1]["row_hash"], "2026-09-11T00:00:00.000Z", 2)
    kwargs = dict(keyring=ring, now=_BOOTSTRAP_NOW)
    assert verify_tier(surviving, checkpoints=[bootstrap, later], **kwargs) == []
    # Same ts: the bootstrap still sorts first, whatever order the DB returns.
    tied = _signed_checkpoint(key, surviving[-1]["row_hash"], "2026-09-10T00:00:00.000Z", 2)
    assert verify_tier(surviving, checkpoints=[tied, bootstrap], **kwargs) == []


def test_main_notes_attested_anchor_without_reporting_an_issue(monkeypatch, capsys):
    from ssdf_mcp_query import verify_audit

    key, ring = _bootstrap_keys()
    expired, surviving = _truncated_chain()
    bootstrap = _signed_checkpoint(key, expired[-1]["row_hash"], _BOOTSTRAP_TS, row_count=0)

    class _Config:
        ch_audit_verify_password = "pw"
        ch_checkpoint_verify_key_paths = ("unused",)

    class _FrozenDatetime(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return _BOOTSTRAP_NOW

    monkeypatch.setattr(verify_audit.dt, "datetime", _FrozenDatetime)
    monkeypatch.setattr(verify_audit, "load_config", lambda: _Config())
    monkeypatch.setattr(verify_audit, "_fetch_rows", lambda config: surviving)
    monkeypatch.setattr(
        verify_audit, "_fetch_checkpoints", lambda config: {("sovereign", ""): [bootstrap]}
    )
    monkeypatch.setattr(verify_audit, "_fetch_evidence_rows", lambda config, now: {})
    monkeypatch.setattr(verify_audit, "_load_verifying_keyring", lambda config: ring)

    assert verify_audit.main() == 0
    out = capsys.readouterr().out
    assert f"anchor=attested({_BOOTSTRAP_TS}) OK" in out


def test_lone_bootstrap_with_every_row_deleted_is_not_clean():
    key, ring = _bootstrap_keys()
    expired, _ = _truncated_chain()
    head = expired[-1]["row_hash"]
    bootstrap = _signed_checkpoint(key, head, _BOOTSTRAP_TS, row_count=0)
    issues = verify_tier([], checkpoints=[bootstrap], keyring=ring, now=_BOOTSTRAP_NOW)
    assert {"type": "checkpoint_head_missing", "row_hash": head} in issues

    # Once an ordinary verified checkpoint follows, the rule no longer applies.
    later = _signed_checkpoint(key, "cd" * 32, "2026-09-19T01:00:00.000Z", row_count=2)
    issues = verify_tier([], checkpoints=[bootstrap, later], keyring=ring, now=_BOOTSTRAP_NOW)
    assert {"type": "checkpoint_head_missing", "row_hash": head} not in issues


def _signed_checkpoint_for(signing_key, tier, server_id, head, ts, row_count):
    from ssdf_mcp_query.checkpoint_verify import canonical_digest

    unsigned = Checkpoint(
        tier=tier,
        server_id=server_id,
        row_count=row_count,
        head_row_hash=head,
        checkpoint_ts=ts,
        signature="",
        key_id=key_fingerprint(signing_key.public_key().public_bytes_raw()),
    )
    signature = base64.b64encode(signing_key.sign(canonical_digest(unsigned))).decode()
    return Checkpoint(**{**unsigned.__dict__, "signature": signature})


def test_evidence_tier_bootstrap_is_never_honoured():
    key, ring = _bootstrap_keys()
    expired = _evidence_chain(2, "srv")
    surviving = _evidence_chain(2, "srv", first_prev=expired[-1]["row_hash"])
    bootstrap = _signed_checkpoint_for(
        key, "evidence", "srv", expired[-1]["row_hash"], _BOOTSTRAP_TS, 0
    )
    types = {
        i["type"]
        for i in verify_tier(surviving, checkpoints=[bootstrap], keyring=ring, now=_BOOTSTRAP_NOW)
    }
    assert {"invalid_bootstrap", "missing_predecessor"} <= types

    # The same shape on the sovereign tier IS honoured.
    sov = _signed_checkpoint_for(key, "sovereign", "", expired[-1]["row_hash"], _BOOTSTRAP_TS, 0)
    sov_rows = _evidence_chain(2, "srv", first_prev=expired[-1]["row_hash"])
    assert verify_tier(sov_rows, checkpoints=[sov], keyring=ring, now=_BOOTSTRAP_NOW) == []


def test_bridge_window_start_widens_to_reach_a_bootstrap_head():
    from ssdf_mcp_query.verify_audit import bridge_window_start

    now = dt.datetime(2026, 12, 20, tzinfo=dt.timezone.utc)
    default = now - dt.timedelta(days=120)
    key, ring = _bootstrap_keys()
    boot = _signed_checkpoint(key, "ab" * 32, "2026-09-19T00:00:00.000Z", row_count=0)
    normal = _signed_checkpoint(key, "ab" * 32, "2026-09-20T00:00:00.000Z", row_count=5)
    young = _signed_checkpoint(key, "ab" * 32, "2026-12-01T00:00:00.000Z", row_count=7)
    junk = Checkpoint(**{**boot.__dict__, "checkpoint_ts": "garbage"})
    forged = Checkpoint(**{**boot.__dict__, "checkpoint_ts": "0001-01-01T00:00:00.000Z"})

    assert bridge_window_start(now, [], ring) == default
    assert bridge_window_start(now, [normal, young, junk], ring) == default
    # 2026-09-19 minus (90 + 2) days
    expected = dt.datetime(2026, 6, 19, tzinfo=dt.timezone.utc)
    assert bridge_window_start(now, [boot, normal], ring) == expected
    # No keyring: nothing is verified, nothing widens.
    assert bridge_window_start(now, [boot], None) == default
    # Forged (bad signature) ancient bootstrap: no OverflowError, no widening.
    assert bridge_window_start(now, [forged], ring) == default
    assert bridge_window_start(now, [boot, forged], ring) == expected  # forged is dropped
    # A verified bootstrap that is out of range for the date arithmetic is skipped, not raised.
    ancient = _signed_checkpoint(key, "ab" * 32, "0001-01-01T00:00:00.000Z", row_count=0)
    assert bridge_window_start(now, [ancient], ring) == default
    # A non-earliest verified bootstrap is not honoured, so it does not widen either.
    late_boot = _signed_checkpoint(key, "ab" * 32, "2026-12-10T00:00:00.000Z", row_count=0)
    assert bridge_window_start(now, [normal, late_boot], ring) == default
    # An evidence-tier bootstrap is never honoured.
    ev = _signed_checkpoint_for(key, "evidence", "s", "ab" * 32, "2026-09-19T00:00:00.000Z", 0)
    assert bridge_window_start(now, [ev], ring) == default


def test_bootstrap_bridge_walk_works_at_the_oldest_age_the_window_must_cover():
    """Archived rows are up to 92 days older than the bootstrap's checkpoint_ts;
    the walk must work for rows that old, long after they left a 120-day window."""
    key, ring = _bootstrap_keys()
    full = _chain(6)  # ts 2026-06-10
    boot_ts = "2026-09-09T00:00:00.000Z"  # 91 days after the rows
    bootstrap = _signed_checkpoint(key, full[0]["row_hash"], boot_ts, row_count=0)
    now = dt.datetime(2026, 12, 20, tzinfo=dt.timezone.utc)  # rows ~193 days old
    assert (
        verify_tier(full[3:], checkpoints=[bootstrap], bridge_rows=full[1:3], keyring=ring, now=now)
        == []
    )


# Union rule: an evidence chain is verified over live and archived rows together.
_UNION_NOW = dt.datetime(2026, 12, 24, tzinfo=dt.timezone.utc)


def _union_rows():
    """Five linked evidence rows: 0-2 dated 100 days before now, 3-4 dated 10."""
    rows = _writer_hashed_evidence_chain(5, "srv", _UNION_NOW - dt.timedelta(days=100))
    for offset, row in enumerate(rows[3:]):
        row["ts"] = _UNION_NOW - dt.timedelta(days=10) + dt.timedelta(seconds=offset)
    return rows


def _verify(live, archived, checkpoints=(), ring=None):
    rows, bridge_rows, issues = chain_inputs(("evidence", "srv"), live, archived, _UNION_NOW)
    issues += verify_tier(rows, checkpoints, bridge_rows, ring, _UNION_NOW)
    return {issue["type"] for issue in issues}


def test_expired_evidence_rows_are_read_from_the_archive():
    full = _union_rows()
    assert _verify(full[3:], full[:3]) == set()


def test_overlap_between_the_tables_is_not_a_duplicate():
    full = _union_rows()
    assert _verify(full[2:], full[:3]) == set()


def test_a_row_archived_twice_is_not_a_duplicate():
    full = _union_rows()
    assert _verify(full[3:], full[:3] + [dict(full[1])]) == set()


def test_a_row_inserted_twice_live_is_still_a_duplicate():
    full = _union_rows()
    assert "duplicate_row" in _verify(full[3:] + [dict(full[3])], full[:3])


def test_deleting_an_archived_row_is_reported():
    full = _union_rows()
    assert "missing_predecessor" in _verify(full[3:], [full[0], full[2]])


def test_deleting_a_live_row_that_was_never_archived_is_reported():
    full = _union_rows()
    assert "missing_predecessor" in _verify([full[4]], full[:3])


def test_live_row_missing_too_early_is_reported():
    full = _union_rows()
    assert _verify([full[4]], full[:4]) == {"premature_truncation"}


def test_archived_copy_that_differs_is_a_content_edit():
    full = _union_rows()
    edited = dict(full[2], principal="someone-else")
    assert _verify(full[2:], full[:2] + [edited]) == {"content_edit"}


def test_archived_copies_that_differ_from_each_other_are_a_content_edit():
    full = _union_rows()
    edited = dict(full[1], principal="someone-else")
    assert _verify(full[3:], full[:3] + [edited]) == {"content_edit"}


def _backdated_after(predecessor):
    """A made-up row, 100 days old, chained onto ``predecessor``."""
    return dict(
        predecessor,
        ts=_UNION_NOW - dt.timedelta(days=100),
        prev_hash=predecessor["row_hash"],
        row_hash="sha256:" + "f" * 64,
    )


def test_backdated_archive_row_after_a_live_tip_is_reported():
    full = _union_rows()
    forged = _backdated_after(full[4])
    assert _verify(full[3:], full[:3] + [forged]) == {"backdated_archive_row"}


def test_backdated_row_listed_before_its_young_archived_predecessor_is_reported():
    full = _union_rows()
    forged = _backdated_after(full[3])
    assert "backdated_archive_row" in _verify([full[4]], [forged, *full[:4]])


def test_old_rows_expired_out_of_order_are_clean():
    full = _union_rows()
    assert _verify([full[0], *full[2:]], [full[1]]) == set()


def test_deleting_the_archived_prefix_up_to_an_old_checkpoint_is_reported():
    full = _union_rows()
    key, ring = _bootstrap_keys()
    signed_at = (_UNION_NOW - dt.timedelta(days=95)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    old_checkpoint = _signed_checkpoint_for(
        key, "evidence", "srv", full[1]["row_hash"], signed_at, 2
    )
    assert "checkpoint_head_missing" in _verify(full[3:], [full[2]], [old_checkpoint], ring)


def test_other_tiers_keep_the_bridge_path():
    live, archived = _chain(2), _chain(1)
    assert chain_inputs(("sovereign", ""), live, archived, _UNION_NOW) == (live, archived, [])


def test_a_chain_with_only_archived_rows_is_verified(monkeypatch, capsys):
    from ssdf_mcp_query import verify_audit

    ts0 = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=100)
    full = _writer_hashed_evidence_chain(3, "srv", ts0)

    class _Config:
        ch_audit_verify_password = "pw"
        ch_checkpoint_verify_key_paths = ()

    monkeypatch.setattr(verify_audit, "load_config", lambda: _Config())
    monkeypatch.setattr(verify_audit, "_fetch_rows", lambda config: [])
    monkeypatch.setattr(verify_audit, "_fetch_checkpoints", lambda config: {})
    monkeypatch.setattr(
        verify_audit,
        "_fetch_evidence_rows",
        lambda config, now: {("evidence", "srv"): [full[0], full[2]]},
    )
    monkeypatch.setattr(verify_audit, "_load_verifying_keyring", lambda config: None)

    assert verify_audit.main() == 1
    assert "missing_predecessor" in capsys.readouterr().out


def test_approval_note_flags_only_evidence_approvals_without_a_principal():
    row = {"tier": "evidence", "tool": "evidence:approval", "principal": "", "row_hash": "h"}
    note = {"type": "unattributed_approval", "row_hash": "h"}
    assert approval_note(row) == note
    assert approval_note(dict(row, principal="  ")) == note
    assert approval_note(dict(row, principal="operator")) is None
    assert approval_note(dict(row, tool="evidence:proposal")) is None
    assert approval_note(dict(row, tier="sovereign")) is None


def test_main_notes_an_unattributed_approval_once_and_exits_clean(monkeypatch, capsys):
    from ssdf_mcp_query import verify_audit

    ts0 = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=100)
    full = _writer_hashed_evidence_chain(3, "srv", ts0)
    full[1].update(tool="evidence:approval", principal="")

    class _Config:
        ch_audit_verify_password = "pw"
        ch_checkpoint_verify_key_paths = ()

    monkeypatch.setattr(verify_audit, "load_config", lambda: _Config())
    monkeypatch.setattr(verify_audit, "_fetch_rows", lambda config: [])
    monkeypatch.setattr(verify_audit, "_fetch_checkpoints", lambda config: {})
    monkeypatch.setattr(
        verify_audit,
        "_fetch_evidence_rows",
        lambda config, now: {("evidence", "srv"): [*full, dict(full[1])]},
    )
    monkeypatch.setattr(verify_audit, "_load_verifying_keyring", lambda config: None)

    assert verify_audit.main() == 0
    out = capsys.readouterr().out
    assert out.count("note unattributed_approval") == 1
    assert f"  note unattributed_approval: row_hash={full[1]['row_hash'][:16]}…" in out
    assert " OK\n" in out

    # Duplicated live: still one note; the duplicate_row issue is reported as before.
    monkeypatch.setattr(verify_audit, "_fetch_rows", lambda config: [full[1], dict(full[1])])
    assert verify_audit.main() == 1
    out = capsys.readouterr().out
    assert out.count("note unattributed_approval") == 1
    assert "1 ISSUE(S)" in out
    assert "duplicate_row" in out


# --- evidence checkpoint row_count must match the chain depth at its head ------


def _counted_chain():
    """Five linked writer-hashed rows, a signed checkpoint (row_count 4) on index 3."""
    rows, prev = [], ""
    for i, row in enumerate(_evidence_chain(5, "srv")):
        writer_hash = "sha256:" + hashlib.sha256(f"counted-{i}".encode()).hexdigest()
        rows.append(dict(row, prev_hash=prev, row_hash=writer_hash))
        prev = writer_hash
    key, ring = _bootstrap_keys()
    checkpoint = _signed_checkpoint_for(
        key, "evidence", "srv", rows[3]["row_hash"], "2026-09-20T00:00:00.000Z", 4
    )
    return rows, checkpoint, ring


def _counted_issues(rows, checkpoint, ring):
    return verify_tier(
        rows, checkpoints=[checkpoint], keyring=ring, now=_BOOTSTRAP_NOW, check_freshness=False
    )


def test_row_removed_and_successor_relinked_is_reported():
    rows, checkpoint, ring = _counted_chain()
    relinked = dict(rows[2], prev_hash=rows[0]["row_hash"])
    issues = _counted_issues([rows[0], relinked, *rows[3:]], checkpoint, ring)
    assert {"type": "checkpoint_count_mismatch", "row_hash": rows[3]["row_hash"]} in issues


def test_intact_chain_matches_its_checkpoint_count():
    rows, checkpoint, ring = _counted_chain()
    assert _counted_issues(rows, checkpoint, ring) == []


def test_checkpoint_count_walk_terminates_on_a_cycle():
    rows, checkpoint, ring = _counted_chain()
    looped = [dict(rows[0], prev_hash=rows[3]["row_hash"]), *rows[1:]]
    types = {i["type"] for i in _counted_issues(looped, checkpoint, ring)}
    assert "unreachable" in types and "checkpoint_count_mismatch" not in types


def _quiet_then_continued(checkpoint_ts: str, now: dt.datetime):
    """A chain that went quiet on 2026-06-10, expired from ssdf.audit, and was continued
    at ``now`` from its archived tail. Returns (live, archived, checkpoint, keyring)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    archived = _chain(5)
    (row,) = _chain(1, first_prev=archived[-1]["row_hash"])
    row["ts"] = now
    row["row_hash"] = compute_row_hash(row["prev_hash"], row)
    checkpoint = _signed_checkpoint(
        signing_key, archived[-1]["row_hash"], checkpoint_ts, row_count=5
    )
    return [row], archived, checkpoint, _keyring(signing_key.public_key().public_bytes_raw())


_ROWS_EXPIRED = dt.datetime(2026, 9, 10, tzinfo=dt.timezone.utc)  # 92 days after the rows


def test_chain_continued_across_expired_records_is_clean():
    """Checkpointing began weeks after the last record, so the checkpoint is far younger
    than the rows it signed. The archived head proves they were due to expire."""
    from ssdf_mcp_query.checkpoint_orchestrator import compute_next_checkpoint

    live, archived, checkpoint, keyring = _quiet_then_continued(
        "2026-07-03T00:00:00.000Z", _ROWS_EXPIRED
    )
    issues = verify_tier(live, [checkpoint], archived, keyring, _ROWS_EXPIRED, False)
    assert issues == []
    pending = compute_next_checkpoint(live, checkpoint.__dict__)
    assert (pending.row_count, pending.head_row_hash) == (6, live[0]["row_hash"])


def test_chain_continued_from_a_checkpoint_alone_is_clean():
    live, _, checkpoint, keyring = _quiet_then_continued("2026-06-11T00:00:00.000Z", _ROWS_EXPIRED)
    assert verify_tier(live, [checkpoint], [], keyring, _ROWS_EXPIRED, False) == []


def test_chain_continued_without_any_checkpoint_still_reports_the_gap():
    live, archived, _, _ = _quiet_then_continued("2026-06-11T00:00:00.000Z", _ROWS_EXPIRED)
    issues = verify_tier(live, bridge_rows=archived, now=_ROWS_EXPIRED)
    assert {i["type"] for i in issues} == {"missing_predecessor", "unreachable"}


def test_an_archived_head_too_young_to_expire_does_not_anchor():
    """Rows removed from ssdf.audit early must not be excused by their archived copy."""
    too_early = dt.datetime(2026, 8, 29, tzinfo=dt.timezone.utc)  # 80 days: archived, not expired
    live, archived, checkpoint, keyring = _quiet_then_continued(
        "2026-07-03T00:00:00.000Z", too_early
    )
    issues = verify_tier(live, [checkpoint], archived, keyring, too_early, False)
    assert {"premature_truncation", "missing_predecessor"} <= {i["type"] for i in issues}


def test_an_edited_archived_head_does_not_anchor():
    live, archived, checkpoint, keyring = _quiet_then_continued(
        "2026-07-03T00:00:00.000Z", _ROWS_EXPIRED
    )
    archived[-1] = {**archived[-1], "principal": "someone-else"}
    issues = verify_tier(live, [checkpoint], archived, keyring, _ROWS_EXPIRED, False)
    assert "missing_predecessor" in {i["type"] for i in issues}


def _partly_expired(checkpoint_at: int = -1, now: dt.datetime = _ROWS_EXPIRED):
    """Five old rows whose first has expired from ssdf.audit while the rest are still live;
    the only checkpoint signs row ``checkpoint_at``. Returns (live, archived, checkpoint,
    keyring)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    archived = _chain(5)
    checkpoint = _signed_checkpoint(
        signing_key, archived[checkpoint_at]["row_hash"], "2026-07-03T00:00:00.000Z", row_count=5
    )
    ring = _keyring(signing_key.public_key().public_bytes_raw())
    return [dict(r) for r in archived[1:]], archived, checkpoint, ring


def test_partly_expired_chain_signed_on_a_live_row_is_clean():
    """The signed head is still live, so walking back from the gap finds no checkpoint.
    Its hash links still reach the expired row, whose archived copy proves its age."""
    from ssdf_mcp_query.checkpoint_orchestrator import compute_next_checkpoint

    live, archived, checkpoint, keyring = _partly_expired()
    assert verify_tier(live, [checkpoint], archived, keyring, _ROWS_EXPIRED) == []

    (call,) = _chain(1, first_prev=live[-1]["row_hash"])
    call["ts"] = _ROWS_EXPIRED
    call["row_hash"] = compute_row_hash(call["prev_hash"], call)
    issues = verify_tier([*live, call], [checkpoint], archived, keyring, _ROWS_EXPIRED, False)
    assert issues == []
    assert compute_next_checkpoint([*live, call], checkpoint.__dict__).row_count == 6


def test_partly_expired_chain_without_a_trusted_signature_reports_the_gap():
    live, archived, checkpoint, _ = _partly_expired()
    for checkpoints, ring in (([], {}), ([checkpoint], None), ([checkpoint], _OTHER_KEYRING)):
        issues = verify_tier(live, checkpoints, archived, ring, _ROWS_EXPIRED)
        assert {"missing_predecessor", "unreachable"} <= {i["type"] for i in issues}


def test_partly_expired_chain_needs_an_intact_archived_copy_old_enough_to_expire():
    live, archived, checkpoint, keyring = _partly_expired()
    edited = [{**archived[0], "principal": "someone-else"}, *archived[1:]]
    too_early = dt.datetime(2026, 8, 29, tzinfo=dt.timezone.utc)  # 80 days: archived, not expired
    for bridge, now in (
        (archived[1:], _ROWS_EXPIRED),
        (edited, _ROWS_EXPIRED),
        (archived, too_early),
    ):
        issues = verify_tier(live, [checkpoint], bridge, keyring, now)
        assert "missing_predecessor" in {i["type"] for i in issues}


def test_signature_on_a_live_row_does_not_reach_past_an_edited_or_missing_row():
    live, archived, checkpoint, keyring = _partly_expired()
    edited = [live[0], {**live[1], "tool": "TAMPERED"}, *live[2:]]
    issues = verify_tier(edited, [checkpoint], archived, keyring, _ROWS_EXPIRED)
    assert {"content_edit", "missing_predecessor"} <= {i["type"] for i in issues}

    issues = verify_tier([live[0], *live[2:]], [checkpoint], archived, keyring, _ROWS_EXPIRED)
    assert {"type": "missing_predecessor", "row_hash": live[0]["row_hash"]} in issues


def test_rows_after_the_signed_one_are_not_vouched_for():
    """A signature covers only what came before it, so an archived copy alone does not
    excuse a later gap."""
    live, archived, checkpoint, keyring = _partly_expired(checkpoint_at=2)
    bridge = [archived[0], archived[3]]
    issues = verify_tier([*live[:2], live[3]], [checkpoint], bridge, keyring, _ROWS_EXPIRED)
    gaps = [i for i in issues if i["type"] in ("missing_predecessor", "unreachable")]
    assert {i["row_hash"] for i in gaps} == {live[3]["row_hash"]}
