# Evidence chain verification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Evidence audit chains verify, and get daily checkpoints again, after their oldest rows expire from `ssdf.audit`.

**Architecture:** For the evidence tier, the verifier and the checkpoint job both read the union of `ssdf.audit` and `ssdf.audit_evidence`, through one shared function, so each chain runs from its real genesis. Sovereign and public chains keep the current bridge path. No schema, grant or signer change.

**Tech Stack:** Python 3.12+, pytest, ClickHouse 26.9 (contract test), the existing Ed25519 checkpoint signer.

**Spec:** `docs/superpowers/specs/2026-12-24-ssdf-operational-trust-design.md`, W4

## Global Constraints

- Do not change `audit_chain.canonical()`, the checkpoint payload, or any migration.
- `verify_audit` and `scripts/checkpoint_audit.py` must get their rows from the same function.
- `row_count` in checkpoints stays cumulative. Existing checkpoints stay valid, and no evidence chain is ever bootstrapped.
- Fail closed: a change that would let the verifier accept a chain it cannot link end to end is wrong, even if it makes the live run green.
- Tests: `cd services/mcp-query && uv run pytest -m "not integration" -q`. Lint with ruff 0.12.4. Public repo: no real hostnames or addresses.

## Facts checked live on 2026-12-24

- `audit_evidence` holds 61 evidence rows. 4 are also in `audit`, and those copies are identical. The other 57 are only in the archive, and all are over 90 days old. There are no duplicate hashes.
- Every evidence checkpoint's head row is in one of the two tables.
- Across both tables, all six evidence chains have one genesis, no dangling link and no fork.
- The archiver copies a row once it is 75 days old. The live table drops it after 90.

## Review Focus

1. A live row deleted after it was archived: the union would hide it. It must still be reported. (Task 1, `test_live_row_missing_too_early_is_reported`)
2. A row whose archived copy differs from the live one: SSDF cannot recompute the hash, so the difference is the only sign of an edit. (Task 1, `test_archived_copy_that_differs_is_a_content_edit`)
3. The oldest rows deleted from the archive, up to exactly an old checkpoint's head: today's age rule would accept that as expiry. (Task 1, `test_deleting_the_archived_prefix_up_to_an_old_checkpoint_is_reported`)
4. A writer that has been silent for 90 days has no live rows at all, only archived ones. Its chain must still be checked. (Task 2, `test_a_chain_with_only_archived_rows_is_verified`)
5. The archiver retries and copies a row twice: harmless, and must not block checkpoints. (Task 1, `test_a_row_archived_twice_is_not_a_duplicate`)

---

### Task 1: Union rule for evidence chains

**Files:**
- Modify: `services/mcp-query/src/ssdf_mcp_query/verify_audit.py`
- Test: `services/mcp-query/tests/test_verify_audit.py`

**Interfaces:**
- Produces, in `verify_audit.py`:

```python
def chain_inputs(
    chain: tuple[str, str], live: list[dict], archived: list[dict], now: dt.datetime
) -> tuple[list[dict], list[dict], list[dict]]:
    """(rows, bridge_rows, issues) to verify one chain with."""
```

For any tier but `evidence` it returns `(live, archived, [])`, which is today's behaviour. For `evidence`:

- `rows` = every live row (duplicates kept, so `duplicate_row` still works), then each archived row whose `row_hash` is not live, once per hash.
- `bridge_rows` = `[]`. The union replaces the bridge.
- `issues` gets `{"type": "content_edit", "row_hash": h}` when a hash is in both tables and any `_VERIFY_COLUMNS` value differs.
- `issues` gets `{"type": "premature_truncation", "row_hash": h}` when an archived row is not live and is younger than `_AUDIT_TTL_DAYS - _CHECKPOINT_INTERVAL_SLACK_DAYS` (88 days). `verify_audit` counts that type, and the checkpoint job already treats it as informational.
- Treat a naive `ts` as UTC, as `_premature_bridge_departure_issue` does.

- [ ] **Step 1: Write the failing tests.** Use the existing `_writer_hashed_evidence_chain` and `_signed_checkpoint_for` helpers. Shared setup: `NOW = 2026-12-24T00:00Z`, chain `("evidence", "srv")`, five rows. Rows 0 to 2 are dated 100 days before `NOW`, and rows 3 and 4 are dated 10 days before. `_verify(live, archived, checkpoints=())` calls `chain_inputs`, then `verify_tier(rows, checkpoints, bridge_rows, ring, NOW)`, and returns the set of issue types from both.

```python
def test_expired_evidence_rows_are_read_from_the_archive():
    assert _verify(full[3:], full[:3]) == set()

def test_overlap_between_the_tables_is_not_a_duplicate():
    assert _verify(full[2:], full[:3]) == set()

def test_a_row_archived_twice_is_not_a_duplicate():
    assert _verify(full[3:], full[:3] + [dict(full[1])]) == set()

def test_a_row_inserted_twice_live_is_still_a_duplicate():
    assert "duplicate_row" in _verify(full[3:] + [dict(full[3])], full[:3])

def test_deleting_an_archived_row_is_reported():
    assert "missing_predecessor" in _verify(full[3:], [full[0], full[2]])

def test_deleting_a_live_row_that_was_never_archived_is_reported():
    assert "missing_predecessor" in _verify([full[4]], full[:3])

def test_live_row_missing_too_early_is_reported():
    assert _verify([full[4]], full[:4]) == {"premature_truncation"}

def test_archived_copy_that_differs_is_a_content_edit():
    assert _verify(full[2:], full[:2] + [dict(full[2], principal="someone-else")]) == {"content_edit"}

def test_deleting_the_archived_prefix_up_to_an_old_checkpoint_is_reported():
    # Signed 95 days before NOW, head = full[1]; rows 0 and 1 are then deleted.
    assert "checkpoint_head_missing" in _verify(full[3:], [full[2]], [old_checkpoint])

def test_other_tiers_keep_the_bridge_path():
    live, archived = _chain(2), _chain(1)
    assert chain_inputs(("sovereign", ""), live, archived, NOW) == (live, archived, [])
```

- [ ] **Step 2: Run them.** `uv run pytest tests/test_verify_audit.py -q`. Expected: an import error for `chain_inputs`.

- [ ] **Step 3: Implement `chain_inputs`,** with this comment on the function:
`# shortcut: the archive's TTL is 410 days, so a genesis from August 2026 expires in October 2027; anchor evidence chains on a signed checkpoint before then.`

- [ ] **Step 4: Require evidence checkpoint heads at any age.** In `_checkpoint_head_issues`, apply the `_is_old_enough_to_anchor` exemption only when `checkpoint.tier != "evidence"`. Every evidence row is still on disk for 410 days, so an absent head always means a deletion.

- [ ] **Step 5: Run the file again.** Expected: all pass, including the existing evidence tests, which assert with `any(...)` or `<=` and so tolerate the extra issue.

- [ ] **Step 6: Commit** `fix(audit): verify evidence chains over live and archived rows`

### Task 2: Both callers use it

**Files:**
- Modify: `services/mcp-query/src/ssdf_mcp_query/verify_audit.py` (`_fetch_evidence_rows`, `main`)
- Modify: `services/mcp-query/scripts/checkpoint_audit.py` (`fetch_evidence_rows_by_chain`, `run`)
- Modify: `docs/audit-evidence-contract-v1.md` ("Hash Chain Integrity", item 3)
- Test: `services/mcp-query/tests/test_checkpoint_audit.py`, `tests/test_verify_audit.py`, `tests/test_audit_ttl_contract.py`

**Interfaces:**
- Consumes: `chain_inputs` from Task 1.
- Produces: `ARCHIVE_WHERE = "tier = 'evidence' OR ts >= {since:DateTime64(3)}"` in `verify_audit.py`. Both archive queries use it, so evidence rows are never cut off at 120 days and the other tiers keep their window.

- [ ] **Step 1: Write the failing tests.**
  - `test_run_checkpoints_an_evidence_chain_whose_genesis_is_archived` (checkpoint job): five writer-hashed rows, the first three only in `evidence_rows`, no previous checkpoint. Assert `result.skipped == []` and one insert with `row_count == 5` and the last row's hash as head.
  - `test_run_continues_from_a_checkpoint_whose_head_is_archived`: the same chain, with a previous valid checkpoint of `row_count=2` on row index 1. Assert the new `row_count == 5`.
  - `test_run_refuses_an_evidence_chain_with_a_missing_archived_row`: drop row index 1. Assert nothing is inserted and the chain is in `skipped`.
  - `test_run_refuses_when_live_and_archived_copies_differ`: assert nothing is inserted and the chain is in `skipped`.
  - `test_a_chain_with_only_archived_rows_is_verified` (`verify_audit.main`, using the monkeypatch pattern of `test_main_notes_attested_anchor_without_reporting_an_issue`): no live rows, archived rows with one missing from the middle. Assert exit code 1 and `missing_predecessor` in the output.
  - `test_archive_query_returns_old_evidence_but_not_old_sovereign` (contract, in `test_audit_ttl_contract.py`): create `ssdf.audit_evidence` from the `CREATE TABLE` statement in `023_audit_evidence.sql`, insert one evidence row and one sovereign row, both 200 days old, and call `checkpoint_audit.fetch_evidence_rows_by_chain(raw, now)`. Assert only the evidence chain comes back. That file is already in the CI contract job.

- [ ] **Step 2: Run them and see them fail.** The first test should fail because the chain is skipped, which is the live bug.

- [ ] **Step 3: Use `ARCHIVE_WHERE` in both fetchers.**

- [ ] **Step 4: Call `chain_inputs` in both loops.** Its issues are added to `verify_tier`'s before the job separates blocking issues from informational ones. In `run`, everything after that point (`compute_next_checkpoint`, `head_unreachable`, `rows_unreachable_from_previous`) uses the returned `rows`. In both files, `all_chains` also includes the evidence chains found in the archive. Bootstrapping keeps refusing evidence chains, unchanged.

- [ ] **Step 5: Run the whole service suite, ruff, and the contract file** against a throwaway ClickHouse 26.9. Expected: all pass.

- [ ] **Step 6: Update the contract document.** Item 3 ends "so evidence chains anchor only directly on a checkpoint head". Replace that clause: evidence chains are verified from genesis over `ssdf.audit` and `ssdf.audit_evidence` together, every evidence checkpoint's head must be present in one of them, and this holds until the archive's 410-day TTL.

- [ ] **Step 7: Commit** `fix(audit): checkpoint evidence chains whose oldest rows are archived`

### Task 3: Report approvals with no principal

**Files:**
- Modify: `services/mcp-query/src/ssdf_mcp_query/verify_audit.py` (new function, `main`, module docstring)
- Test: `services/mcp-query/tests/test_verify_audit.py`

**Interfaces:**
- Produces: `approval_note(row: dict) -> dict | None`, returning `{"type": "unattributed_approval", "row_hash": ...}` when `tier == "evidence"`, `tool == "evidence:approval"` and `principal` is empty or whitespace.

- [ ] **Step 1: Write the failing tests.** One for `approval_note`: an empty principal gives a note; a named principal, an `evidence:proposal` row and a sovereign row give `None`. One for `main`: a clean chain with one such row prints `note unattributed_approval` and still **exits 0**.

- [ ] **Step 2: Run, implement, run again.** `main` prints notes as `  note unattributed_approval: row_hash=<16 chars>…` and leaves them out of `total` and the status text. The checkpoint job does not change.

- [ ] **Step 3: Document the type** in the module docstring's list, marked informational.

- [ ] **Step 4: Commit** `feat(audit): note evidence approvals that name no principal`

### Task 4: Deploy to guest 702 and prove it **[operator]**

Waits for W3a. Guest 702 lags `main` by several files, so this ships with that guest's first `deploy.sh` run instead of as another hand copy.

- [ ] **Step 1: Dry run first.** Run `checkpoint_audit.py --dry-run` with the `ssdf-checkpoint.service` environment. Expected: exit 0, no chain skipped, and nothing inserted.
- [ ] **Step 2: Run the job.** `systemctl start ssdf-checkpoint.service`. Expected: success, and every evidence chain with new rows gets a checkpoint.
- [ ] **Step 3: Run `python -m ssdf_mcp_query.verify_audit`** with the verifier's credentials. Expected: exit 0, and three `unattributed_approval` notes from 2026-12-24. This has never been run successfully against the live fabric, so treat any other finding as real and stop.
- [ ] **Step 4: Check again after the next two daily runs.** `ssdf-checkpoint.service` must succeed both times.
- [ ] **Step 5: Report the empty principals** to the project that owns the writer.

**Rollback:** redeploy the previous revision. Checkpoints signed in between stay valid, because their format and counting did not change.
