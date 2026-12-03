# yffi: `ytransaction_state_diff_v1/v2` drop pending structs and pending delete set

**Version:** yffi 0.26.0. **Component:** `yffi/src/lib.rs`, `ytransaction_state_diff_v1` (and `_v2`).

## Summary

`ytransaction_state_diff_v1(txn, NULL, 0, &len)` is the documented way to snapshot a document's full state through the C API. It calls `Store::encode_diff`, which writes the integrated blocks and the delete set but not `store.pending` / `store.pending_ds`. The Rust API's `ReadTxn::encode_state_as_update_v1` does merge them (`merge_pending_v1`), as Yjs' `encodeStateAsUpdate` (and so y-protocols' SyncStep2) does.

A C/FFI user that persists `state_diff_v1` as a snapshot while an update is waiting for its dependencies loses that update: reloading the snapshot has no pending data, and when the dependency arrives the waiting structs and deletes are gone. The document diverges from every Yjs peer.

## Repro (C-level)

1. `ytransaction_apply` an update whose structs depend on clocks the doc does not have (e.g. the second insert of a Yjs client without the first). `ytransaction_pending_update` is non-null.
2. `ytransaction_state_diff_v1(txn, NULL, 0, &len)` returns `[0, 0]` (empty update).
3. Load it into a fresh doc: `ytransaction_pending_update` is null; applying the missing first update yields only the first insert's text.

## Proposed fix

Use `txn.encode_state_as_update_v1(&sv)` (and `_v2`) in these functions, or add new exported functions with that behaviour if changing the existing ones is not acceptable.
