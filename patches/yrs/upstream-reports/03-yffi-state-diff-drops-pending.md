**Target:** y-crdt/y-crdt
**Title:** yffi: `ytransaction_state_diff_v1/v2` drop pending structs and the pending delete set, so a "snapshot" loses waiting updates

---

**Version:** reproduced on `main` @ `1496e1d` (yrs/yffi 0.28.2). The same code has been there since at least 0.26.

**Component:** `yffi/src/lib.rs`, `ytransaction_state_diff_v1` (line ~1055) and `ytransaction_state_diff_v2` (line ~1099).

## Summary

The doc comment on `ytransaction_state_diff_v1` says that with a null `sv`, "the generated diff will be a snapshot containing entire state of the document". Both functions call `txn.encode_diff(&sv, &mut encoder)`, which writes the integrated blocks and the delete set but not `store.pending` or `store.pending_ds`.

Other APIs do include pending data:
- the Rust API's `ReadTxn::encode_state_as_update_v1/_v2` (through `merge_pending_v1/_v2`);
- ywasm's `encodeStateAsUpdate`;
- Yjs' `encodeStateAsUpdate`, and so y-protocols' SyncStep2.

The C API has no function that includes pending data.

Suppose a C user persists the result as a snapshot while an update waits for its dependencies. That update is lost. The reloaded doc has nothing pending, and when the dependency arrives the waiting structs and deletes are gone. The document then diverges from every Yjs peer.

## Repro

This is a unit test appended to `yffi/src/lib.rs`, run with `cargo test -p yffi --lib`:

```rust
#[cfg(test)]
mod repro_pending {
    use super::*;
    use yrs::{Doc as YDoc, Text, Transact};

    #[test]
    fn state_diff_v1_drops_pending() {
        let src = YDoc::with_client_id(1);
        let t = src.get_or_insert_text("text");
        let u1 = { let mut x = src.transact_mut(); t.insert(&mut x, 0, "abc"); x.encode_update_v1() };
        let u2 = { let mut x = src.transact_mut(); t.insert(&mut x, 3, "def"); x.encode_update_v1() };
        unsafe {
            let name = std::ffi::CString::new("text").unwrap();
            let doc = ydoc_new();
            ytext(doc, name.as_ptr());
            let txn = ydoc_write_transaction(doc, 0, null());
            ytransaction_apply(txn, u2.as_ptr() as *const c_char, u2.len() as u32); // waits for u1
            assert!(!ytransaction_pending_update(txn).is_null());
            let mut len = 0u32;
            let snap = ytransaction_state_diff_v1(txn, null(), 0, &mut len);
            let snapshot = std::slice::from_raw_parts(snap as *const u8, len as usize).to_vec();
            ytransaction_commit(txn);
            // snapshot == [0, 0]; encode_state_as_update_v1 on the same doc is 12 bytes

            let doc2 = ydoc_new();
            let txt2 = ytext(doc2, name.as_ptr());
            let txn2 = ydoc_write_transaction(doc2, 0, null());
            ytransaction_apply(txn2, snapshot.as_ptr() as *const c_char, snapshot.len() as u32);
            assert!(ytransaction_pending_update(txn2).is_null()); // the pending update is gone
            ytransaction_apply(txn2, u1.as_ptr() as *const c_char, u1.len() as u32);
            let got = std::ffi::CStr::from_ptr(ytext_string(txt2, txn2)).to_str().unwrap().to_owned();
            assert_eq!(got, "abcdef"); // fails: "abc"
        }
    }
}
```

Output on `main`: `state_diff_v1 = [0, 0]`, `encode_state_as_update_v1 len = 12`, and the reloaded doc reads `"abc"` instead of `"abcdef"`. `encode_diff` never reads `store.pending_ds`, so a pending delete set (a delete-only update for items the doc doesn't have yet) is dropped the same way.

## Proposed fix

Make `ytransaction_state_diff_v1/_v2` call `txn.encode_state_as_update_v1/_v2(&sv)`, which merges pending data, as ywasm does. If the existing behaviour has to stay, add `ytransaction_state_as_update_v1/_v2` with the merging behaviour and correct the "snapshot containing entire state" wording on the current functions.

We have run the first option in production on 0.26 (a three-line change) with no regressions in `cargo test`.

Related:
- #720: `merge_pending_v1` can panic on a pending update that does not re-encode. With this fix the FFI would reach that path too, so the `unwrap()` there matters for C users as well.
- #686: added FFI tests for `ytransaction_pending_update` / `ytransaction_pending_ds`.
