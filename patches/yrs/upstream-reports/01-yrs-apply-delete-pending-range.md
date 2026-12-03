# yrs: delete range straddling the local state is stashed from the wrong clock (replica diverges from Yjs)

**Version:** yrs 0.26.0 (also 0.18.2; same line). **Component:** `yrs/src/transaction.rs`, `TransactionMut::apply_delete`.

## Summary

When an update's delete set contains a range `[clock, end)` for a client whose local state `state` satisfies `clock < state < end`, yrs deletes `[clock, state)` immediately and stashes the remainder as pending. It stashes it as

```rust
unapplied.insert(ID::new(*client, clock), clock_end - state);   // [clock, clock + (end - state))
```

instead of `[state, end)`. Yjs does `addToDeleteSet(unappliedDS, client, state, clockEnd - state)` (`readAndApplyDeleteSet`). When the missing items arrive, yrs re-deletes clocks that are already deleted and never deletes `[state, end)`: the document diverges from every Yjs peer.

## Minimal repro (Rust test)

```rust
#[test]
fn pending_delete_straddling_local_state() {
    let src = Doc::with_client_id(1);
    let txt = src.get_or_insert_text("text");
    let mut encode = |f: &dyn Fn(&mut TransactionMut)| {
        let mut txn = src.transact_mut();
        f(&mut txn);
        txn.encode_update_v1()
    };
    let u1 = encode(&|txn| txt.insert(txn, 0, "abcde"));
    let u2 = encode(&|txn| txt.insert(txn, 5, "fghij"));
    let u3 = encode(&|txn| txt.remove_range(txn, 2, 6));   // deletes clocks [2, 8)

    let dst = Doc::with_client_id(2);
    let dtxt = dst.get_or_insert_text("text");
    for u in [&u1, &u3, &u2] {                              // the delete arrives before clocks 5..10
        dst.transact_mut().apply_update(Update::decode_v1(u).unwrap()).unwrap();
    }
    assert_eq!(dtxt.get_string(&dst.transact()), "abij");  // yrs 0.26.0: "abfghij"
}
```

Yjs 13.6.30 with the same three updates in the same order yields `"abij"`.

## Fix

```diff
                     if clock < state {
                         if state < clock_end {
-                            unapplied.insert(ID::new(*client, clock), clock_end - state);
+                            unapplied.insert(ID::new(*client, state), clock_end - state);
                         }
```

With the fix the test above and the full `cargo test -p yrs --lib` suite pass. We found it while replaying Yjs-recorded out-of-order update sequences (three-peer random histories with shuffled delivery) against yrs: most of them diverged before the fix, none after.
