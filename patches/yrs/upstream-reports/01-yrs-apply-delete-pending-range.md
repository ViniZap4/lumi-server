# DO-NOT-FILE: yrs apply_delete stashes a straddling delete range from the wrong clock

**Status (checked 2026-12-03): already fixed upstream. Do not file.**

- Fixed by y-crdt/y-crdt#628 ("fix: delete set can be lost after apply update", commit `648e7fe`, merged 2026-06-12). `TransactionMut::apply_delete` on `main` (`yrs/src/transaction.rs:698`) now stashes `unapplied.insert(ID::new(*client, state), clock_end - state)`, the same change as our patch 0001.
- First release with the fix: v0.28.0. v0.27.1 and v0.26.0 still have the bug (`ID::new(*client, clock)`).
- Our repro test (`pending_delete_straddling_local_state`: delete `[2, 8)` arrives while the replica holds clocks 0..5, then the missing items arrive) passes on `main` @ `1496e1d` (0.28.2): the result is `"abij"`, as in Yjs.
- Related, not the same: #582 (pending delete set from a client the doc has never seen gets dropped). On `main` that case goes through the `else` branch that stashes all ranges as unapplied (`transaction.rs:767-773`).

Action on our side: drop `server/patches/yrs/0001-*.patch` once we vendor yrs >= 0.28.0.
