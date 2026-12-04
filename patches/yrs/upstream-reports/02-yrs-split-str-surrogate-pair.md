# DO-NOT-FILE: yrs split_str inside a UTF-16 surrogate pair

**Status (checked 2026-12-03): already fixed upstream. Do not file.**

- Fixed by y-crdt/y-crdt#715 ("yrs: split surrogate pairs into U+FFFD like Yjs with OffsetKind::Utf16", commit `66d7575`, merged 2026-11-03). The PR closed #714. Later refactored in `e2f172c` (`split_surrogate`).
- `split_str` on `main` (`yrs/src/block.rs:1699-1739`) returns `(Cow<str>, Cow<str>)` and replaces both halves of a cut pair with U+FFFD. `ItemContent::encode_slice` and `ItemContent::splice` both use it. This is the same approach as our patch 0002.
- First release with the fix: v0.28.1. v0.28.0 and earlier still have the bug.
- Our repro test (`remote_delete_inside_surrogate_pair`: a delete set that names only the low half of 😀 in `"a😀b"`, then a round trip through `encode_state_as_update_v1`) passes on `main` @ `1496e1d` (0.28.2). Both docs read `"a\u{FFFD}b"`.
- Related, still open: #778. A malformed update can cut an existing pair (also with `OffsetKind::Bytes`), and text events don't report the U+FFFD repair. That is a different issue: it is about events and validation, not the split itself.

Action on our side: drop `server/patches/yrs/0002-*.patch` once we vendor yrs >= 0.28.1.
