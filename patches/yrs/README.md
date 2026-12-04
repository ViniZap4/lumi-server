# Patches to yrs / yffi

`third_party/y-crdt` is a clean checkout of upstream
[y-crdt](https://github.com/y-crdt/y-crdt) (tag `v0.26`). The server links
a build of it with the fixes in this directory applied. Every libyrs build
goes through `scripts/yrs-patched-src.sh`:

- `make libyrs` (local, CI, nightly fuzz),
- the `yrs` stage of the `Dockerfile` (deploy).

The script copies the submodule into `third_party/y-crdt-patched/`
(gitignored, dockerignored, `target/` kept between runs) and runs
`git apply` on each `*.patch` here in name order. The submodule itself is
never modified, so `git status` stays clean and bumping y-crdt is only a
pointer change. A patch that stops applying fails the build with its name.

| Patch | Bug | Lumi doc |
|-------|-----|----------|
| `0001-yrs-stash-pending-deletes-from-the-local-state` | `TransactionMut::apply_delete` stashed a delete range that straddles the local state as `(clock, end - state)` instead of `(state, end - state)`; once the items arrived the wrong clocks were deleted and the doc diverged from Yjs. | CRDT protocol §15.2 |
| `0002-yrs-split-surrogate-pairs-like-yjs` | `split_str` mapped a UTF-16 offset inside a surrogate pair past the pair, so block lengths stopped matching their content (wrong text, empty strings in the encoded state, panics). Now both halves become U+FFFD, like Yjs. | CRDT protocol §15.3 |
| `0003-yffi-state-diff-carries-pending-updates` | `ytransaction_state_diff_v1` dropped pending structs and delete ranges, so compacting the update log into a snapshot while an update waited for its dependencies lost it. Now it merges them, like Yjs' `encodeStateAsUpdate`. | CRDT protocol §15.2 |

Each patch starts with a description; `0001` and `0002` add a yrs unit test.
The regression suite on the Go side is `internal/crdt/pending_test.go`
(Yjs-recorded sequences in `internal/crdt/testdata/yjs-pending.json`): it
fails against an unpatched `libyrs.a`.

## Refreshing after a y-crdt bump

1. Bump the submodule, then run `sh scripts/yrs-patched-src.sh third_party/y-crdt /tmp/ycrdt`.
2. If a patch no longer applies, check whether upstream fixed the bug
   (then delete the patch) or port it: edit the files in a scratch checkout
   of the new tag and regenerate the patch with `git diff`, keeping its
   description header.
3. `make libyrs && go test ./internal/crdt/`.

Upstream status (2026-12-03):
- `0001`: fixed upstream by y-crdt#628, first shipped in yrs 0.28.0.
- `0002`: fixed upstream by y-crdt#715, first shipped in yrs 0.28.1.
- `0003` (yffi `state_diff` drops pending data): reported as y-crdt/y-crdt#794.
- The editor-side surrogate issue (web `pair-safe-edits.ts`): reported as
  yjs/y-codemirror.next#45.

Drop a patch once the release that fixes the bug is vendored. Bumping
`third_party/y-crdt` to 0.28.1 or later retires `0001` and `0002`.
