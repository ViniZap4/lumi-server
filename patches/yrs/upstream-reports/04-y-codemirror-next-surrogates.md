**Target:** yjs/y-codemirror.next
**Title:** ySync forwards lone surrogate halves to Y.Text (peers get U+FFFD), and remote pair repairs leave the editor out of sync

---

**Versions:** reproduced on:
- y-codemirror.next 0.3.6 (npm latest, `yjs-v13` @ `51ffef1`) with yjs 13.6.33 and @codemirror/view 6.44.2;
- `main` @ `e77d88f` (`@y/codemirror` 0.0.0-4) with @y/y 14.0.0-rc.28 and @codemirror/view 6.43.14.

## 1. Local edits: ySync forwards changes that cut a surrogate pair

`findDiff` in @codemirror/view, which reads DOM changes, compares UTF-16 units. Say the OS emoji picker, an IME or autocorrect replaces 😀 (`D83D DE00`) with 😁 (`D83D DE01`). CodeMirror keeps the shared high half and dispatches `{from: i+1, to: i+2, insert: "\uDE01"}`.

`YSyncPluginValue.update` passes that change on as is: `ytext.delete/insert` on 0.3.x, `applyDelta` on `main`. The delete names only the low half of a pair that every peer holds whole, and lib0's `writeVarString` encodes the lone `\uDE01` as U+FFFD.

Repro (jsdom): an `EditorView` with `ySyncFacet.of(new YSyncConfig(ytext))` + `ySync` over `"a😀b"`, with updates forwarded to a second doc. Then either:
- (a) `view.dispatch({changes: {from: 2, to: 3, insert: "\uDE01"}})`, or
- (b) change the text node to `"a😁b"` and call `view.observer.flush()`, the real DOM path through `findDiff`.

Same result on both versions and both paths:

| | content |
|---|---|
| editor | `"a😁b"` (😁) |
| local Y.Text | `"a�\uDE01b"` |
| remote peer | `"a��b"` |

Three different texts. Even the local Y.Text no longer matches its peers.

Suggested fix: in `update`, widen each change to surrogate-pair boundaries in both the old and the new doc before applying it to the Y.Text. That means including the retained neighbour half on each side of a cut.

## 2. Remote edits: Yjs' repair of a cut pair is invisible to the editor

A remote update can cut a pair that the local Y.Text holds. Yjs then splits the item and replaces both halves with U+FFFD (yjs#248). The observed delta only describes the remote delete or insert, so the editor keeps the other half as a lone surrogate.

Repro: same setup over `"ab😀c"`. The remote peer runs `ytext.delete(2, 1)`, deleting the high half. Afterwards:

| | content |
|---|---|
| editor | `"ab\uDE00c"` |
| local and remote Y.Text | `"ab�c"` |

From then on `view.state.doc.toString() !== ytext.toString()`, and positions after that point can drift.

Workaround we use: a CodeMirror transaction filter that, for ySync's own transactions, replaces lone surrogates next to each changed range with U+FFFD.

Related: y-crdt/y-crdt#778 has the same "repair not in the event delta" problem on the yrs side.
