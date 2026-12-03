# y-codemirror.next: lone surrogate halves (local) and editor/Y.Text drift (remote)

**Versions:** y-codemirror.next 0.3.5, @codemirror/view 6.39.15, yjs 13.6.30.

## 1. Local: CodeMirror's DOM diff can emit lone surrogate halves, ySync forwards them

`findDiff` in @codemirror/view (DOM-change reading) compares UTF-16 units. Replacing 😀 (D83D DE00) with 😁 (D83D DE01) through the OS emoji picker, an IME or autocorrect keeps the common high half and dispatches `{from: i+1, to: i+2, insert: "\uDE01"}`. `YSyncPluginValue.update` passes that to `ytext.delete/insert` verbatim. lib0's `writeVarString` encodes the lone `\uDE01` as U+FFFD, and the delete names only the low half of a pair every peer holds whole. Yjs peers end with `"��"` instead of 😁; the author keeps 😁.

Repro: an EditorView with `ySyncFacet.of(new YSyncConfig(ytext))` + `ySync` over `"a😀b"`; dispatch `{changes: {from: 2, to: 3, insert: "\uDE01"}}`; apply the emitted update to a second Y.Doc: it reads `"a��b"`.

Suggested fix: in `update`, widen each change to surrogate-pair boundaries of the old and new doc (include the retained neighbour half on each cut side) before calling `ytext.delete/insert`.

## 2. Remote: Yjs' repair of a cut pair is invisible to the editor

When a remote update cuts a pair the local Y.Text holds, Yjs splits the item and replaces both halves with U+FFFD (yjs#248) but the `YTextEvent.delta` only describes the remote delete/insert. The editor keeps the other half as a lone surrogate, so `view.state.doc.toString() !== ytext.toString()` from then on (e.g. `"axb\uD83Dc"` vs `"axb�c"`).

Workaround we use: a CodeMirror transaction filter that, for ySync's own transactions, replaces lone surrogates adjacent to each changed range with U+FFFD.
