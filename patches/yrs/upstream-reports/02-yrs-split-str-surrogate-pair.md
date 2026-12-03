# yrs: splitting a string block inside a UTF-16 surrogate pair corrupts the block (wrong text, empty strings, panics)

**Version:** yrs 0.26.0 (also 0.18.2). **Component:** `yrs/src/block.rs`, `split_str` (used by `ItemContent::splice` and `ItemContent::encode_slice`).

## Summary

Yjs indexes text in UTF-16 code units, so a Yjs peer can produce updates that cut between the two halves of a surrogate pair: a delete set covering one half, an item whose origin or right origin lies between the halves, or a struct that a receiver partly holds and has to trim mid-pair. Yjs handles this by splitting its item and replacing *both* halves with U+FFFD (`ContentString.splice`, yjs#248), so each side keeps the UTF-16 length it was cut at.

yrs's `split_str` maps a UTF-16 offset that falls inside a pair to the byte offset *after* the pair:

```rust
for c in str.chars() {
    if i >= offset { break; }
    off += c.len_utf8() as u32;
    i += c.len_utf16() as u32;    // offset = i + 1 lands past the pair
}
```

The left block then holds one UTF-16 unit more than its `len`, the right block one unit less. Depending on what follows: the text is wrong, unrelated characters disappear, `encode_state_as_update` writes an empty string for a block, or a later edit panics (`TransactionMut::commit` in 0.18).

## Minimal repro (Rust test)

```rust
#[test]
fn remote_delete_inside_surrogate_pair() {
    let options = Options { offset_kind: OffsetKind::Utf16, ..Options::with_client_id(ClientID::new(7)) };
    let doc = Doc::with_options(options);
    let txt = doc.get_or_insert_text("text");
    txt.insert(&mut doc.transact_mut(), 0, "a😀b");
    // What a Yjs peer sends for ytext.delete(2, 1): a delete set naming only the low half.
    let mut ds = IdSet::new();
    ds.insert(ID::new(ClientID::new(7), 2), 1);
    let mut update = Update::new();
    update.delete_set = ds;
    doc.transact_mut().apply_update(update).unwrap();
    assert_eq!(txt.get_string(&doc.transact()), "a\u{FFFD}b");   // yrs 0.26.0: "a😀" ("b" is lost)
}
```

Yjs repro of the update bytes: `base = new Y.Doc(); base.clientID = 7; base.getText('t').insert(0, 'a😀b')`; on a copy `t.delete(2, 1)`; a receiving Yjs doc reads `"a�b"` in either delivery order.

## Proposed fix

Make `split_str` return `(Cow<str>, Cow<str>)` and, when the UTF-16 offset falls inside a pair, return `left = str[..char_start] + "\u{FFFD}"` and `right = "\u{FFFD}" + str[char_end..]` (the behaviour the commented-out TODO in `ItemContent::splice` describes). `splice` and `encode_slice` take the `Cow`s. Each side then keeps its UTF-16 length, and yrs converges with Yjs. Patch with tests attached (`0002-yrs-split-surrogate-pairs-like-yjs.patch`); `cargo test -p yrs --lib` passes (327 tests).
