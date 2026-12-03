// Regenerate (from server/):
//   NODE_PATH=../web-client/node_modules node internal/crdt/testdata/gen-yjs-pending.cjs > internal/crdt/testdata/yjs-pending.json
//
// Update sequences recorded from Yjs, with the text a receiving Yjs peer
// ends with after applying them in order (CRDT protocol §15.2, §15.3).
// pending_test.go replays each sequence into a yrs doc and requires the
// same text, and a state that round-trips. Three families:
//
//   pending-*    updates that arrive before what they depend on (a delete
//                range straddling the local state, structs stashed while
//                another update integrates fully).
//   surrogate-*  a Yjs peer cuts inside a UTF-16 surrogate pair the
//                replica holds whole; Yjs turns both halves into U+FFFD.
//   random-*     three Yjs peers editing text with emoji, every update
//                delivered to the receiver in a shuffled order.
const Y = require('yjs')
const hex = (u) => Buffer.from(u).toString('hex')
const cases = []

function expect(sequence) {
  const d = new Y.Doc()
  for (const u of sequence) Y.applyUpdate(d, u)
  return d.getText('content').toString()
}
function add(name, sequence) {
  cases.push({ name, sequence: sequence.map(hex), text: expect(sequence) })
}
function doc(client) { const d = new Y.Doc(); d.clientID = client; return d }
function delta(d, f) {
  const sv = Y.encodeStateVector(d)
  f(d.getText('content'))
  return Y.encodeStateAsUpdate(d, sv)
}

// ---- pending ----------------------------------------------------------------
{
  // A delete range [2, 8) reaches a replica that holds clocks 0..4 only:
  // 2..4 apply now, [5, 8) waits for its items. yrs stashed [2, 5).
  const a = doc(11)
  const first = delta(a, t => t.insert(0, 'abcde'))
  const second = delta(a, t => t.insert(5, 'fghij'))
  const del = delta(a, t => t.delete(2, 6))
  add('pending-delete-straddle', [first, del, second])
  add('pending-delete-straddle-in-order', [first, second, del])
}
{
  // Structs that wait for a missing origin survive an unrelated update that
  // integrates fully in between.
  const a = doc(21), b = doc(22)
  const a1 = delta(a, t => t.insert(0, 'hello'))
  const a2 = delta(a, t => t.insert(5, ' world'))
  const b1 = delta(b, t => t.insert(0, 'B'))
  add('pending-structs-survive', [a2, b1, a1])
  // The same with a delete range pending as well.
  const a3 = delta(a, t => t.delete(0, 7))
  add('pending-structs-and-delete', [a2, a3, b1, a1])
}
{
  // The struct waits on another client (origin), not on its own clock.
  const a = doc(31), b = doc(32)
  const a1 = delta(a, t => t.insert(0, 'abc'))
  Y.applyUpdate(b, a1)
  const b1 = delta(b, t => t.insert(2, 'XY'))
  const b2 = delta(b, t => t.delete(1, 3))
  add('pending-origin-other-client', [b1, b2, a1])
}
// Regression replays recorded by the Apple item-index fuzz (2026-12-03),
// from apple-client Tests/LumiKitTests/Fixtures/gen-relative-positions.cjs.
const APPLE = {
  'pending-fuzz-seed27': [
    '0401d0ddaed10f00040107636f6e74656e74016112c7b8a1aa0e00010107636f6e74656e740181c7b8a1aa0e0006c1c7b8a1aa0e00c7b8a1aa0e010281c7b8a1aa0e060181c7b8a1aa0e0901c1c7b8a1aa0e09c7b8a1aa0e0a01c4c7b8a1aa0e0bc7b8a1aa0e0a016cc1c7b8a1aa0e0cc7b8a1aa0e0a02c1c7b8a1aa0e0ec7b8a1aa0e0a02c1c7b8a1aa0e06c7b8a1aa0e0902c186f08df50c01c7b8a1aa0e070281d0ddaed10f0002c1d0ddaed10f00c7b8a1aa0e150184c7b8a1aa0e16016f84c7b8a1aa0e18016c81c7b8a1aa0e1902c4c7b8a1aa0e18c7b8a1aa0e190120c4c7b8a1aa0e18c7b8a1aa0e1c01200b9ddcceea0d00c486f08df50c08c7b8a1aa0e0702c3a7c19ddcceea0d00c7b8a1aa0e0702c4c7b8a1aa0e09c7b8a1aa0e0b0365cc81c486f08df50c0186f08df50c0205c3a7c3a36fc49ddcceea0d02c7b8a1aa0e070161c4c7b8a1aa0e0ec7b8a1aa0e0f04c3a7c3a3c49ddcceea0d0ac7b8a1aa0e0f056ff09f9880c49ddcceea0d0a9ddcceea0d0b04f09f9880c486f08df50c099ddcceea0d080120c49ddcceea0d0a9ddcceea0d0e04f09f9880c486f08df50c1986f08df50c1b056f6cc3a1200e86f08df50c00c1c7b8a1aa0e00c7b8a1aa0e0102c486f08df50c01c7b8a1aa0e070178c186f08df50c02c7b8a1aa0e0706c19ddcceea0d02c7b8a1aa0e0701c186f08df50c0186f08df50c0201c486f08df50c0a86f08df50c02016cc486f08df50c0b86f08df50c0202c3a1c186f08df50c0c86f08df50c0201c186f08df50c0186f08df50c0a02c186f08df50c0c86f08df50c0d07c186f08df50c0186f08df50c0e02c186f08df50c0b86f08df50c0c01c486f08df50c0186f08df50c170161c486f08df50c1986f08df50c0c0365cc8104d0ddaed10f0100019ddcceea0d020008090a86f08df50c01001bc7b8a1aa0e01001c',
    '0001c7b8a1aa0e011e03',
    '0101c7b8a1aa0e1ec4c7b8a1aa0e18c7b8a1aa0e1d010a00',
    '0101c7b8a1aa0e1fc4c7b8a1aa0e1ec7b8a1aa0e1d04f09f988000'
  ],
  'pending-fuzz-seed23-retry': [
    '0306aee0ac8a0600010107636f6e74656e740284aee0ac8a0601050af09f988081aee0ac8a060402c181eee65e0181eee65e0202c4aee0ac8a060881eee65e02010a4481eee65e000120078b97cccc0200010107636f6e74656e740381aee0ac8a060102c181eee65e0581eee65e0101c18b97cccc020581eee65e0101c181eee65e0081eee65e0401c48b97cccc02058b97cccc02060123c18b97cccc02088b97cccc0206010881eee65e00010107636f6e74656e74018181eee65e00018181eee65e01018181eee65e0201c181eee65e0081eee65e0102c481eee65e0281eee65e0304f09f9880c48b97cccc02058b97cccc020804f09f988084aee0ac8a060604232323230381eee65e01000aaee0ac8a0601000b8b97cccc020200080901',
    '000281eee65e010001aee0ac8a06010901',
    '0101aee0ac8a060b84aee0ac8a060602232300',
    '0001aee0ac8a06010a03',
    '0101aee0ac8a060d84aee0ac8a060c0d78f09f91a9e2808df09f92bb7900',
    '01018b97cccc020a84aee0ac8a060304f09f988000',
    '00018b97cccc02010a02',
    '00018b97cccc02010801',
    '01018b97cccc020c848b97cccc020b010a00'
  ],
  'pending-fuzz-seed23-structs': [
    '03018bcdd2dd0d00040107636f6e74656e7406c3a7c3a36f0a01ad8f89be0c00010107636f6e74656e740202fbc19d910100040107636f6e74656e7403232320848bcdd2dd0d030365cc8102ad8f89be0c010002fbc19d9101010003',
    '01018bcdd2dd0d04c48bcdd2dd0d008bcdd2dd0d010365cc8100',
    '0101ad8f89be0c07c4ad8f89be0c04ad8f89be0c050365cc8100',
    '0101ad8f89be0c0284ad8f89be0c01010a00',
    '0001ad8f89be0c010203',
    '0101ad8f89be0c0384ad8f89be0c0204f09f988000',
    '00018bcdd2dd0d010103',
    '0101ad8f89be0c0584ad8f89be0c0404f09f988000'
  ]
}
for (const [name, seq] of Object.entries(APPLE)) add(name, seq.map(h => Buffer.from(h, 'hex')))

// ---- surrogate pairs ----------------------------------------------------------
{
  const BASE = 'a\u{1F600}b\u{1F469}\u{200D}\u{1F4BB}c\u{1F1E7}\u{1F1F7}d'
  const base = doc(7)
  base.getText('content').insert(0, BASE)
  const baseUpdate = Y.encodeStateAsUpdate(base)
  const cut = (name, edit) => {
    const d = doc(9)
    Y.applyUpdate(d, baseUpdate)
    const u = delta(d, edit)
    add('surrogate-' + name, [baseUpdate, u])
    add('surrogate-' + name + '-reversed', [u, baseUpdate])
  }
  cut('delete-low-half', t => t.delete(2, 1))
  cut('delete-high-half', t => t.delete(1, 1))
  cut('delete-low-half-and-next', t => t.delete(2, 2))
  cut('insert-between-halves', t => t.insert(2, 'X'))
  // CodeMirror's findDiff keeps the shared high half: 😀 → 😁 arrives as
  // "replace the low half".
  cut('replace-low-half', t => { t.delete(2, 1); t.insert(2, '\uDE01') })
  cut('delete-inside-zwj', t => t.delete(5, 1))
  cut('delete-inside-flag', t => t.delete(11, 2))
  cut('delete-whole-pair', t => t.delete(1, 2))
  cut('insert-after-pair', t => t.insert(3, '\u{1F600}'))
  // A pair the replica already split: a later edit inside the U+FFFD halves.
  {
    const d = doc(9)
    Y.applyUpdate(d, baseUpdate)
    const u1 = delta(d, t => t.insert(2, 'X'))
    const e = doc(10)
    Y.applyUpdate(e, baseUpdate); Y.applyUpdate(e, u1)
    const u2 = delta(e, t => t.delete(1, 3))
    add('surrogate-edit-after-split', [baseUpdate, u1, u2])
    add('surrogate-edit-after-split-pending', [u2, baseUpdate, u1])
  }
}

// ---- random out-of-order delivery ---------------------------------------------
let seed = 20261203
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff }
const pieces = ['a', 'bc', 'olá ', '😀', 'é', '\n', 'x😀y', '👩‍💻', 'ção', ' ', '🇧🇷']
for (let k = 0; k < 24; k++) {
  const ds = [0, 1, 2].map(j => doc([3, 1000 + k, 4294967000 + k][j]))
  const log = []
  for (let round = 0; round < 12; round++) {
    for (const d of ds) {
      const u = delta(d, t => {
        const ops = 1 + Math.floor(rnd() * 3)
        for (let o = 0; o < ops; o++) {
          const len = t.length
          if (len > 0 && rnd() < 0.4) {
            const at = Math.floor(rnd() * len)
            t.delete(at, Math.min(len - at, 1 + Math.floor(rnd() * 5)))
          } else {
            t.insert(Math.floor(rnd() * (len + 1)), pieces[Math.floor(rnd() * pieces.length)])
          }
        }
      })
      log.push(u)
    }
    if (rnd() < 0.6) { // partial sync between a random pair
      const a = ds[Math.floor(rnd() * 3)], b = ds[Math.floor(rnd() * 3)]
      if (a !== b) Y.applyUpdate(b, Y.encodeStateAsUpdate(a, Y.encodeStateVector(b)))
    }
  }
  // Shuffle in small windows so most updates arrive before their deps.
  const seq = log.slice()
  for (let i = seq.length - 1; i > 0; i--) {
    const j = Math.max(0, i - 1 - Math.floor(rnd() * 6))
    const tmp = seq[i]; seq[i] = seq[j]; seq[j] = tmp
  }
  const all = Y.mergeUpdates(log)
  const want = expect(log)
  if (expect(seq) !== want) throw new Error('random-' + k + ': Yjs is order-dependent')
  if (expect([all]) !== want) throw new Error('random-' + k + ': merge differs')
  add('random-' + k, seq)
}

process.stdout.write(JSON.stringify({ generator: 'yjs ' + require('yjs/package.json').version, cases }, null, 1) + '\n')
