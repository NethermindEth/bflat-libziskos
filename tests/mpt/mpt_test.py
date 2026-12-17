# Differential test of the tries of src/mpt (platform_zisk.c, mpt.c) against a trie built from scratch, after the
# test of bflat-airbender's src/mpt.c: the witness nodes go in as the SSZ list the input of the guest has, at any
# alignment, freed as soon as it is attached. Usage: mpt_test.py <lib.so> [rounds] [seed]
import ctypes, random, sys
L = ctypes.CDLL(sys.argv[1]); rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 200; seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
L.zkvm_mpt_open.restype = ctypes.c_void_p
L.zkvm_mpt_open_storage.restype = ctypes.c_void_p
L.zkvm_mpt_attach.argtypes = (ctypes.c_void_p, ctypes.c_uint32)
for f in (L.zkvm_mpt_get_raw, L.zkvm_mpt_set_raw, L.zkvm_mpt_root, L.zkvm_mpt_clear): f.argtypes = None
def keccak(b):
    out = ctypes.create_string_buffer(32); L.zisklib_keccak256(b, ctypes.c_size_t(len(b)), out); return out.raw
assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
EMPTY = keccak(b"\x80")
assert EMPTY.hex() == "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
# mpt_keccak hashes what is shorter than two rate blocks with the sponge of platform_zisk.c, and may read up to eight
# bytes past the data: at every length about those of one, two and four blocks, at every offset from a word, with
# arbitrary bytes after the data.
_rnd = random.Random(seed)
for n in list(range(0, 300)) + list(range(400, 420)) + list(range(530, 560)):
    for at in range(8):
        data = _rnd.randbytes(n)
        buf = ctypes.create_string_buffer(_rnd.randbytes(at) + data + _rnd.randbytes(8), at + n + 8)
        out = ctypes.create_string_buffer(32)
        L.mpt_test_keccak(ctypes.byref(buf, at), ctypes.c_uint32(n), out)
        assert out.raw == keccak(data), ("mpt_keccak", n, at)
def enc_len(n, base):
    if n < 56: return bytes([base + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big"); return bytes([base + 55 + len(b)]) + b
def enc_str(b): return b if len(b) == 1 and b[0] < 0x80 else enc_len(len(b), 0x80) + b
def enc_list(items): p = b"".join(items); return enc_len(len(p), 0xc0) + p
def hp(nibs, leaf):
    f = 2 if leaf else 0
    if len(nibs) % 2: nibs = [f + 1] + list(nibs)
    else: nibs = [f, 0] + list(nibs)
    return bytes(nibs[i] << 4 | nibs[i + 1] for i in range(0, len(nibs), 2))
def nibs_of(k): return [x for b in k for x in (b >> 4, b & 15)]
def build(items, depth, nodes, root=False):
    """items: sorted list of (nibbles, value). Returns the encoding of the node, b'' for none."""
    if not items: return b""
    if len(items) == 1:
        e = enc_list([enc_str(hp(items[0][0][depth:], True)), enc_str(items[0][1])])
    else:
        cp = 0; a, z = items[0][0], items[-1][0]
        while a[depth + cp] == z[depth + cp]: cp += 1
        if cp:
            e = enc_list([enc_str(hp(a[depth:depth + cp], False)), ref(build(items, depth + cp, nodes))])
        else:
            groups = [[] for _ in range(16)]
            for it in items: groups[it[0][depth]].append(it)
            e = enc_list([ref(build(g, depth + 1, nodes)) for g in groups] + [b"\x80"])
    if len(e) >= 32 or root: nodes[keccak(e)] = e
    return e
def ref(e): return b"\x80" if not e else e if len(e) < 32 else b"\xa0" + keccak(e)
def root_of(state, nodes):
    items = sorted((nibs_of(k), v) for k, v in state.items())
    e = build(items, 0, nodes, True)
    return keccak(e) if e else EMPTY
rnd = random.Random(seed)
def ssz_list(items):
    offsets = []; at = 4 * len(items)
    for e in items: offsets.append(at.to_bytes(4, "little")); at += len(e)
    return b"".join(offsets) + b"".join(items)
C = ctypes.CDLL(None)
C.malloc.restype = ctypes.c_void_p; C.malloc.argtypes = (ctypes.c_size_t,); C.free.argtypes = (ctypes.c_void_p,)
def attach(items, raw=None, fresh=True):
    """Keys the nodes, an SSZ list of them at a random offset in memory of their own, scrambled and freed once the call
    returns: the tries copy the nodes, and the address sanitizer catches a read of the list after the call, or past its
    end. fresh detaches the nodes attached before, which the guest, attaching once, never does."""
    if fresh: L.mpt_test_detach()
    data = ssz_list(items) if raw is None else raw
    size = rnd.randrange(16) + len(data)
    at = C.malloc(max(size, 1))
    ctypes.memmove(at + size - len(data), data, len(data))
    keyed = L.zkvm_mpt_attach(at + size - len(data), len(data))
    ctypes.memmove(at, rnd.randbytes(size), size)
    C.free(at)
    return keyed
def rkey(pool):
    m = rnd.random()
    if pool and m < 0.5:
        base = bytearray(rnd.choice(pool)); n = rnd.choice([1, 1, 2, 3, 8, 20, 31, 32])
        for i in range(32 - n, 32): base[i] = rnd.randrange(256)
        if rnd.random() < 0.3: base[31] = (base[31] & 0xf0) | rnd.randrange(16)
        return bytes(base)
    return bytes(rnd.randrange(256) for _ in range(32))
def rval():
    m = rnd.random()
    if m < 0.25: return bytes([rnd.randrange(1, 128)])
    if m < 0.5: return bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 6)))
    if m < 0.95: return bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 110)))
    return bytes(rnd.randrange(256) for _ in range(rnd.randrange(110, 400)))
def get(t, k):
    p = ctypes.c_void_p(); n = ctypes.c_uint32()
    e = L.zkvm_mpt_get_raw(ctypes.c_void_p(t), k, ctypes.byref(p), ctypes.byref(n))
    if e == 1: return None
    assert e == 0, ("get error", e)
    return ctypes.string_at(p.value, n.value)
def check(t, state, extra, what):
    out = ctypes.create_string_buffer(32)
    e = L.zkvm_mpt_root(ctypes.c_void_p(t), out); assert e == 0, (what, "root error", e)
    want = root_of(state, {})
    assert out.raw == want, (what, "root", out.raw.hex(), want.hex(), len(state))
    for k in list(state)[:60] + extra:
        assert get(t, k) == state.get(k), (what, "get", k.hex())
def items_of(e):
    # The number of items of the list e encodes.
    n = e[0] - 0xf7 if e[0] > 0xf7 else 0; at = 1 + n; count = 0
    while at < len(e):
        p = e[at]
        if p < 0x80: at += 1
        elif p <= 0xb7: at += 1 + p - 0x80
        elif p <= 0xbf: m = p - 0xb7; at += 1 + m + int.from_bytes(e[at + 1:at + 1 + m], "big")
        elif p <= 0xf7: at += 1 + p - 0xc0
        else: m = p - 0xf7; at += 1 + m + int.from_bytes(e[at + 1:at + 1 + m], "big")
        count += 1
    return count
ops = 0; full = 0; plain = 0
def round(keys, batches, writes):
    global ops, full, plain
    state = {}; pool = []
    for _ in range(keys):
        k = rkey(pool); pool.append(k); state[k] = rval()
    nodes = {}; root = root_of(state, nodes)
    items = list(nodes.values()); rnd.shuffle(items)
    full += sum(len(e) == 532 for e in items)
    plain += sum(136 <= len(e) < 532 and items_of(e) == 17 for e in items)
    # An empty list keys nothing: the empty trie needs no node.
    assert attach(items) == (1 if items else 0)
    t = L.zkvm_mpt_open(root)
    check(t, state, [rkey(pool) for _ in range(20)], "open")
    for batch in range(batches):
        for _ in range(rnd.choice(writes)):
            m = rnd.random(); ops += 1
            if m < 0.30 and state:
                k = rnd.choice(list(state)); v = rval(); state[k] = v
                assert L.zkvm_mpt_set_raw(ctypes.c_void_p(t), k, v, len(v)) == 0
            elif m < 0.35 and state:
                # The value the key has already: the trie must stay as it is, digests and all.
                k = rnd.choice(list(state)); v = state[k]
                assert L.zkvm_mpt_set_raw(ctypes.c_void_p(t), k, v, len(v)) == 0
            elif m < 0.65 and state:
                k = rnd.choice(list(state)); del state[k]
                assert L.zkvm_mpt_set_raw(ctypes.c_void_p(t), k, b"", 0) == 0
            elif m < 0.72:
                k = rkey(pool)
                if k in state: del state[k]
                assert L.zkvm_mpt_set_raw(ctypes.c_void_p(t), k, b"", 0) == 0
            else:
                k = rkey(pool); pool.append(k); v = rval(); state[k] = v
                assert L.zkvm_mpt_set_raw(ctypes.c_void_p(t), k, v, len(v)) == 0
            if rnd.random() < 0.05: check(t, state, [], "mid")
        check(t, state, [rkey(pool) for _ in range(20)], "batch")
    if rnd.random() < 0.2:
        for k in list(state):
            assert L.zkvm_mpt_set_raw(ctypes.c_void_p(t), k, b"", 0) == 0
        state = {}; check(t, state, [], "emptied")
for r in range(rounds):
    round(rnd.choice([0, 1, 2, 3, 5, 17, 40, 200, 600]), rnd.choice([1, 2, 4]), [1, 3, 10, 60, 300])
# Wide tries, whose branches near the root are full ones and those below them of a rate block or more: a write
# changes one of their children, in any of the rate blocks of the encoding, and the digest resumes from the sponge
# state kept after the block before.
for r in range(max(2, rounds // 40)):
    round(3000, 3, [1, 2, 5, 40])
assert full > 0, "no full branch in the witnesses: the kept sponge states went untested"
assert plain > 0, "no branch of a rate block or more but full in the witnesses: their kept states went untested"

# The SSZ list: what is not a list of byte lists keys nothing and leaves the tries as they were.
state = {rkey([]): rval() for _ in range(50)}
nodes = {}; root = root_of(state, nodes); items = list(nodes.values())
assert attach(items) == 1
t = L.zkvm_mpt_open(root)
good = ssz_list(items)
def with_offset(i, value): return good[:4 * i] + value.to_bytes(4, "little") + good[4 * i + 4:]
first = 4 * len(items)
for raw in (b"", b"\x04\x00\x00", bytes(4), with_offset(0, first + 1), with_offset(0, len(good) + 4),
            with_offset(1, int.from_bytes(good[0:4], "little") - 1), with_offset(len(items) - 1, len(good) + 1)):
    assert attach(None, raw) == 0, raw[:12].hex()
# A node of more than 1024 bytes would not decode as the List[ByteList[1024]] of the input either, while one of 1024 does.
assert attach(items + [bytes(1025)]) == 0
assert attach([bytes(1024)] + items) == 1
t = L.zkvm_mpt_open(root)
check(t, state, [], "after the lists that are not")
# A second list attaches nothing: the nodes a trie has built keep their index into the first.
assert attach(items, fresh=False) == 0
check(t, state, [], "after a second list")
# Empty nodes, and nodes past the end of what the offsets give, are what the list says: a node is checked once reached.
assert attach([b"", b"\x80"] + items + [b""]) == 1
t = L.zkvm_mpt_open(root)
check(t, state, [], "with empty nodes")

# The account calls: fields in, the encoding and the fields out.
t = L.zkvm_mpt_open(EMPTY); accounts = {}
for i in range(400):
    addr = bytes(rnd.randrange(256) for _ in range(20))
    nonce = rnd.choice([0, 1, 0x7f, 0x80, rnd.randrange(1 << 64), rnd.randrange(1 << 20)])
    bal = rnd.choice([0, 1, 0x7f, 0x80, rnd.randrange(1 << 256), rnd.randrange(1 << 70), (1 << 256) - 1])
    sr = rnd.choice([EMPTY, bytes(rnd.randrange(256) for _ in range(32))]); ch = rnd.choice([keccak(b""), bytes(rnd.randrange(256) for _ in range(32))])
    n2 = (ctypes.c_uint32 * 2)(nonce & 0xffffffff, nonce >> 32); b8 = (ctypes.c_uint32 * 8)(*[(bal >> (32 * j)) & 0xffffffff for j in range(8)])
    assert L.zkvm_mpt_set_account_fields(ctypes.c_void_p(t), addr, n2, b8, sr, ch) == 0
    def num(x): return enc_str(x.to_bytes((x.bit_length() + 7) // 8, "big")) if x else b"\x80"
    accounts[addr] = (nonce, bal, sr, ch, enc_list([num(nonce), num(bal), enc_str(sr), enc_str(ch)]))
state = {keccak(a): v[4] for a, v in accounts.items()}
out = ctypes.create_string_buffer(32); assert L.zkvm_mpt_root(ctypes.c_void_p(t), out) == 0 and out.raw == root_of(state, {})
for addr, (nonce, bal, sr, ch, enc) in accounts.items():
    f = (ctypes.c_uint32 * 27)(); p = ctypes.c_void_p(); n = ctypes.c_uint32()
    assert L.zkvm_mpt_get_account_fields(ctypes.c_void_p(t), addr, f, ctypes.byref(p), ctypes.byref(n)) == 0
    assert ctypes.string_at(p.value, n.value) == enc
    assert f[0] | f[1] << 32 == nonce and sum(f[2 + j] << (32 * j) for j in range(8)) == bal
    assert bytes(f)[40:72] == sr and bytes(f)[72:104] == ch and f[26] == (sr == EMPTY) | (ch == keccak(b"")) << 1
    st = ctypes.c_int(); s2 = L.zkvm_mpt_open_storage(ctypes.c_void_p(t), addr, ctypes.byref(st)); assert st.value == 0
    assert L.zkvm_mpt_root(ctypes.c_void_p(s2), out) == 0 and out.raw == sr
f = (ctypes.c_uint32 * 27)(); p = ctypes.c_void_p(); n = ctypes.c_uint32()
assert L.zkvm_mpt_get_account_fields(ctypes.c_void_p(t), bytes(20), f, ctypes.byref(p), ctypes.byref(n)) == 1
# A deletion from a two-child branch needs the other leaf to fold its path.
keys = [bytes([n]) + bytes(31) for n in (0x10, 0x20)]
nodes = {}
root = root_of({k: k for k in keys}, nodes)
assert attach([node for node in nodes.values() if not node.endswith(keys[1])]) == 1
t = ctypes.c_void_p(L.zkvm_mpt_open(root))
assert get(t.value, keys[0]) == keys[0]
assert L.zkvm_mpt_set_raw(t, keys[0], b"", 0) == -1
assert L.zkvm_mpt_root(t, out) == 0 and out.raw == root
assert get(t.value, keys[0]) == keys[0]

addr = bytes(20)
t = ctypes.c_void_p(L.zkvm_mpt_open(EMPTY))
hashes = [enc_str(EMPTY), enc_str(keccak(b""))]
for fields in ([b"\x81\x01", b"\x80"], [b"\x80", b"\x81\x7f"], [b"\x80"] * 3):
    account = enc_list(fields + hashes)
    assert L.zkvm_mpt_set_account(t, addr, account, len(account)) == 0
    assert L.zkvm_mpt_get_account_fields(t, addr, f, ctypes.byref(p), ctypes.byref(n)) == 2
    status = ctypes.c_int()
    assert not L.zkvm_mpt_open_storage(t, addr, ctypes.byref(status)) and status.value == 2

slot = (ctypes.c_uint32 * 8)(1)
slot_key = keccak((1).to_bytes(32, "big"))
value = (ctypes.c_uint32 * 8)()
for number in (1, 127, 128, (1 << 256) - 1, 0):
    words = (ctypes.c_uint32 * 8)(*[(number >> (32 * j)) & 0xffffffff for j in range(8)])
    assert L.zkvm_mpt_set_slot(t, slot, words) == 0
    assert L.zkvm_mpt_get_slot(t, slot, value) == 0 and list(value) == list(words)
    assert get(t.value, slot_key) == (enc_str(number.to_bytes((number.bit_length() + 7) // 8, "big")) if number else None)
assert L.zkvm_mpt_set_raw(t, slot_key, b"\x81\x7f", 2) == 0
assert L.zkvm_mpt_get_slot(t, slot, value) == -2
# A node that is no branch, whose slot prefixes a branch's check follows to its last byte: the check reads the slot
# 33 bytes on, past the node, where the copies leave room.
node = bytearray(69); node[0:2] = b"\xf8\x43"; node[2] = node[35] = node[68] = 0xa0
assert attach([bytes(node)]) == 1
t = ctypes.c_void_p(L.zkvm_mpt_open(keccak(bytes(node))))
assert L.zkvm_mpt_get_raw(t, bytes(32), ctypes.byref(p), ctypes.byref(n)) == -2
print("ok: rounds", rounds, "ops", ops, "full branches", full, "other branches of a rate block or more", plain)
