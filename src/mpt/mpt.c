/*
 * The state and storage tries of the guest's world state, over the witness nodes of its input.
 *
 * A trie starts as the hash of its root. An operation builds each node it first reaches from the witness encoding
 * its hash finds, once: later walks follow pointers. A branch built from an encoding lists only the children an
 * operation reached or changed; the rest stay where they lie in the encoding. A write changes nodes as a Merkle
 * Patricia trie does: a leaf splits into a branch, a branch left with one child folds into it. The root is hashed
 * last, each changed node once: a branch whose children changed but kept their shape is its witness encoding with
 * the new hashes written over the old, and the sponge resumes from the state kept after its last unchanged rate
 * block.
 *
 * Every witness node is checked when an operation first reaches it, as SecuredTrieNodeValidator of Nethermind
 * does after the zkEVM spec's incremental_mpt.py: a malformed node off the block's path does not fail the block.
 *
 * Included by a platform file, which defines before it:
 *   uint64_t mpt_w_count(void), const uint32_t *mpt_w_hash(uint64_t k), const uint8_t *mpt_w_rlp(uint64_t k,
 *   uint32_t *len): the witness nodes, their digests as eight aligned words;
 *   void mpt_keccak(const uint8_t *data, uint32_t len, uint32_t out[8]), which may read up to eight bytes past the
 *   len at data;
 *   void mpt_hash_edited(uint32_t k, int block, const uint8_t *edited, uint32_t len, uint32_t out[8]): the digest
 *   of witness node k edited, as the len bytes at `edited`, its length still, which are valid from rate block
 *   `block` on and equal the node before it, and which it may read up to eight bytes past;
 *   void mpt_copy(uint8_t *to, const uint8_t *from, uint32_t len);
 *   void mpt_keccak_key(const uint32_t *words, uint32_t len, uint32_t out[8]): the keccak of the 20 or 32 bytes
 *   in aligned words;
 *   bytes at any address: mpt_mov(to, from, n) and mpt_mov32(to, from) copy, mpt_ne(a, b, n) and mpt_ne32(a, b)
 *   are zero when they are equal, mpt_zero(to, n) zeroes, n at least one; mpt_load64(p) and mpt_load32le(p) read
 *   little-endian words;
 *   void *malloc(size_t size).
 *
 * The tries of bflat-airbender's src/mpt.c (as of its e53a115), made ZisK's: ZisK reads and writes a word at any
 * address in a step and moves, compares and zeroes bytes in a step or two, so the encodings are read and written
 * where they lie. The checks of the witness encodings, mpt_rlp.c, are bflat-airbender's unchanged. The calls keep
 * the airbender_mpt_ calls' arguments and results, under the zkvm_mpt_ names.
 */

/* Its own, though the platform file has them: read alone, as a code scanner reads it, the file knows its types. */
#include <stddef.h>
#include <stdint.h>

enum
{
    MptOk = 0,
    MptAbsent = 1,
    MptMissing = -1,
    MptInvalid = -2,
    MptTooLong = -3
};

enum
{
    TEmpty = 0,
    THash = 1,
    TEmbed = 2,
    TNode = 3
};

enum
{
    KBranch = 1,
    KExt = 2,
    KLeaf = 3
};

enum
{
    MptKeyNibbles = 64,
    MptBufferBytes = 2048
};

/* The checks and the decoding of the witness encodings, which are untrusted input, and the encoding of numbers. */
#include "mpt_rlp.c"

/* A child: nothing, the 32 bytes of a hash, an embedded encoding with its length above the tag, or a built node.
   Its fields, as those of a node, are words: ZisK reads an aligned word at a tenth of the cost of four bytes, and
   writes one at a tenth of that of four bytes too. */
typedef struct
{
    uintptr_t p;
    uintptr_t t;
} mref;

typedef struct mnode
{
    union
    {
        struct
        {
            uint8_t kind;
            uint8_t dirty;   /* its encoding is not computed */
            uint8_t changed; /* it is not the witness node it was built from */
            uint8_t hashed;  /* its parent refers to it by hash; else by the elen bytes at eraw */
            uint8_t plen, poff;
            uint8_t full; /* src is a full branch of hashes */
            uint8_t pad;
        };
        uint64_t state; /* the bytes above, set at once as MPT_STATE has them */
    };
    uint64_t mask;  /* a branch's children that are in child[]; the others lie in src */
    uint64_t dmask; /* those of them a write changed */
    uint64_t elen;
    uint64_t slen;        /* the length of src */
    const uint8_t *src;   /* the encoding it was built from */
    const uint8_t *eraw;  /* its encoding, where a parent embeds it */
    const uint32_t *hash; /* its digest, where a parent refers to it by hash */
    const uint8_t *pk;    /* the path: nibble i is nibble poff + i of the bytes at pk */
    const uint8_t *val;
    uint64_t vlen;
    uint64_t widx;  /* the witness node it was built from, for its kept states */
    uint64_t hmask; /* a branch built from an encoding: its shape, as below */
    mref child[16]; /* a branch's; an extension has child[0], a leaf none */
} mnode;

/* The state word of a node of that kind: dirty, changed and hashed as their bytes, then plen and poff, which an
   extension's or a leaf's shape (as mshort has it) gives, and full. */
#define MPT_STATE(kind, dirty, changed, hashed, shape, full) \
    ((uint64_t)(kind) | (uint64_t)(dirty) << 8 | (uint64_t)(changed) << 16 | (uint64_t)(hashed) << 24 | \
     (uint64_t)(shape) << 32 | (uint64_t)(full) << 48)

/* Where the children of a branch lie in the encoding it was built from. When MptRegular, which only a branch of
   hashes and empty slots has, bit i says child i is a hash, and the slots start mpt_items_at bytes in: child i is i
   bytes past their start and 32 more for each hash before it. */
enum
{
    MptRegular = 1u << 16,
    MptFullShape = 0xffffu | MptRegular | 3u << 24
};

static inline uint32_t mpt_items_at(uint32_t shape)
{
    return shape >> 24;
}

typedef struct
{
    mref root;
    uint32_t rooth[8];
} mtrie;

static const uint32_t MptEmptyRoot[8] = {0x171fe856, 0xa655cc1b, 0xe64583ff, 0x6ef8c092,
                                         0x1be0485b, 0xc0ad6c99, 0xb52f6201, 0x21b463e3};

static int MptErr;
static int MptChanged;

/* ---- memory -------------------------------------------------------------------------------------- */

static uint8_t *MptArenaAt, *MptArenaEnd;
/* Where the arena has room for a node still, at most: mpt_build_fast takes one there with one test. Null, as the
   arena, until mpt_info sets them. */
static uint8_t *MptArenaLast;

static void mpt_arena(uint32_t size)
{
    uint32_t chunk = size > (1u << 22) ? size : (1u << 22);
    MptArenaAt = malloc(chunk);
    MptArenaEnd = MptArenaAt + chunk;
    MptArenaLast = MptArenaEnd - sizeof(mnode);
}

static void *mpt_alloc(uint32_t size)
{
    size = (size + 7) & ~7u;
    if ((uint32_t)(MptArenaEnd - MptArenaAt) < size)
        mpt_arena(size);
    void *p = MptArenaAt;
    MptArenaAt += size;
    return p;
}

static const uint8_t *mpt_keep(const uint8_t *data, uint32_t len)
{
    uint8_t *p = mpt_alloc(len ? len : 1);
    if (len)
        mpt_mov(p, data, len);
    return p;
}

/* ---- bytes at any alignment ---------------------------------------------------------------------- */

static inline uint32_t mpt_nib(const uint8_t *b, uint32_t pos)
{
    uint32_t x = b[pos >> 1];
    return (pos & 1) ? (x & 15) : (x >> 4);
}

/* ---- the witness nodes by hash ------------------------------------------------------------------- */

static uint64_t *MptSlots;
static uint64_t MptSlotMask;
/* 0 until the node is checked; then 1 for a branch, or 1 + where the items of a leaf or an extension start. */
static uint8_t *MptInfo;

/* The witness node the next first use is expected to be of: a writer that lists the nodes in the order a block
   first reaches them saves the guest the table below. */
static uint64_t MptNext;

/* A node was not the expected one: k it was, with `next` expected. For whoever orders a witness by tracing. It returns
   n, which a caller may pass, so that the call can be its last. */
__attribute__((noinline)) void *mpt_node_out_of_order(uint32_t k, uint32_t next, void *n)
{
    __asm__ volatile("" : : "r"(k), "r"(next));
    return n;
}

/* Called by the platform once it has the witness nodes. */
static void mpt_info(void)
{
    uint32_t n = mpt_w_count();
    MptInfo = malloc(n ? n : 1);
    mpt_zero(MptInfo, n ? n : 1);
    if (!MptArenaAt)
        mpt_arena(0);
}

/* The mask of a table of the witness nodes by digest for n of them: twice as many slots, a power of two. */
static uint32_t mpt_slot_mask(uint32_t n)
{
    uint32_t cap = 16;
    while (cap < 2 * n)
        cap <<= 1;
    return cap - 1;
}

/* Enters witness node k, the first eight bytes of whose digest are h, in the table of that mask. */
static inline __attribute__((always_inline)) void mpt_slot_add(uint64_t *slots, uint64_t mask, uint64_t k, uint64_t h)
{
    uint64_t i = h & mask;
    while (slots[i])
        i = (i + 1) & mask;
    slots[i] = k + 1;
}

/* The table, from the digests, where the platform has not built it as it keyed the nodes. */
static void mpt_index(void)
{
    uint32_t n = mpt_w_count(), mask = mpt_slot_mask(n);
    uint64_t *slots = malloc(((size_t)mask + 1) * 8);
    mpt_zero(slots, ((size_t)mask + 1) * 8);
    for (uint32_t k = 0; k < n; k++)
        mpt_slot_add(slots, mask, k, mpt_load64((const uint8_t *)mpt_w_hash(k)));
    MptSlots = slots;
    MptSlotMask = mask;
}

/* The witness node whose digest is the 32 bytes at p, from the table, which is built: -1 if none. */
static inline __attribute__((always_inline)) int64_t mpt_find(const uint8_t *p)
{
    /* The mask is below 2^32: the first four bytes give the slot the first eight did. */
    uint64_t mask = MptSlotMask, i = mpt_load32le(p) & mask;
    const uint64_t *slots = MptSlots;
    for (;;)
    {
        uint64_t s = slots[i];
        if (!s)
            return -1;
        if (!mpt_ne32(mpt_w_hash(s - 1), p))
            return (int64_t)(s - 1);
        i = (i + 1) & mask;
    }
}

/* The witness node whose digest is the 32 bytes at p, from the table, or -1. */
static __attribute__((noinline)) int mpt_lookup_table(const uint8_t *p)
{
    if (!MptSlots)
        mpt_index();
    return (int)mpt_find(p);
}

/* The witness node whose digest is the 32 bytes at p, or -1: the expected one, or else whichever the table finds.
   `use` moves the expectation on. */
static inline __attribute__((always_inline)) int mpt_lookup(const uint8_t *p, int use)
{
    uint64_t next = MptNext;
    if (next < mpt_w_count() && !mpt_ne32(mpt_w_hash(next), p))
    {
        if (use)
            MptNext = next + 1;
        return (int)next;
    }
    int k = mpt_lookup_table(p);
    if (use && k >= 0)
        mpt_node_out_of_order((uint32_t)k, (uint32_t)next, 0);
    return k;
}

/* ---- references ---------------------------------------------------------------------------------- */

static inline mref mpt_ref_hash(const uint8_t *p)
{
    mref r = {(uintptr_t)p, THash};
    return r;
}

static inline mref mpt_ref_node(mnode *n)
{
    mref r = {(uintptr_t)n, TNode};
    return r;
}

/* The reference an item of a branch or the second item of an extension holds. */
static inline mref mpt_ref_item(const uint8_t *item)
{
    mref r;
    uint32_t p = item[0];
    if (p == 0x80)
    {
        r.p = 0;
        r.t = TEmpty;
    }
    else if (p == 0xa0)
    {
        r.p = (uintptr_t)(item + 1);
        r.t = THash;
    }
    else
    {
        r.p = (uintptr_t)item;
        r.t = TEmbed | (1 + p - 0xc0) << 8;
    }
    return r;
}

static inline uint32_t mpt_item_size(uint32_t prefix)
{
    return prefix == 0x80 ? 1 : prefix == 0xa0 ? 33 : 1 + prefix - 0xc0;
}

static inline const uint8_t *mpt_items(const uint8_t *rlp)
{
    return rlp + (rlp[0] <= 0xf7 ? 1 : rlp[0] - 0xf6);
}

/* Where child i, a hash, lies in the encoding of a regular branch of that shape. */
static inline __attribute__((always_inline)) const uint8_t *mpt_hash_at(const uint8_t *src, uint32_t shape, uint32_t i)
{
    return src + mpt_items_at(shape) + 1 + i + 32 * (uint32_t)__builtin_popcount(shape & ((1u << i) - 1));
}

/* Child i of a branch. */
static inline __attribute__((always_inline)) mref mpt_child(const mnode *n, uint32_t i)
{
    if ((n->mask >> i) & 1)
        return n->child[i];
    if (n->full)
        return mpt_ref_hash(n->src + 4 + 33 * i);
    uint32_t shape = n->hmask;
    if (shape & MptRegular)
    {
        mref r = {0, TEmpty};
        if ((shape >> i) & 1)
            r = mpt_ref_hash(mpt_hash_at(n->src, shape, i));
        return r;
    }
    const uint8_t *at = mpt_items(n->src);
    for (uint32_t j = 0; j < i; j++)
        at += mpt_item_size(at[0]);
    return mpt_ref_item(at);
}

/* The sixteen children of a branch. */
static void mpt_children(const mnode *n, mref out[16])
{
    uint32_t mask = n->mask;
    if (mask == 0xffff)
    {
        for (int i = 0; i < 16; i++)
            out[i] = n->child[i];
        return;
    }
    const uint8_t *at = n->full ? n->src + 3 : mpt_items(n->src);
    for (uint32_t i = 0; i < 16; i++)
    {
        out[i] = (mask >> i) & 1 ? n->child[i] : mpt_ref_item(at);
        at += mpt_item_size(at[0]);
    }
}

/* The content of the string item at `item`. */
static inline __attribute__((always_inline)) const uint8_t *mpt_string(const uint8_t *item, uint64_t *len)
{
    uint64_t v = item[0];
    if (v < 0x80)
    {
        *len = 1;
        return item;
    }
    if (v <= 0xb7)
    {
        *len = v - 0x80;
        return item + 1;
    }
    uint64_t ll = v - 0xb7, length = 0;
    for (uint64_t i = 0; i < ll; i++)
        length = length << 8 | item[1 + i];
    *len = length;
    return item + 1 + ll;
}

/* How many of the `count` nibbles from nibble `pos` of path equal those of key from nibble `depth`. */
static uint32_t mpt_common(const uint8_t *path, uint32_t pos, uint32_t count, const uint8_t *key, uint32_t depth)
{
    uint32_t i = 0;
    if (((pos ^ depth) & 1) == 0 && count)
    {
        if (pos & 1)
        {
            if (mpt_nib(path, pos) != mpt_nib(key, depth))
                return 0;
            i = 1;
        }
        const uint8_t *a = path + ((pos + i) >> 1), *b = key + ((depth + i) >> 1);
        uint32_t bytes = (count - i) >> 1;
        if (bytes && mpt_ne(a, b, bytes))
        {
            /* The first byte that differs, eight at a time: one within `bytes` does. */
            uint64_t x;
            uint32_t at = 0;
            while (!(x = mpt_load64(a + at) ^ mpt_load64(b + at)))
                at += 8;
            uint32_t bit = (uint32_t)__builtin_ctzll(x) & ~7u;
            /* Its first nibble, the high one, may still be equal. */
            return i + 2 * (at + bit / 8) + ((x >> (bit + 4)) & 15 ? 0 : 1);
        }
        i += 2 * bytes;
        if (i < count && (a[bytes] >> 4) == (b[bytes] >> 4))
            i++;
        return i;
    }
    while (i < count && mpt_nib(path, pos + i) == mpt_nib(key, depth + i))
        i++;
    return i;
}

/* ---- nodes --------------------------------------------------------------------------------------- */

static mnode *mpt_new(int kind, int children)
{
    mnode *n = mpt_alloc((uint32_t)(offsetof(mnode, child) + (size_t)children * sizeof(mref)));
    n->state = MPT_STATE(kind, 1, 1, 0, 0, 0);
    n->mask = 0xffff;
    n->dmask = 0xffff;
    n->elen = 0;
    n->slen = 0;
    n->src = 0;
    n->eraw = 0;
    n->hash = 0;
    n->pk = 0;
    n->val = 0;
    n->vlen = 0;
    n->widx = ~0u;
    n->hmask = 0;
    /* Each child empty: TEmpty is 0. */
    if (children)
        mpt_zero(n->child, (size_t)children * sizeof(mref));
    return n;
}

static mnode *mpt_fail(int e)
{
    MptErr = e;
    return 0;
}

/* mpt_is_plain_branch, which it accepts exactly, as the shape of the branch: -1 for any other node. Reads the slots
   where the prefixes before them put them, which for a node that is not such a branch may be past its end, though
   never more than 531 bytes from its start: ZisK maps its whole memory, and the bytes so read change nothing, as a
   slot past the end leaves the empty value short of the last byte. */
static inline __attribute__((always_inline)) int mpt_plain_shape(const uint8_t *node, uint32_t len)
{
    if (len < 58)
        return -1;
    uint32_t header = node[0], items;
    if (header == 0xf8)
    {
        if (node[1] != len - 2)
            return -1;
        items = 2;
    }
    else if (header == 0xf9)
    {
        if (len < 259 || (uint32_t)(node[1] << 8 | node[2]) != len - 3)
            return -1;
        items = 3;
    }
    else
    {
        return -1;
    }
    /* Slot i lies 127 i bytes before r, which moves on by each prefix read: 0x80 for an empty slot, the next slot a
       byte past it, or 0xa0 for a hash, 33 bytes past it. The prefixes times 2^i add up to 0x80 (2^16 - 1) and 0x20
       times the bits of the hashes. */
    uintptr_t r = (uintptr_t)(node + items);
    uint64_t sum = 0;
    uint32_t empty = 0x80;
    /* Held in a register, which the compiler would load anew for every other slot. */
    __asm__("" : "+r"(empty));
#pragma clang loop unroll(full)
    for (uint32_t i = 0; i < 16; i++)
    {
        uint32_t p = *(const uint8_t *)(r - 127 * i);
        if ((p & ~0x20u) != empty)
            return -1;
        sum += (uint64_t)p << i;
        /* Taken in now, not once all sixteen are read, which would hold each in a register till then. */
        __asm__ volatile("" : "+r"(sum));
        r += p;
    }
    const uint8_t *q = (const uint8_t *)(r - 127 * 16);
    uint32_t hashes = (uint32_t)((sum - 0x80u * 0xffffu) >> 5);
    /* Past the slots, the empty value, the last byte; and two children or more. */
    if (q != node + len - 1 || q[0] != 0x80 || (hashes & (hashes - 1)) == 0)
        return -1;
    return (int)(hashes | MptRegular | items << 24);
}

/* mpt_is_full_branch in fewer steps: its list header and the prefix of its first hash read as one word, and the prefix
   of a hash held in a register, which the compiler would load anew for every other slot. */
static inline __attribute__((always_inline)) int mpt_full_branch(const uint8_t *node)
{
    uintptr_t hash = 0xa0;
    __asm__("" : "+r"(hash));
    if (mpt_load32le(node) != 0xa01102f9u || node[MptFullBranch - 1] != 0x80)
        return 0;
#pragma clang loop unroll(full)
    for (int i = 1; i < 16; i++)
        if (node[3 + 33 * i] != hash)
            return 0;
    return 1;
}

/* mpt_validate for a node of two string items in a list of at most 255 bytes, the leaves and the extensions with a
   hash for a child, read straight: -2 for any other node, which it leaves to mpt_validate. Two items are no branch,
   so mpt_validate would take them to mpt_leaf_or_extension, whose checks follow. */
static inline __attribute__((always_inline)) int mpt_validate_short(const uint8_t *node, uint32_t len, int remaining,
                                                                   int hashed)
{
    if (len < (hashed ? 32u : 1u))
        return -1;
    uint32_t header = node[0], a;
    if (header >= 0xc0 && header <= 0xf7)
    {
        if (header - 0xc0 + 1 != len)
            return -1;
        a = 1;
    }
    else if (header == 0xf8)
    {
        if (len < 2 || node[1] < 56 || node[1] + 2u != len)
            return -1;
        a = 2;
    }
    else
    {
        goto other;
    }
    if (a >= len)
        return -1;
    /* The path: one byte, or a string of up to 55. */
    uint32_t p = node[a], b;
    if (p < 0x80)
    {
        b = a + 1;
    }
    else if (p > 0x80 && p <= 0xb7)
    {
        b = a + 1 + (p - 0x80);
        if (b > len || (p == 0x81 && node[a + 1] < 0x80))
            goto other;
    }
    else
    {
        goto other;
    }
    if (b >= len)
        goto other;
    /* The value or the child: one byte, a string of up to 55 (a hash among them), or one of 56 to 255. */
    uint32_t c = node[b], e;
    if (c < 0x80)
        e = b + 1;
    else if (c <= 0xb7)
        e = b + 1 + (c - 0x80);
    else if (c == 0xb8 && b + 2 <= len && node[b + 1] >= 56)
        e = b + 2 + node[b + 1];
    else
        goto other;
    if (e != len || (c == 0x81 && node[b + 1] < 0x80))
        goto other;
    {
        int path_bytes = (int)(b - a) - (p < 0x80 ? 0 : 1);
        uint32_t flags = node[b - (uint32_t)path_bytes];
        int nibbles = 2 * path_bytes - 2 + (int)((flags >> 4) & 1);
        int ok = (flags & 0x20) ? nibbles == remaining : nibbles > 0 && nibbles < remaining && c == 0xa0;
        return ok ? (int)a : -1;
    }
other:
    return -2;
}

/* The checks of a witness node mpt_build reaches the first time: -1, or as mpt_validate says, with the shape of a
   branch at *shape. */
static __attribute__((noinline)) int mpt_check(const uint8_t *rlp, uint32_t len, uint32_t depth, uint32_t *shape)
{
    int plain;
    if (len == MptFullBranch && mpt_is_full_branch(rlp))
    {
        *shape = MptFullShape;
        return depth >= MptKeyNibbles ? -1 : 0;
    }
    if ((plain = mpt_plain_shape(rlp, len)) >= 0)
    {
        *shape = (uint32_t)plain;
        return depth >= MptKeyNibbles ? -1 : 0;
    }
    *shape = 0;
    int items = mpt_validate_short(rlp, len, (int)(MptKeyNibbles - depth), depth > 0);
    return items != -2 ? items : mpt_validate(rlp, (int)len, (int)(MptKeyNibbles - depth), depth > 0);
}

/* The shape of a branch checked already. */
static __attribute__((noinline)) uint32_t mpt_branch_shape(const uint8_t *rlp, uint32_t len)
{
    if (len == MptFullBranch)
        return MptFullShape;
    int plain = mpt_plain_shape(rlp, len);
    return plain < 0 ? 0 : (uint32_t)plain;
}

/* The node r, a hash or an embedded encoding, refers to, `depth` nibbles below the root: built from its encoding,
   which is checked the first time; 0 with MptErr set if it cannot be. */
static __attribute__((noinline)) mnode *mpt_build_slow(mref r, uint32_t depth)
{
    const uint8_t *rlp;
    uint32_t len, widx = ~0u, shape = 0;
    const uint32_t *hash = 0;
    int items;
    if ((r.t & 3) == THash)
    {
        int k = mpt_lookup((const uint8_t *)r.p, 1);
        if (k < 0)
            return mpt_fail(MptMissing);
        widx = (uint32_t)k;
        hash = mpt_w_hash(widx);
        rlp = mpt_w_rlp(widx, &len);
        int info = MptInfo[k];
        if (info == 0)
        {
            items = mpt_check(rlp, len, depth, &shape);
            if (items < 0)
                return mpt_fail(MptInvalid);
            MptInfo[k] = (uint8_t)(items + 1);
        }
        else
        {
            /* Checked already: only what depends on the depth is left. */
            if ((depth > 0 && len < 32) || (info == 1 && depth >= MptKeyNibbles))
                return mpt_fail(MptInvalid);
            items = info - 1;
            if (items == 0)
                shape = mpt_branch_shape(rlp, len);
        }
    }
    else
    {
        rlp = (const uint8_t *)r.p;
        len = r.t >> 8;
        items = mpt_validate(rlp, (int)len, (int)(MptKeyNibbles - depth), 0);
        if (items < 0)
            return mpt_fail(MptInvalid);
        if (items == 0)
            shape = mpt_branch_shape(rlp, len);
    }
    mnode *n;
    if (items == 0)
    {
        n = mpt_alloc(sizeof(mnode));
        n->state = MPT_STATE(KBranch, 0, 0, hash != 0, 0, len == MptFullBranch);
        n->mask = 0;
        n->dmask = 0;
        n->pk = 0;
        n->val = 0;
        n->vlen = 0;
        n->hmask = shape;
    }
    else
    {
        const uint8_t *at = rlp + items, *pk, *second;
        uint32_t pp = at[0], bytes;
        if (pp < 0x80)
        {
            bytes = 1;
            pk = at;
            second = at + 1;
        }
        else
        {
            bytes = pp - 0x80;
            pk = at + 1;
            second = at + 1 + bytes;
        }
        uint32_t flags = pk[0], odd = (flags >> 4) & 1, nibbles = 2 * bytes - 2 + odd;
        int leaf = (flags & 0x20) != 0;
        if (leaf ? depth + nibbles != MptKeyNibbles : nibbles == 0 || depth + nibbles >= MptKeyNibbles)
            return mpt_fail(MptInvalid);
        n = mpt_alloc((uint32_t)(offsetof(mnode, child) + (leaf ? 0 : sizeof(mref))));
        n->state = MPT_STATE(leaf ? KLeaf : KExt, 0, 0, hash != 0, nibbles | (odd ? 1u : 2u) << 8, 0);
        n->mask = 1;
        n->dmask = 1;
        n->pk = pk;
        if (leaf)
        {
            n->val = mpt_string(second, &n->vlen);
        }
        else
        {
            n->val = 0;
            n->vlen = 0;
            n->child[0] = mpt_ref_item(second);
        }
    }
    n->elen = len;
    n->slen = len;
    n->src = rlp;
    n->eraw = rlp;
    n->hash = hash;
    n->widx = widx;
    return n;
}

/* The fields of a leaf or an extension whose items start `items` bytes into rlp. */
typedef struct
{
    const uint8_t *pk, *second;
    uint32_t shape;
    int leaf;
} mshort;

static inline __attribute__((always_inline)) void mpt_short_fields(const uint8_t *rlp, int items, mshort *f)
{
    const uint8_t *at = rlp + items;
    uint32_t pp = at[0], bytes;
    if (pp < 0x80)
    {
        bytes = 1;
        f->pk = at;
        f->second = at + 1;
    }
    else
    {
        bytes = pp - 0x80;
        f->pk = at + 1;
        f->second = at + 1 + bytes;
    }
    uint32_t flags = f->pk[0], odd = (flags >> 4) & 1, nibbles = 2 * bytes - 2 + odd;
    f->leaf = (flags & 0x20) != 0;
    f->shape = nibbles | (odd ? 1u : 2u) << 8;
}

/* mpt_build_slow of witness node k, whose digest is the one sought, where neither its checks nor its node take a call:
   0, having changed nothing, where they would, mpt_build_slow then building it. Without a call, what it holds stays in
   the registers a call would clobber, and it saves none. It checks the node whether or not it was checked before, as
   it was where a trie reaches it twice: the checks come out as they did. `advance`, a constant, moves the expectation
   on past k. */
static inline __attribute__((always_inline)) mnode *mpt_build_at(uint64_t k, uint32_t depth, int advance)
{
    if (MptArenaAt > MptArenaLast)
        return 0;
    /* The node goes where the arena has room for one. What the checks do not decide is written there first, so it
       need not be held through them; where they fail, mpt_build_slow takes the room anew. */
    uint8_t *at = MptArenaAt;
    mnode *n = (mnode *)at;
    n->hash = mpt_w_hash(k);
    n->widx = k;
    uint32_t len, shape = 0;
    const uint8_t *rlp = mpt_w_rlp(k, &len);
    int items, plain;
    mshort f;
    if (len == MptFullBranch && mpt_full_branch(rlp))
    {
        shape = MptFullShape;
        items = 0;
    }
    else if ((plain = mpt_plain_shape(rlp, len)) >= 0)
    {
        shape = (uint32_t)plain;
        items = 0;
    }
    else
    {
        /* Its checks include those of its path against the depth, which mpt_build_slow repeats. */
        if ((items = mpt_validate_short(rlp, len, (int)(MptKeyNibbles - depth), depth > 0)) <= 0)
            return 0;
        mpt_short_fields(rlp, items, &f);
    }
    if (items == 0 && depth >= MptKeyNibbles)
        return 0;
    if (advance)
        MptNext = k + 1;
    MptInfo[k] = (uint8_t)(items + 1);
    if (items == 0)
    {
        MptArenaAt = at + ((sizeof(mnode) + 7) & ~(size_t)7);
        n->state = MPT_STATE(KBranch, 0, 0, 1, 0, len == MptFullBranch);
        n->mask = 0;
        n->dmask = 0;
        n->pk = 0;
        n->val = 0;
        n->vlen = 0;
        n->hmask = shape;
    }
    else
    {
        MptArenaAt = at + ((offsetof(mnode, child) + (f.leaf ? 0 : sizeof(mref)) + 7) & ~(size_t)7);
        n->state = MPT_STATE(f.leaf ? KLeaf : KExt, 0, 0, 1, f.shape, 0);
        n->mask = 1;
        n->dmask = 1;
        n->pk = f.pk;
        if (f.leaf)
        {
            n->val = mpt_string(f.second, &n->vlen);
        }
        else
        {
            n->val = 0;
            n->vlen = 0;
            n->child[0] = mpt_ref_item(f.second);
        }
    }
    n->elen = len;
    n->slen = len;
    n->src = rlp;
    n->eraw = rlp;
    return n;
}

/* mpt_build_at of the expected witness node, if its digest is the one at digest. */
static inline __attribute__((always_inline)) mnode *mpt_build_fast(const uint8_t *digest, uint32_t depth)
{
    uint64_t k = MptNext;
    if (k >= mpt_w_count() || mpt_ne32(mpt_w_hash(k), digest))
        return 0;
    return mpt_build_at(k, depth, 1);
}

/* The witness node of the digest at digest where it is not the expected one, as a witness sorted otherwise than by
   first use has nearly every node: found in the table, where it takes no call, and built by mpt_build_at. Whatever
   that leaves, a node not in the witness, or the expected one that failed mpt_build_fast, goes to mpt_build_slow. */
static __attribute__((noinline)) mnode *mpt_build_found(const uint8_t *digest, uint32_t depth)
{
    uint64_t next = MptNext;
    int64_t k;
    mnode *n;
    if (MptSlots && (k = mpt_find(digest)) >= 0 && (uint64_t)k != next && (n = mpt_build_at((uint64_t)k, depth, 0)))
        return mpt_node_out_of_order((uint32_t)k, (uint32_t)next, n);
    mref h = {(uintptr_t)digest, THash};
    return mpt_build_slow(h, depth);
}

static mnode *mpt_build(mref r, uint32_t depth)
{
    if ((r.t & 3) != THash)
        return mpt_build_slow(r, depth);
    mnode *n = mpt_build_fast((const uint8_t *)r.p, depth);
    if (n)
        return n;
    return mpt_build_found((const uint8_t *)r.p, depth);
}

static inline __attribute__((always_inline)) mnode *mpt_node(mref r, uint32_t depth)
{
    return (r.t & 3) == TNode ? (mnode *)r.p : mpt_build(r, depth);
}

/* The key of the write under way, kept once a new node takes its path from it. */
static const uint8_t *MptKey, *MptKeyKept;

static const uint8_t *mpt_kept_key(void)
{
    if (!MptKeyKept)
        MptKeyKept = mpt_keep(MptKey, 32);
    return MptKeyKept;
}

static mnode *mpt_new_leaf(uint32_t depth, const uint8_t *val, uint32_t vlen)
{
    mnode *n = mpt_new(KLeaf, 0);
    n->pk = mpt_kept_key();
    n->poff = (uint8_t)depth;
    n->plen = (uint8_t)(MptKeyNibbles - depth);
    n->val = val;
    n->vlen = vlen;
    return n;
}

/* count nibbles of the key from depth, then an extension to child. */
static mnode *mpt_new_ext(uint32_t depth, uint32_t count, mref child)
{
    mnode *n = mpt_new(KExt, 1);
    n->pk = mpt_kept_key();
    n->poff = (uint8_t)depth;
    n->plen = (uint8_t)count;
    n->child[0] = child;
    return n;
}

/* The path of n behind the `count` nibbles from nibble `pos` of `front`. */
static void mpt_prepend(mnode *n, const uint8_t *front, uint32_t pos, uint32_t count)
{
    uint32_t total = count + n->plen, off = total & 1, size = (total + off + 1) / 2 + 1;
    uint8_t *b = mpt_alloc(size);
    for (uint32_t i = 0; i < size; i++)
        b[i] = 0;
    for (uint32_t i = 0; i < total; i++)
    {
        uint32_t v = i < count ? mpt_nib(front, pos + i) : mpt_nib(n->pk, n->poff + i - count);
        uint32_t at = off + i;
        b[at >> 1] |= (uint8_t)((at & 1) ? v : v << 4);
    }
    n->pk = b;
    n->poff = (uint8_t)off;
    n->plen = (uint8_t)total;
    n->dirty = 1;
    n->changed = 1;
}

/* ---- reads --------------------------------------------------------------------------------------- */

static int mpt_get(mtrie *t, const uint8_t *key, const uint8_t **val, uint32_t *vlen)
{
    mref r = t->root;
    if ((r.t & 3) == TEmpty)
        return MptAbsent;
    mnode *n = (mnode *)r.p;
    if ((r.t & 3) != TNode)
    {
        n = mpt_build(r, 0);
        if (!n)
            return MptErr;
        t->root = mpt_ref_node(n);
    }
    uint32_t depth = 0;
    for (;;)
    {
        if (n->kind == KBranch)
        {
            if (depth >= MptKeyNibbles)
                return MptInvalid;
            uint32_t i = mpt_nib(key, depth);
            depth++;
            mref c = mpt_child(n, i);
            uint32_t tag = c.t & 3;
            if (tag == TNode)
            {
                n = (mnode *)c.p;
                continue;
            }
            if (tag == TEmpty)
                return MptAbsent;
            mnode *b = mpt_build(c, depth);
            if (!b)
                return MptErr;
            n->child[i] = mpt_ref_node(b);
            n->mask |= (uint64_t)1 << i;
            n = b;
            continue;
        }
        if (mpt_common(n->pk, n->poff, n->plen, key, depth) != n->plen)
            return MptAbsent;
        if (n->kind == KLeaf)
        {
            if (depth + n->plen != MptKeyNibbles)
                return MptInvalid;
            *val = n->val;
            *vlen = n->vlen;
            return MptOk;
        }
        depth += n->plen;
        if (depth >= MptKeyNibbles)
            return MptInvalid;
        mref c = n->child[0];
        mnode *b = (mnode *)c.p;
        if ((c.t & 3) != TNode)
        {
            b = mpt_build(c, depth);
            if (!b)
                return MptErr;
            n->child[0] = mpt_ref_node(b);
        }
        /* The child of an extension is a branch: a leaf or another extension there would be one path. */
        if (b->kind != KBranch)
            return MptInvalid;
        n = b;
    }
}

/* ---- writes -------------------------------------------------------------------------------------- */

/* A step of a write's way down: a branch and the child taken, or an extension, where child is 16. */
typedef struct
{
    mnode *n;
    uint8_t child, depth;
} mstep;

/* The trie of root with the key set to the vlen bytes at val, or without the key when vlen is 0: its new root.
   MptChanged says whether anything changed; MptErr that a node it needed is missing or malformed. */
static mref mpt_set(mref root, const uint8_t *val, uint32_t vlen)
{
    const uint8_t *key = MptKey;
    mstep path[MptKeyNibbles + 2];
    int top = 0;
    uint32_t depth = 0;
    mref r = root, c;
    /* Down to where the key's path ends or leaves the trie: c is what takes that place. */
    for (;;)
    {
        if ((r.t & 3) == TEmpty)
        {
            if (!vlen)
                goto unchanged;
            c = mpt_ref_node(mpt_new_leaf(depth, val, vlen));
            break;
        }
        mnode *n = (mnode *)r.p;
        if ((r.t & 3) != TNode)
        {
            n = mpt_build(r, depth);
            if (!n)
                return root;
            if (top)
            {
                /* The branch above keeps what was built. An extension's child is built before the step down. */
                mstep *up = &path[top - 1];
                up->n->child[up->child] = mpt_ref_node(n);
                up->n->mask |= (uint64_t)1 << up->child;
            }
            else
            {
                root = mpt_ref_node(n);
            }
        }
        if (n->kind == KBranch)
        {
            if (depth >= MptKeyNibbles)
            {
                MptErr = MptInvalid;
                return root;
            }
            uint32_t i = mpt_nib(key, depth);
            path[top].n = n;
            path[top].child = (uint8_t)i;
            path[top].depth = (uint8_t)depth;
            top++;
            r = mpt_child(n, i);
            depth++;
            continue;
        }
        uint32_t cp = mpt_common(n->pk, n->poff, n->plen, key, depth);
        if (n->kind == KLeaf)
        {
            if (depth + n->plen != MptKeyNibbles)
            {
                MptErr = MptInvalid;
                return root;
            }
            if (cp == n->plen)
            {
                if (!vlen)
                {
                    c.p = 0;
                    c.t = TEmpty;
                    break;
                }
                n->val = val;
                n->vlen = vlen;
                n->dirty = 1;
                n->changed = 1;
                c = mpt_ref_node(n);
                break;
            }
            if (!vlen)
                goto unchanged;
            mnode *b = mpt_new(KBranch, 16);
            uint32_t at = mpt_nib(n->pk, n->poff + cp);
            n->poff = (uint8_t)(n->poff + cp + 1);
            n->plen = (uint8_t)(n->plen - cp - 1);
            n->dirty = 1;
            n->changed = 1;
            b->child[at] = mpt_ref_node(n);
            b->child[mpt_nib(key, depth + cp)] = mpt_ref_node(mpt_new_leaf(depth + cp + 1, val, vlen));
            c = cp ? mpt_ref_node(mpt_new_ext(depth, cp, mpt_ref_node(b))) : mpt_ref_node(b);
            break;
        }
        /* An extension. */
        if (cp == n->plen)
        {
            if (depth + cp >= MptKeyNibbles)
            {
                MptErr = MptInvalid;
                return root;
            }
            mnode *below = mpt_node(n->child[0], depth + cp);
            if (!below)
                return root;
            /* The child of an extension is a branch: a leaf or another extension there would be one path. */
            if (below->kind != KBranch)
            {
                MptErr = MptInvalid;
                return root;
            }
            n->child[0] = mpt_ref_node(below);
            path[top].n = n;
            path[top].child = 16;
            path[top].depth = (uint8_t)depth;
            top++;
            depth += cp;
            r = mpt_ref_node(below);
            continue;
        }
        if (!vlen)
            goto unchanged;
        mnode *b = mpt_new(KBranch, 16);
        uint32_t at = mpt_nib(n->pk, n->poff + cp), rest = n->plen - cp - 1;
        if (rest)
        {
            n->poff = (uint8_t)(n->poff + cp + 1);
            n->plen = (uint8_t)rest;
            n->dirty = 1;
            n->changed = 1;
            b->child[at] = mpt_ref_node(n);
        }
        else
        {
            b->child[at] = n->child[0];
        }
        b->child[mpt_nib(key, depth + cp)] = mpt_ref_node(mpt_new_leaf(depth + cp + 1, val, vlen));
        c = cp ? mpt_ref_node(mpt_new_ext(depth, cp, mpt_ref_node(b))) : mpt_ref_node(b);
        break;
    }
    MptChanged = 1;
    /* Back up: each node on the way takes its changed child, and folds where a child went. */
    while (top > 0)
    {
        mstep *s = &path[--top];
        mnode *n = s->n;
        if (s->child == 16)
        {
            if ((c.t & 3) == TEmpty)
                continue;
            mnode *cn = (mnode *)c.p;
            if (cn->kind != KBranch)
            {
                /* The branch folded into a leaf or an extension, which takes this path in front of its own. */
                mpt_prepend(cn, n->pk, n->poff, n->plen);
                continue;
            }
            n->child[0] = c;
            n->dirty = 1;
            n->changed = 1;
            c = mpt_ref_node(n);
            continue;
        }
        uint32_t i = s->child;
        int only = -1;
        mnode *o = 0;
        if ((c.t & 3) == TEmpty)
        {
            mref all[16];
            mpt_children(n, all);
            for (int j = 0; j < 16; j++)
            {
                if ((uint32_t)j == i || (all[j].t & 3) == TEmpty)
                    continue;
                if (only >= 0)
                {
                    only = -1;
                    break;
                }
                only = j;
            }
            if (only >= 0)
            {
                /* Resolving the survivor can fail. The original branch must still be intact then. */
                o = mpt_node(all[only], (uint32_t)s->depth + 1);
                if (!o)
                    return root;
            }
        }
        if (!o)
        {
            n->child[i] = c;
            n->mask |= (uint64_t)1 << i;
            n->dmask |= (uint64_t)1 << i;
            n->dirty = 1;
            n->changed = 1;
            c = mpt_ref_node(n);
            continue;
        }
        uint8_t front = (uint8_t)(only << 4);
        if (o->kind == KBranch)
        {
            mnode *x = mpt_new(KExt, 1);
            uint8_t *b = mpt_alloc(1);
            b[0] = front;
            x->pk = b;
            x->poff = 0;
            x->plen = 1;
            x->child[0] = mpt_ref_node(o);
            c = mpt_ref_node(x);
            continue;
        }
        mpt_prepend(o, &front, 0, 1);
        c = mpt_ref_node(o);
    }
    return c;
unchanged:
    return root;
}

/* ---- the root ------------------------------------------------------------------------------------ */

/* Room for an encoding at any alignment modulo 32, with 64 bytes to spare on either side. */
static uint32_t MptRoom[(64 + 32 + MptBufferBytes + 64) / 4] __attribute__((aligned(32)));

static inline uint32_t mpt_ref_size(mref r)
{
    switch (r.t & 3)
    {
    case TEmpty:
        return 1;
    case THash:
        return 33;
    case TEmbed:
        return r.t >> 8;
    default:
    {
        const mnode *n = (const mnode *)r.p;
        return n->hashed ? 33 : n->elen;
    }
    }
}

static inline uint8_t *mpt_put_ref(uint8_t *at, mref r)
{
    switch (r.t & 3)
    {
    case TEmpty:
        *at = 0x80;
        return at + 1;
    case THash:
        *at = 0xa0;
        mpt_mov32(at + 1, (const uint8_t *)r.p);
        return at + 33;
    case TEmbed:
    {
        uint32_t len = r.t >> 8;
        mpt_mov(at, (const uint8_t *)r.p, len);
        return at + len;
    }
    default:
    {
        const mnode *n = (const mnode *)r.p;
        if (n->hashed)
        {
            *at = 0xa0;
            mpt_mov32(at + 1, n->hash);
            return at + 33;
        }
        mpt_mov(at, n->eraw, n->elen);
        return at + n->elen;
    }
    }
}

static inline uint8_t *mpt_put_list(uint8_t *at, uint32_t payload)
{
    if (payload < 56)
    {
        *at = (uint8_t)(0xc0 + payload);
        return at + 1;
    }
    if (payload < 256)
    {
        at[0] = 0xf8;
        at[1] = (uint8_t)payload;
        return at + 2;
    }
    at[0] = 0xf9;
    at[1] = (uint8_t)(payload >> 8);
    at[2] = (uint8_t)payload;
    return at + 3;
}

/* The path of n as a hex-prefix string item. */
static uint8_t *mpt_put_path(uint8_t *at, const mnode *n, int leaf)
{
    uint32_t odd = n->plen & 1, bytes = n->plen / 2 + 1;
    uint32_t first = (leaf ? 0x20 : 0) | (odd ? 0x10 | mpt_nib(n->pk, n->poff) : 0);
    if (bytes == 1 && first < 0x80)
    {
        *at = (uint8_t)first;
        return at + 1;
    }
    *at++ = (uint8_t)(0x80 + bytes);
    *at++ = (uint8_t)first;
    uint32_t pos = n->poff + odd;
    if ((pos & 1) == 0)
    {
        mpt_mov(at, n->pk + (pos >> 1), bytes - 1);
    }
    else
    {
        for (uint32_t i = 0; i + 1 < bytes; i++)
            at[i] = (uint8_t)(mpt_nib(n->pk, pos + 2 * i) << 4 | mpt_nib(n->pk, pos + 2 * i + 1));
    }
    return at + bytes - 1;
}

static inline uint32_t mpt_path_size(const mnode *n, int leaf)
{
    uint32_t odd = n->plen & 1, bytes = n->plen / 2 + 1;
    uint32_t first = (leaf ? 0x20 : 0) | (odd ? 0x10 | mpt_nib(n->pk, n->poff) : 0);
    return bytes == 1 && first < 0x80 ? 1 : 1 + bytes;
}

/* The encoding of n, whose children are all computed, at `start`; its length, or 0 with MptErr set. */
static uint32_t mpt_encode(const mnode *n, uint8_t *start)
{
    uint8_t *at;
    if (n->kind == KBranch)
    {
        mref all[16];
        mpt_children(n, all);
        uint32_t payload = 1;
        for (int i = 0; i < 16; i++)
            payload += mpt_ref_size(all[i]);
        at = mpt_put_list(start, payload);
        for (int i = 0; i < 16; i++)
            at = mpt_put_ref(at, all[i]);
        *at++ = 0x80;
        return (uint32_t)(at - start);
    }
    if (n->kind == KExt)
    {
        at = mpt_put_list(start, mpt_path_size(n, 0) + mpt_ref_size(n->child[0]));
        at = mpt_put_path(at, n, 0);
        at = mpt_put_ref(at, n->child[0]);
        return (uint32_t)(at - start);
    }
    const uint8_t *val = n->val;
    uint32_t vlen = n->vlen, single = vlen == 1 && val[0] < 0x80;
    uint32_t vsize = single ? 1 : vlen < 56 ? 1 + vlen : vlen < 256 ? 2 + vlen : 3 + vlen;
    uint32_t payload = mpt_path_size(n, 1) + vsize;
    if (payload + 3 > MptBufferBytes)
    {
        MptErr = MptTooLong;
        return 0;
    }
    at = mpt_put_list(start, payload);
    at = mpt_put_path(at, n, 1);
    if (!single)
    {
        if (vlen < 56)
        {
            *at++ = (uint8_t)(0x80 + vlen);
        }
        else if (vlen < 256)
        {
            *at++ = 0xb8;
            *at++ = (uint8_t)vlen;
        }
        else
        {
            *at++ = 0xb9;
            *at++ = (uint8_t)(vlen >> 8);
            *at++ = (uint8_t)vlen;
        }
    }
    if (vlen)
        mpt_mov(at, val, vlen);
    return (uint32_t)(at + vlen - start);
}

/* The digest of a branch built from an encoding, whose `changed` children were hashes there and are hashes still
   and whose `emptied` ones were empty there: the encoding with the new hashes over the old. 0 if n is not so. */
static __attribute__((noinline)) int mpt_finish_spliced(mnode *n, uint32_t changed, uint32_t emptied)
{
    const uint8_t *src = n->src;
    uint8_t *to = (uint8_t *)MptRoom + 64 + ((uintptr_t)src & 31);
    if (n->full)
    {
        if (emptied)
            return 0;
        uint32_t first = (uint32_t)__builtin_ctz(changed);
        int block = (int)((4 + 33 * first) / 136);
        mpt_copy(to + 136 * block, src + 136 * block, MptFullBranch - 136 * (uint32_t)block);
        for (uint32_t m = changed; m; m &= m - 1)
        {
            uint32_t i = (uint32_t)__builtin_ctz(m);
            mpt_mov32(to + 4 + 33 * i, ((const mnode *)n->child[i].p)->hash);
        }
        uint32_t *out = mpt_alloc(32);
        mpt_hash_edited(n->widx, block, to, MptFullBranch, out);
        n->hash = out;
        n->elen = MptFullBranch;
        return 1;
    }
    /* The encoding changes from the first changed child's hash on, which is in this rate block. */
    uint32_t len = n->slen, shape = n->hmask, block;
    if (shape & MptRegular)
    {
        /* The changed children were hashes there, the emptied ones empty. */
        if ((changed & ~shape) | (emptied & shape & 0xffff))
            return 0;
        block = (uint32_t)(mpt_hash_at(src, shape, (uint32_t)__builtin_ctz(changed)) - src) / 136;
        mpt_copy(to + 136 * block, src + 136 * block, len - 136 * block);
        for (uint32_t m = changed; m; m &= m - 1)
        {
            uint32_t i = (uint32_t)__builtin_ctz(m);
            mpt_mov32(to + (mpt_hash_at(src, shape, i) - src), ((const mnode *)n->child[i].p)->hash);
        }
    }
    else
    {
        /* Where the changed children lie, and that an emptied one was empty already. */
        const uint8_t *at = mpt_items(src);
        uint32_t offset[16];
        for (uint32_t i = 0; (changed | emptied) >> i; i++)
        {
            uint32_t prefix = at[0];
            if ((changed >> i) & 1)
            {
                if (prefix != 0xa0)
                    return 0;
                offset[i] = (uint32_t)(at + 1 - src);
            }
            else if (((emptied >> i) & 1) && prefix != 0x80)
            {
                return 0;
            }
            at += mpt_item_size(prefix);
        }
        block = offset[__builtin_ctz(changed)] / 136;
        mpt_copy(to + 136 * block, src + 136 * block, len - 136 * block);
        for (uint32_t m = changed; m; m &= m - 1)
        {
            uint32_t i = (uint32_t)__builtin_ctz(m);
            mpt_mov32(to + offset[i], ((const mnode *)n->child[i].p)->hash);
        }
    }
    uint32_t *out = mpt_alloc(32);
    mpt_hash_edited(n->widx, (int)block, to, len, out);
    n->hash = out;
    n->elen = len;
    return 1;
}

/* The encoding of n, whose children are computed, and its digest or the copy of it its parent embeds. */
static __attribute__((noinline)) void mpt_finish_encoded(mnode *n, int is_root)
{
    uint8_t *start = (uint8_t *)MptRoom + 64;
    uint32_t len = mpt_encode(n, start);
    if (MptErr)
        return;
    if (len >= 32 || is_root)
    {
        uint32_t *h = mpt_alloc(32);
        mpt_keccak(start, len, h);
        n->hash = h;
        n->hashed = 1;
    }
    else
    {
        n->eraw = mpt_keep(start, len);
        n->hashed = 0;
    }
    n->elen = len;
    n->dirty = 0;
}

/* Computes the encoding of n and of every changed node below it. The work on n itself is in functions of their own,
   so that the recursion saves only the few registers its loop holds. */
static void mpt_finish(mnode *n, int is_root)
{
    uint32_t changed = 0, emptied = 0, unhashed = 0;
    if (n->kind == KBranch)
    {
        for (uint64_t m = n->dmask; m; m &= m - 1)
        {
            uint32_t i = (uint32_t)__builtin_ctzll(m);
            mref c = n->child[i];
            uint32_t tag = c.t & 3;
            if (tag == TNode)
            {
                mnode *cn = (mnode *)c.p;
                if (cn->dirty)
                {
                    mpt_finish(cn, 0);
                    if (MptErr)
                        return;
                }
                if (cn->changed)
                {
                    if (cn->hashed)
                        changed |= 1u << i;
                    else
                        unhashed = 1;
                }
            }
            else if (tag == TEmpty)
            {
                emptied |= 1u << i;
            }
        }
    }
    else if (n->kind == KExt)
    {
        mref c = n->child[0];
        if ((c.t & 3) == TNode && ((mnode *)c.p)->dirty)
        {
            mpt_finish((mnode *)c.p, 0);
            if (MptErr)
                return;
        }
    }
    if (changed && !unhashed && n->src && n->hashed && mpt_finish_spliced(n, changed, emptied))
    {
        n->dirty = 0;
        return;
    }
    mpt_finish_encoded(n, is_root);
}

/* The root of t, its 32 bytes at out. */
static int mpt_root(mtrie *t, uint8_t *out)
{
    const uint32_t *h;
    uint32_t tag = t->root.t & 3;
    if (tag == TEmpty)
    {
        h = MptEmptyRoot;
    }
    else if (tag == TNode)
    {
        mnode *n = (mnode *)t->root.p;
        if (n->dirty || !n->hashed)
        {
            MptErr = 0;
            mpt_finish(n, 1);
            if (MptErr)
                return MptErr;
        }
        h = n->hash;
    }
    else
    {
        h = t->rooth;
    }
    mpt_mov32(out, h);
    return MptOk;
}

/* The trie of the root whose 32 bytes are at root. */
static mtrie *mpt_open(const uint8_t *root)
{
    mtrie *t = mpt_alloc(sizeof(mtrie));
    mpt_mov32(t->rooth, root);
    if (mpt_ne32(root, MptEmptyRoot))
    {
        t->root.p = (uintptr_t)t->rooth;
        t->root.t = THash;
    }
    else
    {
        t->root.p = 0;
        t->root.t = TEmpty;
    }
    return t;
}

static int mpt_write(mtrie *t, const uint8_t *key, const uint8_t *val, uint32_t vlen)
{
    MptErr = 0;
    MptChanged = 0;
    MptKey = key;
    MptKeyKept = 0;
    mref r = mpt_set(t->root, vlen ? mpt_keep(val, vlen) : 0, vlen);
    t->root = r;
    return MptErr;
}

/* ---- keys ---------------------------------------------------------------------------------------- */

enum
{
    MptMemoSize = 8192
};

static struct
{
    uint64_t pre[4];
    uint64_t len;
    uint32_t h[8];
} MptMemo[MptMemoSize];

/* The keccak of the len bytes, 20 or 32, in the words at pre, which are zero past them. */
static const uint8_t *mpt_key(const uint64_t pre[4], uint64_t len)
{
    uint64_t x = pre[0] ^ pre[1] ^ pre[2] ^ pre[3];
    x ^= x >> 32;
    x ^= x >> 15;
    x ^= x >> 7;
    __typeof__(MptMemo[0]) *e = &MptMemo[x & (MptMemoSize - 1)];
    if (e->len == len && !mpt_ne32(e->pre, pre))
        return (const uint8_t *)e->h;
    mpt_mov32(e->pre, pre);
    e->len = len;
    mpt_keccak_key((const uint32_t *)e->pre, (uint32_t)len, e->h);
    return (const uint8_t *)e->h;
}

static inline void mpt_load_address(uint64_t pre[4], const uint8_t *address)
{
    pre[2] = pre[3] = 0;
    mpt_mov(pre, address, 20);
}

static const uint8_t *mpt_account_key(const uint8_t *address)
{
    uint64_t pre[4];
    mpt_load_address(pre, address);
    return mpt_key(pre, 20);
}

/* The key of a storage slot: the keccak of its index, big-endian. index holds eight little-endian words. */
static const uint8_t *mpt_slot_key(const uint32_t *index)
{
    uint64_t pre[4];
#pragma clang loop unroll(full)
    for (int i = 0; i < 4; i++)
        pre[i] = __builtin_bswap64(mpt_load64((const uint8_t *)(index + 2 * (3 - i))));
    return mpt_key(pre, 32);
}

/* ---- the calls ----------------------------------------------------------------------------------- */

void *zkvm_mpt_open(const uint8_t *root)
{
    return mpt_open(root);
}

void zkvm_mpt_clear(void *trie)
{
    mtrie *t = trie;
    t->root.p = 0;
    t->root.t = TEmpty;
}

/* Whether the trie's root is the empty tree or a witness node. */
int zkvm_mpt_has_root(const uint8_t *root)
{
    return !mpt_ne32(root, MptEmptyRoot) || mpt_lookup(root, 0) >= 0;
}

int zkvm_mpt_root(void *trie, uint8_t *out)
{
    return mpt_root(trie, out);
}

/* The account's encoding where it lies: valid until the trie is written. */
int zkvm_mpt_get_account(void *trie, const uint8_t *address, const uint8_t **value, uint32_t *len)
{
    return mpt_get(trie, mpt_account_key(address), value, len);
}

/* Sets the account to the len bytes at value, or removes it when len is 0. */
int zkvm_mpt_set_account(void *trie, const uint8_t *address, const uint8_t *value, uint32_t len)
{
    return mpt_write(trie, mpt_account_key(address), value, len);
}

static const uint32_t MptEmptyCode[8] = {0x0146d2c5, 0x3c23f786, 0xb27d7e92, 0xc003c7dc,
                                         0x53b600e5, 0x3b2782ca, 0x04d8fa7b, 0x70a4855d};

/* The account as fields: two words of nonce, eight of balance, the storage root, the code hash, then a word whose
   bit 0 says the storage is empty and bit 1 that the code is. 2, with its encoding at *value, when the encoding is
   not the four items an account has in the state trie. */
int zkvm_mpt_get_account_fields(void *trie, const uint8_t *address, uint32_t *out, const uint8_t **value,
                                uint32_t *len)
{
    int e = mpt_get(trie, mpt_account_key(address), value, len);
    if (e)
        return e;
    const uint8_t *at = mpt_account_hashes(*value, *len, out);
    if (!at)
        return 2;
    mpt_mov32(out + 10, at + 1);
    mpt_mov32(out + 18, at + 34);
    out[26] = (mpt_ne32(at + 1, MptEmptyRoot) == 0) | (mpt_ne32(at + 34, MptEmptyCode) == 0) << 1;
    return MptOk;
}

/* Sets the account from its fields: two words of nonce, eight of balance, and the 32 bytes of the storage root
   and of the code hash. */
int zkvm_mpt_set_account_fields(void *trie, const uint8_t *address, const uint32_t *nonce,
                                const uint32_t *balance, const uint8_t *storage_root, const uint8_t *code_hash)
{
    uint32_t words[32];
    uint8_t *enc = (uint8_t *)words, *at = enc + 2;
    at = mpt_put_number(at, nonce, 2);
    at = mpt_put_number(at, balance, 8);
    *at++ = 0xa0;
    mpt_mov32(at, storage_root);
    at += 32;
    *at++ = 0xa0;
    mpt_mov32(at, code_hash);
    at += 32;
    enc[0] = 0xf8;
    enc[1] = (uint8_t)(at - enc - 2);
    return mpt_write(trie, mpt_account_key(address), enc, (uint32_t)(at - enc));
}

/* The trie of the account's storage: of its storage root, or empty when there is no such account. 0 with *status
   negative when a witness node is missing or malformed, or 2 when the account's encoding is not the usual one. */
void *zkvm_mpt_open_storage(void *trie, const uint8_t *address, int *status)
{
    const uint8_t *value;
    uint32_t len;
    int e = mpt_get(trie, mpt_account_key(address), &value, &len);
    *status = e < 0 ? e : MptOk;
    if (e < 0)
        return 0;
    if (e == MptAbsent)
        return mpt_open((const uint8_t *)MptEmptyRoot);
    uint32_t numbers[10];
    const uint8_t *at = mpt_account_hashes(value, len, numbers);
    if (!at)
    {
        /* Not the encoding of an account in the state trie: for the caller to read. */
        *status = 2;
        return 0;
    }
    return mpt_open(at + 1);
}

/* The slot's value as eight little-endian words, zero when absent. */
int zkvm_mpt_get_slot(void *trie, const uint32_t *index, uint32_t *value)
{
    const uint8_t *v;
    uint32_t len;
    mpt_zero(value, 32);
    int e = mpt_get(trie, mpt_slot_key(index), &v, &len);
    if (e)
        return e == MptAbsent ? MptOk : e;
    /* The leaf holds the RLP of the value's big-endian bytes, as mpt_take_number reads it: a byte below 0x80, or a
       string of up to 32 bytes other than one such byte. */
    if (len == 0)
        return MptInvalid;
    uint32_t prefix = v[0], count = prefix - 0x80;
    if (prefix < 0x80)
    {
        value[0] = prefix;
        return len == 1 ? MptOk : MptInvalid;
    }
    if (count > 32 || len != count + 1 || (count == 1 && v[1] < 0x80))
        return MptInvalid;
    if (count)
    {
        /* Right-aligned in 32 big-endian bytes, then reversed a word at a time. */
        uint64_t be[4];
        mpt_zero(be, 32);
        mpt_mov((uint8_t *)be + 32 - count, v + 1, count);
#pragma clang loop unroll(full)
        for (int i = 0; i < 4; i++)
        {
            uint64_t w = __builtin_bswap64(be[3 - i]);
            __builtin_memcpy(value + 2 * i, &w, 8);
        }
    }
    return MptOk;
}

/* Sets the slot to the eight little-endian words at value, or removes it when they are zero. */
int zkvm_mpt_set_slot(void *trie, const uint32_t *index, const uint32_t *value)
{
    uint64_t be[4], enc[5];
#pragma clang loop unroll(full)
    for (int i = 0; i < 4; i++)
        be[i] = __builtin_bswap64(mpt_load64((const uint8_t *)(value + 2 * (3 - i))));
    uint32_t len = 0;
    int top = 0;
    while (top < 4 && be[top] == 0)
        top++;
    if (top < 4)
    {
        /* The value's big-endian bytes without their leading zeros: the first nonzero byte of a word is its
           lowest as the word is read. */
        uint32_t skip = 8 * (uint32_t)top + ((uint32_t)__builtin_ctzll(be[top]) >> 3), count = 32 - skip;
        const uint8_t *bytes = (const uint8_t *)be + skip;
        uint8_t *at = (uint8_t *)enc;
        if (count == 1 && bytes[0] < 0x80)
        {
            at[0] = bytes[0];
            len = 1;
        }
        else
        {
            at[0] = (uint8_t)(0x80 + count);
            mpt_mov(at + 1, bytes, count);
            len = count + 1;
        }
    }
    return mpt_write(trie, mpt_slot_key(index), (const uint8_t *)enc, len);
}

/* For tests: the calls on a key given as its 32 bytes. */
int zkvm_mpt_get_raw(void *trie, const uint8_t *key, const uint8_t **value, uint32_t *len)
{
    return mpt_get(trie, key, value, len);
}

int zkvm_mpt_set_raw(void *trie, const uint8_t *key, const uint8_t *value, uint32_t len)
{
    return mpt_write(trie, key, value, len);
}
