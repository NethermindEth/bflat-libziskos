/* Differential fuzz of the checks and the decoding of witness nodes in src/mpt/mpt.c: its own checks of a node
   against those of mpt_rlp.c (bflat-airbender's, unchanged) at every depth, the shape of a branch against a walk of
   its items, the bytes past a node against nothing, the fast build of a node against the general one, the common
   prefix of two paths against a loop over nibbles, and the encoding of slots against mpt_put_number and
   mpt_take_number. Usage: fuzz [iterations] [seed] */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "host_ops.h"

static inline uint64_t mpt_load64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static inline uint32_t mpt_load32le(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

/* A witness of one node, whose digest is whatever Hash holds. */
static const uint8_t *FzNode;
static uint32_t FzLen;
static uint32_t *FzHashes;
static uint64_t FzCount;
static inline uint64_t mpt_w_count(void) { return FzCount; }
static inline const uint32_t *mpt_w_hash(uint64_t k) { return FzHashes + 8 * (size_t)k; }
static inline const uint8_t *mpt_w_rlp(uint64_t k, uint32_t *len)
{
    (void)k;
    *len = FzLen;
    return FzNode;
}
static void mpt_keccak(const uint8_t *data, uint32_t len, uint32_t out[8]) { (void)data; (void)len; memset(out, 0, 32); }
static void mpt_keccak_key(const uint32_t *w, uint32_t len, uint32_t out[8]) { zisklib_keccak256((const uint8_t *)w, len, (uint8_t *)out); }
static void mpt_hash_edited(uint32_t k, int block, const uint8_t *edited, uint32_t len, uint32_t out[8])
{
    (void)k; (void)block; (void)edited; (void)len; memset(out, 0, 32);
}
static inline void mpt_copy(uint8_t *to, const uint8_t *from, uint32_t len) { memmove(to, from, len); }

#include "mpt.c"

static uint64_t Rng = 88172645463325252ull;
static uint64_t rnd(void) { Rng ^= Rng << 13; Rng ^= Rng >> 7; Rng ^= Rng << 17; return Rng; }
static uint32_t rn(uint32_t n) { return (uint32_t)(rnd() % n); }

/* A string item of len bytes at at; nc makes it non-canonical where it can. */
static uint32_t put_string(uint8_t *at, uint32_t len, int nc)
{
    uint8_t *p = at;
    if (len == 1 && !nc && rn(2))
    {
        *p++ = (uint8_t)rn(0x80);
        return 1;
    }
    if (len < 56 && !(nc && rn(2)))
        *p++ = (uint8_t)(0x80 + len);
    else if (len < 256)
    {
        *p++ = 0xb8;
        *p++ = (uint8_t)len;
    }
    else
    {
        *p++ = 0xb9;
        *p++ = (uint8_t)(len >> 8);
        *p++ = (uint8_t)len;
    }
    for (uint32_t i = 0; i < len; i++)
        *p++ = (uint8_t)(rn(8) ? rnd() : (len == 1 && nc ? rn(0x80) : rnd()));
    return (uint32_t)(p - at);
}

static uint32_t put_list(uint8_t *at, const uint8_t *payload, uint32_t plen, int nc)
{
    uint8_t *p = at;
    if (plen < 56 && !(nc && rn(2)))
        *p++ = (uint8_t)(0xc0 + plen);
    else if (plen < 256)
    {
        *p++ = 0xf8;
        *p++ = (uint8_t)plen;
    }
    else
    {
        *p++ = 0xf9;
        *p++ = (uint8_t)(plen >> 8);
        *p++ = (uint8_t)plen;
    }
    memcpy(p, payload, plen);
    return (uint32_t)(p - at) + plen;
}

/* A compact path of nibbles nibbles, leaf or not. */
static uint32_t put_path(uint8_t *at, uint32_t nibbles, int leaf, int nc)
{
    uint8_t b[40];
    uint32_t odd = nibbles & 1, bytes = nibbles / 2 + 1;
    uint32_t flags = (leaf ? 0x20 : 0) | (odd ? 0x10 : 0);
    if (rn(16) == 0)
        flags = rn(256) & 0xf0; /* junk flags */
    b[0] = (uint8_t)(flags | (odd ? rn(16) : (rn(16) == 0 ? rn(16) : 0)));
    for (uint32_t i = 1; i < bytes; i++)
        b[i] = (uint8_t)rnd();
    uint8_t *p = at;
    if (bytes == 1 && b[0] < 0x80 && !(nc && rn(2)))
        *p++ = b[0];
    else
    {
        *p++ = (uint8_t)(0x80 + bytes);
        memcpy(p, b, bytes);
        p += bytes;
    }
    return (uint32_t)(p - at);
}

static uint32_t put_embedded(uint8_t *at)
{
    uint8_t pl[64];
    uint32_t n = 0;
    /* A small leaf: path then value, under 32 bytes in all. */
    n += put_path(pl + n, rn(8), 1, 0);
    n += put_string(pl + n, rn(12), 0);
    return put_list(at, pl, n, 0);
}

static uint32_t gen_branch(uint8_t *at)
{
    uint8_t pl[1200];
    uint32_t n = 0, kind = rn(4);
    for (int i = 0; i < 16; i++)
    {
        uint32_t c = kind == 0 ? 1 : kind == 1 ? (rn(4) != 0) : kind == 2 ? rn(2) : rn(3);
        if (rn(40) == 0)
            c = 2;
        if (c == 0)
            pl[n++] = 0x80;
        else if (c == 1)
        {
            pl[n++] = 0xa0;
            for (int j = 0; j < 32; j++)
                pl[n++] = (uint8_t)rnd();
        }
        else
            n += put_embedded(pl + n);
    }
    if (rn(20) == 0)
        n += put_string(pl + n, rn(40), 0);
    else
        pl[n++] = 0x80;
    return put_list(at, pl, n, rn(30) == 0);
}

static uint32_t gen_short(uint8_t *at)
{
    uint8_t pl[1200];
    uint32_t n = 0;
    int leaf = rn(2), nc = rn(20) == 0;
    uint32_t nibbles = rn(4) == 0 ? rn(66) : 64 - rn(70) % 65;
    n += put_path(pl + n, nibbles, leaf, nc);
    uint32_t vk = rn(6);
    if (vk == 0)
    {
        pl[n++] = 0xa0;
        for (int j = 0; j < 32; j++)
            pl[n++] = (uint8_t)rnd();
    }
    else if (vk == 1)
        n += put_embedded(pl + n);
    else if (vk == 2)
        n += put_string(pl + n, rn(120), nc);
    else if (vk == 3)
        n += put_string(pl + n, 1 + rn(3), nc);
    else
        n += put_string(pl + n, 30 + rn(60), nc);
    if (rn(30) == 0)
        n += put_string(pl + n, rn(5), 0); /* a third item */
    return put_list(at, pl, n, nc);
}

static uint32_t gen(uint8_t *at)
{
    uint32_t len = rn(2) ? gen_branch(at) : gen_short(at);
    /* Mutations. */
    uint32_t m = rn(8);
    if (m == 0 && len)
        at[rn(len)] = (uint8_t)rnd();
    else if (m == 1 && len)
        at[rn(len < 4 ? len : 4)] ^= (uint8_t)(1u << rn(8));
    else if (m == 2 && len > 1)
        len -= 1 + rn(len < 3 ? 1 : 2);
    else if (m == 3)
        len += 1 + rn(2);
    else if (m == 4 && len)
        at[len - 1] = (uint8_t)rnd();
    return len;
}

static int reference_check(const uint8_t *rlp, uint32_t len, uint32_t depth)
{
    if ((len == MptFullBranch && mpt_is_full_branch(rlp)) || mpt_is_plain_branch(rlp, len))
        return depth >= MptKeyNibbles ? -1 : 0;
    return mpt_validate(rlp, (int)len, (int)(MptKeyNibbles - depth), depth > 0);
}

/* The slots of a branch, as the original walk reads them: 1 hash, 0 empty, 2 other. */
static void walk(const uint8_t *rlp, uint32_t len, int kinds[16], const uint8_t *at_of[16])
{
    const uint8_t *at = mpt_items(rlp);
    (void)len;
    for (int i = 0; i < 16; i++)
    {
        at_of[i] = at;
        kinds[i] = at[0] == 0xa0 ? 1 : at[0] == 0x80 ? 0 : 2;
        at += mpt_item_size(at[0]);
    }
}

static long Fail;
static void fail(const char *what, const uint8_t *rlp, uint32_t len, uint32_t depth, int a, int b)
{
    if (Fail++ > 20)
        return;
    printf("FAIL %s len=%u depth=%u got=%d want=%d:", what, len, depth, a, b);
    for (uint32_t i = 0; i < len && i < 80; i++)
        printf(" %02x", rlp[i]);
    printf("\n");
}

static uint64_t Stats[8];

/* ---- mpt_build_fast against mpt_build_slow, on a witness of one node ---- */
static uint8_t *Arena;
static uint8_t Node[4096];
static uint32_t Hash[8];

static void reset_witness(void)
{
    MptNext = 0;
    MptInfo[0] = 0;
    MptErr = 0;
    free(MptSlots);
    MptSlots = 0;
    MptArenaAt = Arena;
    MptArenaEnd = Arena + (1u << 22);
    MptArenaLast = MptArenaEnd - sizeof(mnode);
}

/* Whether two built nodes differ in any field the kind of b has. */
static int built_differ(const mnode *a, const mnode *b)
{
    int bad = a->state != b->state || a->mask != b->mask || a->dmask != b->dmask || a->elen != b->elen
              || a->slen != b->slen || a->src != b->src || a->eraw != b->eraw || a->hash != b->hash || a->pk != b->pk
              || a->widx != b->widx;
    if (b->kind == KBranch)
        bad |= a->hmask != b->hmask;
    else
        bad |= a->val != b->val || a->vlen != b->vlen;
    if (b->kind == KExt)
        bad |= a->child[0].p != b->child[0].p || a->child[0].t != b->child[0].t;
    return bad;
}

static void build_both(const uint8_t *node, uint32_t len, uint32_t depth)
{
    FzLen = len;
    memcpy(Node, node, len);
    for (uint32_t i = 0; i < 1024; i++)
        Node[len + i] = (uint8_t)rnd();
    for (int i = 0; i < 8; i++)
        Hash[i] = (uint32_t)rnd();
    mref r = {(uintptr_t)Hash, THash};

    /* Reached out of order, the expectation past the one node: mpt_build_found, with the table built, against
       mpt_build_slow, which builds the table itself. */
    reset_witness();
    MptNext = 1;
    mpt_index();
    mnode *c = mpt_build_found((const uint8_t *)r.p, depth);
    int err_c = MptErr;
    uint64_t next_c = MptNext;
    uint32_t info_c = MptInfo[0];
    uint8_t *arena_c = MptArenaAt;
    mnode copy_c;
    if (c)
        memcpy(&copy_c, c, sizeof copy_c);
    reset_witness();
    MptNext = 1;
    mnode *d = mpt_build_slow(r, depth);
    if (!c != !d || err_c != MptErr || next_c != MptNext || info_c != MptInfo[0] || arena_c != MptArenaAt
        || (c && built_differ(&copy_c, d)))
        fail("found-differs", node, len, depth, err_c, MptErr);
    else if (c)
        Stats[6]++;

    reset_witness();
    mnode *a = mpt_build_fast((const uint8_t *)r.p, depth);
    uint64_t next_a = MptNext;
    uint32_t info_a = MptInfo[0];
    uint8_t *arena_a = MptArenaAt;
    mnode copy_a;
    if (a)
        memcpy(&copy_a, a, sizeof copy_a);
    reset_witness();
    mnode *b = mpt_build_slow(r, depth);
    if (!a)
    {
        Stats[4]++;
        if (next_a != 0 || info_a != 0 || arena_a != Arena)
            fail("fast-touched", node, len, depth, (int)next_a, (int)info_a);
        return;
    }
    Stats[5]++;
    if (!b || MptErr)
    {
        fail("fast-built-slow-failed", node, len, depth, MptErr, 0);
        return;
    }
    if (next_a != MptNext || info_a != MptInfo[0] || arena_a != MptArenaAt || built_differ(&copy_a, b))
        fail("fast-differs", node, len, depth, b->kind, copy_a.kind);
}

static void check_node(uint8_t *buf, uint32_t len)
{
    for (uint32_t depth = 0; depth <= 66; depth++)
    {
        int want = reference_check(buf, len, depth);
        uint32_t shape = 0xdeadbeef;
        int got = mpt_check(buf, len, depth, &shape);
        if (got != want)
            fail("check", buf, len, depth, got, want);
        build_both(buf, len, depth);
        if (depth % 8 != 0 && depth < 62)
            continue;
        /* The bytes past the node change nothing. */
        uint8_t saved[700];
        memcpy(saved, buf + len, sizeof saved);
        for (uint32_t i = 0; i < sizeof saved; i++)
            buf[len + i] = (uint8_t)rnd();
        uint32_t shape2 = 0xdeadbeef;
        int got2 = mpt_check(buf, len, depth, &shape2);
        if (got2 != got || (got == 0 && shape2 != shape))
            fail("past-end", buf, len, depth, got2, got);
        uint32_t bshape = got == 0 ? mpt_branch_shape(buf, len) : 0;
        memcpy(buf + len, saved, sizeof saved);
        Stats[got < 0 ? 0 : got == 0 ? 1 : 2]++;
        if (got == 0)
        {
            if (bshape != shape)
                fail("branch-shape", buf, len, depth, (int)bshape, (int)shape);
            int kinds[16];
            const uint8_t *at_of[16];
            walk(buf, len, kinds, at_of);
            if (shape & MptRegular)
            {
                Stats[3]++;
                for (uint32_t i = 0; i < 16; i++)
                {
                    int hb = (shape >> i) & 1;
                    if (kinds[i] == 2 || hb != kinds[i])
                        fail("shape-bit", buf, len, i, hb, kinds[i]);
                    const uint8_t *h = mpt_hash_at(buf, shape, i);
                    if (kinds[i] == 1 && h != at_of[i] + 1)
                        fail("hash-at", buf, len, i, (int)(h - buf), (int)(at_of[i] + 1 - buf));
                }
            }
            else
            {
                int irregular = 0;
                for (int i = 0; i < 16; i++)
                    irregular |= kinds[i] == 2;
                if (!irregular || shape != 0)
                    fail("irregular", buf, len, depth, (int)shape, irregular);
            }
        }
    }
}

static uint32_t naive_common(const uint8_t *path, uint32_t pos, uint32_t count, const uint8_t *key, uint32_t depth)
{
    uint32_t i = 0;
    while (i < count && mpt_nib(path, pos + i) == mpt_nib(key, depth + i))
        i++;
    return i;
}

int main(int argc, char **argv)
{
    long iters = argc > 1 ? atol(argv[1]) : 2000000;
    if (argc > 2)
        Rng = (uint64_t)atoll(argv[2]) * 0x9e3779b97f4a7c15ull | 1;
    uint8_t *buf = malloc(8192);
    FzNode = Node;
    FzHashes = Hash;
    FzCount = 1;
    mpt_info();
    Arena = malloc(1u << 22);
    for (long it = 0; it < iters; it++)
    {
        memset(buf, 0, 8192);
        for (int i = 0; i < 8192; i++)
            buf[i] = (uint8_t)rnd();
        uint32_t len = gen(buf);
        if (len == 0)
            continue;
        check_node(buf, len);
    }
    printf("checks: invalid %llu branch %llu (regular %llu) short %llu; builds: fast %llu, left to slow %llu, "
           "out of order %llu\n",
           (unsigned long long)Stats[0], (unsigned long long)Stats[1], (unsigned long long)Stats[3],
           (unsigned long long)Stats[2], (unsigned long long)Stats[5], (unsigned long long)Stats[4],
           (unsigned long long)Stats[6]);
    /* mpt_common against the nibble loop. */
    uint8_t path[96], key[96];
    for (long it = 0; it < iters; it++)
    {
        for (int i = 0; i < 96; i++)
            path[i] = (uint8_t)rnd(), key[i] = (uint8_t)rnd();
        uint32_t depth = rn(65), pos = rn(3);
        /* Share a random prefix. */
        uint32_t share = rn(70);
        for (uint32_t i = 0; i < share && depth + i < 64; i++)
        {
            uint32_t nb = mpt_nib(key, depth + i), p = pos + i;
            path[p >> 1] = (uint8_t)(p & 1 ? (path[p >> 1] & 0xf0) | nb : (path[p >> 1] & 0x0f) | nb << 4);
        }
        /* depth is at most 64, so the bound is at least 2. */
        uint32_t count = rn(66 - depth);
        if (depth + count > 64)
            count = 64 - depth;
        uint32_t a = mpt_common(path, pos, count, key, depth), b = naive_common(path, pos, count, key, depth);
        if (a != b)
        {
            if (Fail++ < 20)
                printf("FAIL common pos=%u count=%u depth=%u got=%u want=%u\n", pos, count, depth, a, b);
        }
    }
    /* Slots: set_slot's encoding against mpt_put_number's, and get_slot against mpt_take_number on any value. */
    long slots = 0;
    for (long it = 0; it < iters / 4; it++)
    {
        uint32_t index[8], value[8], back[8];
        for (int i = 0; i < 8; i++)
            index[i] = (uint32_t)rnd();
        uint32_t top = rn(9);
        for (int i = 0; i < 8; i++)
            value[i] = i < (int)top ? (uint32_t)(rn(4) ? rnd() : rn(4) ? rn(256) : 0) : 0;
        if (top && rn(3) == 0)
            value[top - 1] = rn(2) ? rn(256) : rn(0x80);
        void *trie = zkvm_mpt_open((const uint8_t *)MptEmptyRoot);
        int e = zkvm_mpt_set_slot(trie, index, value);
        uint8_t want[40];
        uint8_t *end = mpt_put_number(want, value, 8);
        uint32_t want_len = (uint32_t)(end - want);
        int zero = want_len == 1 && want[0] == 0x80;
        const uint8_t *v = 0;
        uint32_t len = 0;
        int g = zkvm_mpt_get_raw(trie, mpt_slot_key(index), &v, &len);
        if (e || (zero ? g != MptAbsent : g != MptOk || len != want_len || memcmp(v, want, len)))
        {
            if (Fail++ < 20)
                printf("FAIL set_slot top=%u e=%d g=%d len=%u want=%u\n", top, e, g, len, want_len);
        }
        e = zkvm_mpt_get_slot(trie, index, back);
        if (e || memcmp(back, value, 32))
        {
            if (Fail++ < 20)
                printf("FAIL get_slot round trip top=%u e=%d\n", top, e);
        }
        /* Any value at all. */
        uint8_t raw[64];
        uint32_t rlen = rn(4) ? 1 + rn(35) : rn(64);
        for (uint32_t i = 0; i < rlen; i++)
            raw[i] = (uint8_t)rnd();
        if (rlen && rn(2))
            raw[0] = (uint8_t)(0x80 + rn(36));
        if (rlen && rn(4) == 0)
            raw[0] = (uint8_t)rn(0x80);
        if (rlen > 1 && rn(3) == 0 && raw[0] >= 0x80)
            rlen = (raw[0] - 0x80) + 1 + (rn(5) == 0) - (rn(5) == 0 && raw[0] > 0x80);
        if (rlen > 64)
            rlen = 64;
        if (rlen >= 2 && rn(4) == 0)
            raw[0] = 0x81, raw[1] = (uint8_t)rn(256);
        trie = zkvm_mpt_open((const uint8_t *)MptEmptyRoot);
        if (!rlen || zkvm_mpt_set_raw(trie, mpt_slot_key(index), raw, rlen))
            continue;
        uint32_t ref[8];
        const uint8_t *at = raw;
        int ok = mpt_take_number(&at, raw + rlen, ref, 32) && at == raw + rlen;
        e = zkvm_mpt_get_slot(trie, index, back);
        if ((e == MptOk) != ok || (ok && memcmp(back, ref, 32)))
        {
            if (Fail++ < 20)
                printf("FAIL get_slot rlen=%u first=%02x e=%d ok=%d\n", rlen, raw[0], e, ok);
        }
        slots++;
    }
    printf("slots: %ld arbitrary values\n", slots);
    printf("%s: %ld failures\n", Fail ? "FAILED" : "PASSED", Fail);
    return Fail != 0;
}
