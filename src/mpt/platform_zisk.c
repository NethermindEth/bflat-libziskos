/*
 * The state and storage tries of mpt.c on ZisK, over the witness state nodes of the guest's input.
 *
 * zkvm_mpt_attach copies the nodes out of the SSZ list of them, each to a word of its own, and keys them: it hashes
 * each copy, enters it in the table of the nodes by digest, and keeps for each node of a rate block or more the sponge
 * state each of its whole rate blocks leaves, from which mpt_hash_edited resumes the node, a branch, once its children
 * change. The zkvm_mpt_ calls of mpt.c then serve the tries.
 *
 * Bytes are compared, copied and zeroed by ZisK's DMA operations, each a csrrs that the transpiler folds with the
 * instruction right after it into one step: an addi for a length that is a constant, an add for one in a register,
 * which costs a second step that sets the length. The two must stay adjacent, so each pair is one asm statement.
 *
 * Built with MPT_HOST, for the tests on the host (tests/mpt), the operations are portable C from host_ops.h.
 */

#include <stddef.h>
#include <stdint.h>

void *malloc(size_t size);
int zisklib_keccak256(const uint8_t *data, size_t len, uint8_t *output);

enum
{
    ZkStateLanes = 25,
    ZkRateLanes = 17,
    ZkRateBytes = 136,
    ZkCapacityBytes = (ZkStateLanes - ZkRateLanes) * 8,
    /* Of a full branch, the longest witness node a trie hashes again. */
    ZkFullBranch = 532,
    /* The longest witness node: the input of the guest has a List[ByteList[1024]] of them. */
    ZkNodeLimit = 1024,
    ZkRetainedBlocks = ZkFullBranch / ZkRateBytes,
    ZkNodeLanes = ZkRetainedBlocks * ZkStateLanes
};

#ifdef MPT_HOST
#include "host_ops.h"
#else

/* ---- ZisK's DMA operations and Keccak-f ----------------------------------------------------------- */

/* Copies the n bytes at from to to, n a constant below 2048: one step. */
#define ZK_MOVC(to, from, n) __asm__ volatile("csrrs x0, 0x813, %1\n\taddi x0, %0, %2" : : "r"(to), "r"(from), "i"(n) : "memory")

/* Copies the n bytes at from to to: two steps. */
static inline __attribute__((always_inline)) void mpt_mov(void *to, const void *from, size_t n)
{
    __asm__ volatile("csrrs x0, 0x813, %1\n\tadd x0, %0, %2" : : "r"(to), "r"(from), "r"(n) : "memory");
}

static inline __attribute__((always_inline)) void mpt_mov32(void *to, const void *from)
{
    ZK_MOVC(to, from, 32);
}

/* Zero when the 32 bytes at a and b are equal: one step. The result takes a register of its own, the pair reading
   its operands as one. */
static inline __attribute__((always_inline)) uint64_t mpt_ne32(const void *a, const void *b)
{
    uint64_t r;
    __asm__ volatile("csrrs %0, 0x814, %1\n\taddi x0, %2, 32" : "=&r"(r) : "r"(b), "r"(a) : "memory");
    return r;
}

/* Zero when the n bytes at a and b, n at least one, are equal: two steps. */
static inline __attribute__((always_inline)) uint64_t mpt_ne(const void *a, const void *b, size_t n)
{
    uint64_t r;
    __asm__ volatile("csrrs %0, 0x814, %1\n\tadd x0, %2, %3" : "=&r"(r) : "r"(b), "r"(a), "r"(n) : "memory");
    return r;
}

/* Zeroes the n bytes at to: one step. */
static inline __attribute__((always_inline)) void mpt_zero(void *to, size_t n)
{
    __asm__ volatile("csrrs x0, 0x816, %0\n\taddi x0, %1, 0" : : "r"(to), "r"(n) : "memory");
}

/* ZisK's Keccak-f precompile, on the 25 lanes at s. */
static inline __attribute__((always_inline)) void zk_keccakf(uint64_t *s)
{
    __asm__ volatile("csrs 0x800, %0" : : "r"(s) : "memory");
}

#endif

/* Eight bytes at any address: ZisK reads them in one step wherever they lie. */
static inline __attribute__((always_inline)) uint64_t mpt_load64(const uint8_t *p)
{
    uint64_t v;
    __builtin_memcpy(&v, p, 8);
    return v;
}

static inline __attribute__((always_inline)) uint32_t mpt_load32le(const uint8_t *p)
{
    uint32_t v;
    __builtin_memcpy(&v, p, 4);
    return v;
}

/* ---- the witness nodes ---------------------------------------------------------------------------- */

/* The nodes, each copied out of the list to a start of its own at a multiple of eight bytes, where ZisK reads and
   copies whole words of them at less cost than where they lie in the list: the copy of node k is at ZkSpans[2 * k]
   and ZkSpans[2 * k + 1] bytes long. The spans and the count are words, which ZisK reads and writes at a tenth of the
   cost of four bytes. */
static uint64_t *ZkSpans;
static uint32_t *ZkHashes;
/* A slot of ZkNodeLanes lanes a node, written for the nodes of a rate block or more only. */
static uint64_t *ZkStates;
static uint64_t ZkCount;

static inline uint64_t mpt_w_count(void)
{
    return ZkCount;
}

static inline const uint32_t *mpt_w_hash(uint64_t k)
{
    return ZkHashes + 8 * (size_t)k;
}

static inline const uint8_t *mpt_w_rlp(uint64_t k, uint32_t *len)
{
    uint64_t n = ZkSpans[2 * k + 1];
    /* So the compiler knows the length a 32-bit value as it is, with nothing to clear above it. */
    if (n > ZkNodeLimit)
        __builtin_unreachable();
    *len = (uint32_t)n;
    return (const uint8_t *)(uintptr_t)ZkSpans[2 * k];
}

/* ---- Keccak ---------------------------------------------------------------------------------------- */

/* The sponge here absorbs a lane in four steps, a load of each operand, their xor and a store; the ROM's keccak, in
   ZisK's own operations on memory, in about two, but it takes some fifty steps a call besides. So the sponge here
   hashes what is shorter than two rate blocks, a first block copied into a zero state rather than absorbed, and the
   ROM's keccak the rest, but where the states a node's blocks leave are kept, which only the sponge here gives. */

static uint64_t ZkLane[ZkStateLanes] __attribute__((aligned(8)));

/* Absorbs the rate block at w into the state at s. */
static inline __attribute__((always_inline)) void zk_absorb(uint64_t *s, const uint8_t *w)
{
#pragma clang loop unroll(full)
    for (int j = 0; j < ZkRateLanes; j++)
        s[j] ^= mpt_load64(w + 8 * j);
}

/* Absorbs the rate block at w into the state at from, another, the result at to: the rate xored and the capacity
   copied, which moves fewer words than a copy of the whole state absorbed in place. */
static inline __attribute__((always_inline)) void zk_absorb_into(uint64_t *to, const uint64_t *from, const uint8_t *w)
{
#pragma clang loop unroll(full)
    for (int j = 0; j < ZkRateLanes; j++)
        to[j] = from[j] ^ mpt_load64(w + 8 * j);
    ZK_MOVC(to + ZkRateLanes, from + ZkRateLanes, ZkCapacityBytes);
}

/* The digest of a full branch from the state its three whole rate blocks leave, in ZkLane: the last 124 bytes at w,
   the pad byte after them, and the last bit of the rate. */
static inline __attribute__((always_inline)) void zk_finish_full_branch(const uint8_t *w, uint32_t out[8])
{
    uint64_t *s = ZkLane;
#pragma clang loop unroll(full)
    for (int j = 0; j < 15; j++)
        s[j] ^= mpt_load64(w + 8 * j);
    s[15] ^= (uint64_t)mpt_load32le(w + 120) | (uint64_t)1 << 32;
    s[16] ^= (uint64_t)0x80 << 56;
    zk_keccakf(s);
    mpt_mov32(out, s);
}

/* zk_finish_full_branch from the state at from, another than ZkLane. */
static inline __attribute__((always_inline)) void zk_finish_full_branch_from(const uint64_t *from, const uint8_t *w,
                                                                             uint32_t out[8])
{
    uint64_t *s = ZkLane;
#pragma clang loop unroll(full)
    for (int j = 0; j < 15; j++)
        s[j] = from[j] ^ mpt_load64(w + 8 * j);
    s[15] = from[15] ^ ((uint64_t)mpt_load32le(w + 120) | (uint64_t)1 << 32);
    s[16] = from[16] ^ (uint64_t)0x80 << 56;
    ZK_MOVC(s + ZkRateLanes, from + ZkRateLanes, ZkCapacityBytes);
    zk_keccakf(s);
    mpt_mov32(out, s);
}

/* The digest from the state the whole rate blocks of a message leave, in ZkLane: the last r bytes at w, fewer than a
   block, the pad byte after them, and the last bit of the rate. It reads the eight bytes from the last whole word of
   the r on, which can reach eight bytes past them, and leaves out those past r. */
static inline __attribute__((always_inline)) void zk_finish(const uint8_t *w, uint32_t r, uint32_t out[8])
{
    uint64_t *s = ZkLane;
    uint32_t whole = r / 8, tail = 8 * (r % 8);
    /* The whole words, in a jump into straight code: four steps a word, where a loop takes seven. */
#define ZK_LANE(j) \
    case j + 1: \
        s[j] ^= mpt_load64(w + 8 * j); \
        __attribute__((fallthrough))
    switch (whole)
    {
        ZK_LANE(15);
        ZK_LANE(14);
        ZK_LANE(13);
        ZK_LANE(12);
        ZK_LANE(11);
        ZK_LANE(10);
        ZK_LANE(9);
        ZK_LANE(8);
        ZK_LANE(7);
        ZK_LANE(6);
        ZK_LANE(5);
        ZK_LANE(4);
        ZK_LANE(3);
        ZK_LANE(2);
        ZK_LANE(1);
        ZK_LANE(0);
    default:
        break;
    }
#undef ZK_LANE
    uint64_t bit = (uint64_t)1 << tail;
    s[whole] ^= (mpt_load64(w + 8 * whole) & (bit - 1)) | bit;
    s[16] ^= (uint64_t)0x80 << 56;
    zk_keccakf(s);
    mpt_mov32(out, s);
}

/* The digest of the len bytes at d, a rate block at least and a full branch at most, which may be read up to eight
   bytes past their end, keeping at kept the state each of their whole rate blocks leaves. */
static inline __attribute__((always_inline)) void zk_hash_kept(const uint8_t *d, uint32_t len, uint64_t *kept,
                                                               uint32_t out[8])
{
    uint32_t blocks = len / ZkRateBytes;
    /* The first block goes into a zero state: a copy of it. */
    ZK_MOVC(kept, d, ZkRateBytes);
    mpt_zero(kept + ZkRateLanes, ZkCapacityBytes);
    zk_keccakf(kept);
    for (uint32_t b = 1; b < blocks; b++)
    {
        uint64_t *s = kept + ZkStateLanes * b;
        zk_absorb_into(s, s - ZkStateLanes, d + ZkRateBytes * b);
        zk_keccakf(s);
    }
    const uint64_t *last = kept + ZkStateLanes * (blocks - 1);
    if (len == ZkFullBranch)
    {
        zk_finish_full_branch_from(last, d + ZkRateBytes * ZkRetainedBlocks, out);
    }
    else
    {
        ZK_MOVC(ZkLane, last, 8 * ZkStateLanes);
        zk_finish(d + ZkRateBytes * blocks, len - ZkRateBytes * blocks, out);
    }
}

/* The digest of the full branch at d, keeping at kept the state each of its three whole rate blocks leaves. Not in
   line, nor zk_hash_long, so that the loop of zkvm_mpt_attach keeps its values in registers through them. */
static __attribute__((noinline)) void zk_hash_full_branch(const uint8_t *d, uint64_t *kept, uint32_t out[8])
{
    zk_hash_kept(d, ZkFullBranch, kept, out);
}

/* zk_hash_kept for len bytes, a rate block at least and fewer than a full branch takes. */
static __attribute__((noinline)) void zk_hash_long(const uint8_t *d, uint32_t len, uint64_t *kept, uint32_t out[8])
{
    zk_hash_kept(d, len, kept, out);
}

/* The keccak of the len bytes at d, fewer than a rate block: the block, padded, in a zero state. */
static __attribute__((noinline)) void zk_keccak_block(const uint8_t *d, uint32_t len, uint32_t out[8])
{
    uint64_t *s = ZkLane;
    mpt_zero(s, 8 * ZkStateLanes);
    if (len)
        mpt_mov(s, d, len);
    ((uint8_t *)s)[len] = 1;
    s[16] ^= (uint64_t)0x80 << 56;
    zk_keccakf(s);
    mpt_mov32(out, s);
}

/* The keccak of the len bytes at d, a rate block at least and fewer than two, which may be read up to eight bytes past
   their end: the first block copied into a zero state, the rest absorbed. */
static __attribute__((noinline)) void zk_keccak_two_blocks(const uint8_t *d, uint32_t len, uint32_t out[8])
{
    uint64_t *s = ZkLane;
    ZK_MOVC(s, d, ZkRateBytes);
    mpt_zero(s + ZkRateLanes, ZkCapacityBytes);
    zk_keccakf(s);
    zk_finish(d + ZkRateBytes, len - ZkRateBytes, out);
}

/* The keccak of the len bytes at data, which may be read up to eight bytes past their end. */
static inline __attribute__((always_inline)) void mpt_keccak(const uint8_t *data, uint32_t len, uint32_t out[8])
{
    if (len < ZkRateBytes)
        zk_keccak_block(data, len, out);
    else if (len < 2 * ZkRateBytes)
        zk_keccak_two_blocks(data, len, out);
    else
        zisklib_keccak256(data, len, (uint8_t *)out);
}

/* The keccak of the 20 or 32 bytes in the aligned words at w. */
static inline __attribute__((always_inline)) void mpt_keccak_key(const uint32_t *w, uint32_t len, uint32_t out[8])
{
    zk_keccak_block((const uint8_t *)w, len, out);
}

/* The digest of witness node k as the len bytes at edited, which equal those zkvm_mpt_attach hashed up to rate block
   `block`, are valid from it on and may be read up to eight bytes past their end. From the first block, or for a
   node longer than any it kept the states of, mpt_keccak hashes them; from a later one the sponge resumes from the
   state kept after the block before, which saves a permutation a block. */
static void mpt_hash_edited(uint32_t k, int block, const uint8_t *edited, uint32_t len, uint32_t out[8])
{
    if (block == 0 || len > ZkFullBranch)
    {
        mpt_keccak(edited, len, out);
        return;
    }
    uint64_t *s = ZkLane;
    const uint64_t *kept = ZkStates + (size_t)k * ZkNodeLanes + (size_t)(block - 1) * ZkStateLanes;
    uint32_t blocks = len / ZkRateBytes;
    const uint8_t *w = edited + ZkRateBytes * (uint32_t)block;
    if ((uint32_t)block == blocks)
    {
        /* Only the last block changed: it goes in from the kept state. */
        if (len == ZkFullBranch)
        {
            zk_finish_full_branch_from(kept, w, out);
        }
        else
        {
            ZK_MOVC(s, kept, 8 * ZkStateLanes);
            zk_finish(w, len - ZkRateBytes * blocks, out);
        }
        return;
    }
    zk_absorb_into(s, kept, w);
    zk_keccakf(s);
    w += ZkRateBytes;
    for (uint32_t b = (uint32_t)block + 1; b < blocks; b++, w += ZkRateBytes)
    {
        zk_absorb(s, w);
        zk_keccakf(s);
    }
    if (len == ZkFullBranch)
        zk_finish_full_branch(w, out);
    else
        zk_finish(w, len - ZkRateBytes * blocks, out);
}

static inline __attribute__((always_inline)) void mpt_copy(uint8_t *to, const uint8_t *from, uint32_t len)
{
    mpt_mov(to, from, len);
}

#include "mpt.c"

/* Keys the witness state nodes of the length bytes at list, an SSZ list of byte lists as the input of the guest has
   it: the offset of each node from the start of the list, four bytes little-endian, then the nodes, the last up to
   the end of the list. The tries keep copies of the nodes, so the list is not read once the call returns.
   1 once the zkvm_mpt_ calls serve the tries over these nodes. 0, with the tries unchanged, when the list is empty or
   would not decode as the List[ByteList[1024]] of the input: offsets out of order or past its end, or a node of more
   than 1024 bytes; the list is checked as decoding the input checks it, so the guest need not decode it. 0 too when
   nodes are attached already: the nodes a trie has built keep their index into them. -1, with the tries unchanged,
   when there is no memory for the copies, the digests and the table. A node is checked as a trie node when a trie
   first reaches it. */
int zkvm_mpt_attach(const uint8_t *list, uint32_t length)
{
    if (length < 4 || ZkSpans)
        return 0;
    uint32_t first = mpt_load32le(list);
    if (first == 0 || first % 4 || first > length)
        return 0;
    uint32_t count = first / 4;
    /* The nodes take the bytes after the offsets, each at most seven more to start on a word, and the last of them
       a full branch more: zk_finish reads up to eight bytes past a node, and mpt_plain_shape up to 531 bytes from the
       start of one that is no branch. */
    size_t room = (size_t)(length - first) + 7 * (size_t)count + ZkFullBranch;
    if (room > UINT32_MAX)
        return 0;
    uint64_t mask = mpt_slot_mask(count);
    uint32_t *offsets = malloc(((size_t)count + 1) * 4);
    uint64_t *spans = malloc((size_t)count * 16);
    uint8_t *nodes = malloc(room);
    uint32_t *hashes = malloc((size_t)count * 32);
    uint64_t *states = malloc((size_t)count * ZkNodeLanes * 8);
    uint64_t *slots = malloc(((size_t)mask + 1) * 8);
    if (!offsets || !spans || !nodes || !hashes || !states || !slots)
        return -1;
    mpt_mov(offsets, list, first);
    offsets[count] = length;
    mpt_zero(slots, ((size_t)mask + 1) * 8);
    uint32_t at = 0, start = first;
    for (uint32_t k = 0; k < count; k++)
    {
        uint32_t end = offsets[k + 1];
        if (end < start || end > length || end - start > ZkNodeLimit)
            return 0;
        uint32_t len = end - start;
        uint8_t *node = nodes + at;
        uint32_t *hash = hashes + 8 * (size_t)k;
        mpt_mov(node, list + start, len);
        spans[2 * (size_t)k] = (uintptr_t)node;
        spans[2 * (size_t)k + 1] = len;
        at += (len + 7) & ~(uint32_t)7;
        if (len == ZkFullBranch)
            zk_hash_full_branch(node, states + (size_t)k * ZkNodeLanes, hash);
        else if (len >= ZkRateBytes && len < ZkFullBranch)
            zk_hash_long(node, len, states + (size_t)k * ZkNodeLanes, hash);
        else
            mpt_keccak(node, len, hash);
        /* A node a trie reaches out of order, as it does each it reaches twice, is looked up in the table. Every block
           benchmarked reaches some, and the table takes fewer steps built here than in a pass of its own. */
        mpt_slot_add(slots, mask, k, mpt_load64((const uint8_t *)hash));
        start = end;
    }
    ZkSpans = spans;
    ZkHashes = hashes;
    ZkStates = states;
    ZkCount = count;
    MptSlots = slots;
    MptSlotMask = mask;
    MptNext = 0;
    mpt_info();
    return 1;
}
