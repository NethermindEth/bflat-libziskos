/* The operations of src/mpt/platform_zisk.c in portable C, for the tests on the host: the DMA operations as the
   memory functions, ZisK's Keccak-f and the ROM's keccak as a plain Keccak. */
#include <string.h>

#define ZK_MOVC(to, from, n) memmove((to), (from), (n))

static inline void mpt_mov(void *to, const void *from, size_t n) { memmove(to, from, n); }
static inline void mpt_mov32(void *to, const void *from) { memmove(to, from, 32); }
static inline uint64_t mpt_ne32(const void *a, const void *b) { return memcmp(a, b, 32) != 0; }
static inline uint64_t mpt_ne(const void *a, const void *b, size_t n) { return memcmp(a, b, n) != 0; }
static inline void mpt_zero(void *to, size_t n) { memset(to, 0, n); }

static const uint64_t HostRc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const int HostRot[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const int HostPil[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

static inline void zk_keccakf(uint64_t s[25])
{
    for (int r = 0; r < 24; r++)
    {
        uint64_t bc[5], t;
        for (int i = 0; i < 5; i++)
            bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        for (int i = 0; i < 5; i++)
        {
            t = bc[(i + 4) % 5] ^ ((bc[(i + 1) % 5] << 1) | (bc[(i + 1) % 5] >> 63));
            for (int j = 0; j < 25; j += 5)
                s[j + i] ^= t;
        }
        t = s[1];
        for (int i = 0; i < 24; i++)
        {
            int j = HostPil[i];
            uint64_t b = s[j];
            s[j] = (t << HostRot[i]) | (t >> (64 - HostRot[i]));
            t = b;
        }
        for (int j = 0; j < 25; j += 5)
        {
            for (int i = 0; i < 5; i++)
                bc[i] = s[j + i];
            for (int i = 0; i < 5; i++)
                s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        s[0] ^= HostRc[r];
    }
}

int zisklib_keccak256(const uint8_t *data, size_t len, uint8_t *output)
{
    uint64_t s[25];
    uint8_t block[136];
    memset(s, 0, sizeof s);
    while (len >= 136)
    {
        for (int i = 0; i < 17; i++)
        {
            uint64_t w;
            memcpy(&w, data + 8 * i, 8);
            s[i] ^= w;
        }
        zk_keccakf(s);
        data += 136;
        len -= 136;
    }
    memset(block, 0, 136);
    if (len)
        memcpy(block, data, len);
    block[len] ^= 0x01;
    block[135] ^= 0x80;
    for (int i = 0; i < 17; i++)
    {
        uint64_t w;
        memcpy(&w, block + 8 * i, 8);
        s[i] ^= w;
    }
    zk_keccakf(s);
    memcpy(output, s, 32);
    return 0;
}
