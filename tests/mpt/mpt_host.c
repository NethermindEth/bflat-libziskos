/* The tries of src/mpt/platform_zisk.c on the host, its ZisK operations in portable C (host_ops.h), as a shared
   library for mpt_test.py. */
#include <stdlib.h>
#include <string.h>

#define MPT_HOST
#include "platform_zisk.c"

/* mpt_keccak, for mpt_test.py to compare with a plain keccak at every length. */
void mpt_test_keccak(const uint8_t *data, uint32_t len, uint8_t *out)
{
    uint32_t words[8];
    mpt_keccak(data, len, words);
    memcpy(out, words, 32);
}

/* Detaches the witness nodes, so that mpt_test.py can attach others, which the guest, attaching once, never does. */
void mpt_test_detach(void)
{
    ZkSpans = 0;
}
