/*****************************************************************************
 * This file is part of libsafecrypto.                                       *
 *                                                                           *
 * This file is subject to the terms and conditions defined in the file      *
 * 'LICENSE', which is part of this source code package.                     *
 *****************************************************************************/

/*
 * Known-answer test for the ChaCha20 CSPRNG (chacha20_csprng.c).
 *
 * The generator takes 40 seed bytes (a 256-bit key and a 64-bit IV), starts
 * the block counter at 0, and returns the first 16 bytes of each 64-byte
 * keystream block as four big-endian 32-bit words. The expected words are
 * the original (64-bit IV) ChaCha20 keystream. Vector 1 is the published
 * all-zero test vector (RFC 7539, appendix A.1, test vectors 1 and 2);
 * vectors 2 and 3 were computed with OpenSSL 3.6.1's ChaCha20, an
 * independent implementation.
 *
 * Before the 2026-12 fix (finding IBE-09), the first three words after
 * every seed were zero.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "safecrypto.h"
#include "utils/crypto/chacha20_csprng.h"

static int failures = 0;

// Seeds handed out by the entropy callback, one per call
static const UINT8 *seeds[4];
static size_t seed_calls = 0;

static void entropy_cb(size_t n, UINT8 *out, user_entropy_t *arg)
{
    (void) arg;
    if (40 != n || seed_calls >= 4 || NULL == seeds[seed_calls]) {
        fprintf(stderr, "FAIL: unexpected entropy request (%zu bytes, call %zu)\n", n, seed_calls);
        failures++;
        memset(out, 0, n);
        return;
    }
    memcpy(out, seeds[seed_calls++], n);
}

static void seed_range(UINT8 *seed, UINT8 first)
{
    size_t i;
    for (i=0; i<40; i++) seed[i] = (UINT8)(first + i);
}

static void check_words(const char *name, chacha20_state_t *state,
    const UINT32 *expected, size_t n)
{
    size_t i;
    for (i=0; i<n; i++) {
        UINT32 w = chacha20_random_32(state);
        if (w != expected[i]) {
            fprintf(stderr, "FAIL %s: word %zu is %08x, expected %08x\n",
                name, i, w, expected[i]);
            failures++;
        }
    }
}

// Key 0, IV 0: the first 16 bytes of blocks 0 and 1
static const UINT32 kat_zero[8] = {
    0x76b8e0ad, 0xa0f13d90, 0x405d6ae5, 0x5386bd28,
    0x9f07e7be, 0x5551387a, 0x98ba977c, 0x732d080d,
};

// Key 00..1f, IV 20..27: the first 16 bytes of blocks 0 to 3
static const UINT32 kat_seed00[16] = {
    0xbff36206, 0x219919b5, 0xf913b6b7, 0xa3399df7,
    0xbb2e903d, 0x737f0865, 0xff3d9ff0, 0xce7d7322,
    0x301f90fc, 0xccc777ad, 0xc607c8ea, 0x93ce4551,
    0x4f0c4f08, 0x82ae3134, 0x802bead2, 0x2a8d2d2f,
};

// Key 40..5f, IV 60..67: the first 16 bytes of blocks 0 and 1
static const UINT32 kat_seed40[8] = {
    0x4cff4a22, 0x2aee7b4b, 0xe6c9746e, 0x896d8d9e,
    0x52a798c6, 0x69e2dbb8, 0xca3292fa, 0x2a25efb3,
};

int main(void)
{
    static const UINT8 zero[40] = {0};
    UINT8 seed00[40], seed40[40];
    chacha20_state_t *state;

    seed_range(seed00, 0x00);
    seed_range(seed40, 0x40);

    // 1. A fresh generator starts with keystream, not zeros
    seeds[0] = zero;
    seed_calls = 0;
    state = create_chacha20(entropy_cb, NULL, 0x100000);
    if (NULL == state) {
        fprintf(stderr, "FAIL: create_chacha20\n");
        return EXIT_FAILURE;
    }
    check_words("key 0", state, kat_zero, 8);
    destroy_chacha20(state);

    seeds[0] = seed00;
    seed_calls = 0;
    state = create_chacha20(entropy_cb, NULL, 0x100000);
    check_words("key 00..1f", state, kat_seed00, 16);
    destroy_chacha20(state);

    // 2. A reseed restarts at the first word of the new keystream. With a
    //    seed period of 28 bytes the generator reseeds before its 7th word,
    //    part way through a block.
    seeds[0] = seed00;
    seeds[1] = seed40;
    seeds[2] = seed00;
    seed_calls = 0;
    state = create_chacha20(entropy_cb, NULL, 28);
    check_words("reseed, first seed", state, kat_seed00, 6);
    check_words("reseed, second seed", state, kat_seed40, 7);
    check_words("reseed, third seed", state, kat_seed00, 2);
    if (3 != seed_calls) {
        fprintf(stderr, "FAIL: %zu seeds drawn, expected 3\n", seed_calls);
        failures++;
    }

    // 3. reset_chacha20 reseeds and also restarts at the first word
    seeds[3] = seed40;
    reset_chacha20(state);
    check_words("reset", state, kat_seed40, 4);

    // 4. destroy_chacha20 frees the state (AddressSanitizer reports a leak
    //    otherwise) and rejects NULL
    destroy_chacha20(state);
    if (SC_FUNC_FAILURE != destroy_chacha20(NULL)) {
        fprintf(stderr, "FAIL: destroy_chacha20(NULL) succeeded\n");
        failures++;
    }

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return EXIT_FAILURE;
    }
    printf("kat_chacha20_csprng: all checks passed\n");
    return EXIT_SUCCESS;
}
