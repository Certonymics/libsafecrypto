/*****************************************************************************
 * This file is part of libsafecrypto.                                       *
 *                                                                           *
 * This file is subject to the terms and conditions defined in the file      *
 * 'LICENSE', which is part of this source code package.                     *
 *****************************************************************************/

/*
 * DLP IBE with malformed input.
 *
 * Uses parameter set 1 and the flags the Certonymics threshold IBE library
 * uses. Every malformed key or ciphertext must be rejected with
 * SC_FUNC_FAILURE, and must not touch memory outside its buffers; run this
 * under AddressSanitizer and UndefinedBehaviorSanitizer to check the second
 * part. Well-formed input must still round-trip.
 *
 * The 8-byte lattice ciphertext below is the reproducer from finding IBE-01
 * of the 2026-12-02 review: before the fix, decrypting it wrote 120 bytes
 * past an 8-byte heap buffer.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "safecrypto.h"

#define N_COEFF     1024
#define Q           4206593
#define PK_LEN      2944    // 1024 x 23 bits
#define MSK_LEN     6400    // 2 x 1024 x (10 + 15) bits
#define SK_LEN      2176    // 1024 x 17 bits
#define CT_LEN      3840    // 1024 x (23 + 6) bits + 128 bytes
#define MSG_LEN     128     // n/8

static const UINT32 flags[2] = {
    SC_FLAG_MORE | SC_FLAG_0_SAMPLE_CDF,
    SC_FLAG_1_CSPRNG_USE_CALLBACK_RANDOM | SC_FLAG_1_CSPRNG_CHACHA
};

static int failures = 0;

#define CHECK(cond, ...) do {                                   \
    if (!(cond)) {                                              \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);    \
        fprintf(stderr, __VA_ARGS__);                           \
        fprintf(stderr, "\n");                                  \
        failures++;                                             \
    }                                                           \
} while (0)

// A deterministic entropy source (SplitMix64), so that failures reproduce.
static UINT64 entropy_state = 0x0123456789ABCDEFULL;
static void entropy_cb(size_t n, UINT8 *out)
{
    size_t i;
    for (i=0; i<n; i++) {
        UINT64 z = (entropy_state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        out[i] = (UINT8)(z ^ (z >> 31));
    }
}

static safecrypto_t *create(void)
{
    safecrypto_t *sc = safecrypto_create(SC_SCHEME_IBE_DLP, 1, flags);
    if (NULL == sc) {
        fprintf(stderr, "safecrypto_create failed\n");
        exit(EXIT_FAILURE);
    }
    return sc;
}

// Write an MSB-first bit field, as the packer does.
static void put_bits(UINT8 *buf, size_t pos, UINT32 value, size_t bits)
{
    size_t i;
    for (i=0; i<bits; i++) {
        size_t p = pos + i;
        UINT8 bit = (value >> (bits - 1 - i)) & 1;
        buf[p >> 3] = (buf[p >> 3] & ~(0x80 >> (p & 7))) | (bit << (7 - (p & 7)));
    }
}

static SINT32 decrypt(const UINT8 *sk, size_t sklen, const UINT8 *ct, size_t ctlen,
    UINT8 **pt, size_t *ptlen)
{
    safecrypto_t *sc = create();
    SINT32 r = safecrypto_secret_key(sc, sklen, sk);
    *pt = NULL;
    *ptlen = 0;
    if (SC_FUNC_SUCCESS == r) {
        r = safecrypto_private_decrypt(sc, ctlen, ct, ptlen, pt);
    }
    safecrypto_destroy(sc);
    return r;
}

static SINT32 load_pk(const UINT8 *pk, size_t pklen)
{
    safecrypto_t *sc = create();
    SINT32 r = safecrypto_public_key_load(sc, pk, pklen);
    safecrypto_destroy(sc);
    return r;
}

static SINT32 load_sk(const UINT8 *sk, size_t sklen)
{
    safecrypto_t *sc = create();
    SINT32 r = safecrypto_secret_key(sc, sklen, sk);
    safecrypto_destroy(sc);
    return r;
}

static SINT32 load_msk(const UINT8 *msk, size_t msklen)
{
    safecrypto_t *sc = create();
    SINT32 r = safecrypto_private_key_load(sc, msk, msklen);
    safecrypto_destroy(sc);
    return r;
}

int main(void)
{
    static const UINT8 id[] = "alice@example.test";
    const size_t idlen = sizeof(id) - 1;
    UINT8 *pk = NULL, *msk = NULL, *sk = NULL, *ct = NULL, *pt = NULL;
    size_t pklen = 0, msklen = 0, sklen = 0, ctlen = 0, ptlen = 0;
    UINT8 msg[MSG_LEN];
    UINT8 *buf;
    size_t i;
    safecrypto_t *sc;

    safecrypto_entropy_callback(entropy_cb);
    buf = calloc(1, 2 * MSK_LEN);

    // Key generation
    sc = create();
    CHECK(SC_FUNC_SUCCESS == safecrypto_keygen(sc), "keygen");
    CHECK(SC_FUNC_SUCCESS == safecrypto_public_key_encode(sc, &pk, &pklen), "pk encode");
    CHECK(SC_FUNC_SUCCESS == safecrypto_private_key_encode(sc, &msk, &msklen), "msk encode");
    safecrypto_destroy(sc);
    CHECK(PK_LEN == pklen, "pk length %zu", pklen);
    CHECK(MSK_LEN == msklen, "msk length %zu", msklen);
    if (failures) goto finish;

    // Extraction
    sc = create();
    CHECK(SC_FUNC_SUCCESS == safecrypto_private_key_load(sc, msk, msklen), "msk load");
    CHECK(SC_FUNC_SUCCESS == safecrypto_ibe_extract(sc, idlen, id, &sklen, &sk), "extract");
    safecrypto_destroy(sc);
    CHECK(SK_LEN == sklen, "sk length %zu", sklen);
    if (failures) goto finish;

    // Round trips
    for (i=0; i<4; i++) {
        size_t j;
        for (j=0; j<MSG_LEN; j++) msg[j] = (UINT8)(i * 31 + j * 7);
        sc = create();
        CHECK(SC_FUNC_SUCCESS == safecrypto_public_key_load(sc, pk, pklen), "pk load");
        free(ct);
        ct = NULL;
        ctlen = 0;
        CHECK(SC_FUNC_SUCCESS == safecrypto_ibe_public_encrypt(sc, idlen, id,
            MSG_LEN, msg, &ctlen, &ct), "encrypt");
        safecrypto_destroy(sc);
        CHECK(CT_LEN == ctlen, "ct length %zu", ctlen);
        CHECK(SC_FUNC_SUCCESS == decrypt(sk, sklen, ct, ctlen, &pt, &ptlen), "decrypt");
        CHECK(MSG_LEN == ptlen && 0 == memcmp(pt, msg, MSG_LEN), "round trip %zu", i);
        free(pt);
    }
    if (failures) goto finish;

    // Encryption needs a message of exactly n/8 bytes
    sc = create();
    safecrypto_public_key_load(sc, pk, pklen);
    {
        UINT8 *c2 = NULL;
        size_t c2len = 0;
        CHECK(SC_FUNC_FAILURE == safecrypto_ibe_public_encrypt(sc, idlen, id,
            MSG_LEN - 1, msg, &c2len, &c2), "encrypt accepted a short message");
        free(c2);
    }
    safecrypto_destroy(sc);

    // Ciphertexts of the wrong length, including the IBE-01 reproducer
    {
        static const UINT8 ibe01[8] = {0x00, 0x7f, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00};
        static const size_t lens[] = {0, 1, 7, 9, 104, 120, CT_LEN - 1, CT_LEN + 1, 2 * CT_LEN};
        CHECK(SC_FUNC_FAILURE == decrypt(sk, sklen, ibe01, sizeof(ibe01), &pt, &ptlen),
            "IBE-01 reproducer accepted");
        free(pt);
        for (i=0; i<sizeof(lens)/sizeof(lens[0]); i++) {
            UINT8 *c = calloc(1, lens[i] + 1);
            memcpy(c, ct, lens[i] < ctlen ? lens[i] : ctlen);
            CHECK(SC_FUNC_FAILURE == decrypt(sk, sklen, c, lens[i], &pt, &ptlen),
                "ciphertext of %zu bytes accepted", lens[i]);
            free(pt);
            free(c);
        }
    }

    // A ciphertext coefficient u[0] outside [-q/2, q/2]
    {
        UINT8 *c = malloc(ctlen);
        memcpy(c, ct, ctlen);
        put_bits(c, 0, (Q >> 1) + 1, 23);
        CHECK(SC_FUNC_FAILURE == decrypt(sk, sklen, c, ctlen, &pt, &ptlen),
            "ciphertext with u[0] = q/2 + 1 accepted");
        free(pt);
        memcpy(c, ct, ctlen);
        put_bits(c, 0, (UINT32)(-(SINT32)(Q >> 1) - 1) & 0x7FFFFF, 23);
        CHECK(SC_FUNC_FAILURE == decrypt(sk, sklen, c, ctlen, &pt, &ptlen),
            "ciphertext with u[0] = -q/2 - 1 accepted");
        free(pt);
        free(c);
    }

    // A caller-supplied output buffer that is too small
    {
        UINT8 small[8];
        UINT8 *to = small;
        size_t tolen = sizeof(small);
        sc = create();
        safecrypto_secret_key(sc, sklen, sk);
        CHECK(SC_FUNC_FAILURE == safecrypto_private_decrypt(sc, ctlen, ct, &tolen, &to),
            "decrypt into an 8-byte buffer accepted");
        safecrypto_destroy(sc);
    }

    // User secret keys of the wrong length
    {
        static const size_t lens[] = {0, 1, 8, 1000, SK_LEN - 1, SK_LEN + 1, 2 * SK_LEN};
        CHECK(SC_FUNC_SUCCESS == load_sk(sk, sklen), "valid sk rejected");
        for (i=0; i<sizeof(lens)/sizeof(lens[0]); i++) {
            memset(buf, 0, 2 * MSK_LEN);
            memcpy(buf, sk, lens[i] < sklen ? lens[i] : sklen);
            CHECK(SC_FUNC_FAILURE == load_sk(buf, lens[i]), "sk of %zu bytes accepted", lens[i]);
        }
    }

    // Public keys of the wrong length, out of range, or zero
    {
        static const size_t lens[] = {0, 1, 8, PK_LEN / 2, PK_LEN - 1, PK_LEN + 1, 2 * PK_LEN};
        CHECK(SC_FUNC_SUCCESS == load_pk(pk, pklen), "valid pk rejected");
        for (i=0; i<sizeof(lens)/sizeof(lens[0]); i++) {
            memset(buf, 0, 2 * MSK_LEN);
            memcpy(buf, pk, lens[i] < pklen ? lens[i] : pklen);
            CHECK(SC_FUNC_FAILURE == load_pk(buf, lens[i]), "pk of %zu bytes accepted", lens[i]);
        }
        memcpy(buf, pk, pklen);
        put_bits(buf, 0, Q, 23);
        CHECK(SC_FUNC_FAILURE == load_pk(buf, pklen), "pk with h[0] = q accepted");
        memcpy(buf, pk, pklen);
        put_bits(buf, 23 * (N_COEFF - 1), 0x7FFFFF, 23);
        CHECK(SC_FUNC_FAILURE == load_pk(buf, pklen), "pk with h[n-1] = 2^23 - 1 accepted");
        memset(buf, 0, pklen);
        CHECK(SC_FUNC_FAILURE == load_pk(buf, pklen), "all-zero pk accepted");
    }

    // Master private keys of the wrong length
    {
        static const size_t lens[] = {0, 1, 8, MSK_LEN / 2, MSK_LEN - 1, MSK_LEN + 1, 2 * MSK_LEN};
        for (i=0; i<sizeof(lens)/sizeof(lens[0]); i++) {
            memset(buf, 0, 2 * MSK_LEN);
            memcpy(buf, msk, lens[i] < msklen ? lens[i] : msklen);
            CHECK(SC_FUNC_FAILURE == load_msk(buf, lens[i]), "msk of %zu bytes accepted", lens[i]);
        }
    }

finish:
    free(buf);
    free(pk);
    free(msk);
    free(sk);
    free(ct);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return EXIT_FAILURE;
    }
    printf("func_dlp_ibe_robust: all checks passed\n");
    return EXIT_SUCCESS;
}
