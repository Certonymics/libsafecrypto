/*****************************************************************************
 * Copyright (C) Queen's University Belfast, ECIT, 2016                      *
 *                                                                           *
 * This file is part of libsafecrypto.                                       *
 *                                                                           *
 * This file is subject to the terms and conditions defined in the file      *
 * 'LICENSE', which is part of this source code package.                     *
 *****************************************************************************/

/*
 * Git commit information:
 *   Author: $SC_AUTHOR$
 *   Date:   $SC_DATE$
 *   Branch: $SC_BRANCH$
 *   Id:     $SC_IDENT$
 */

#include "packer.h"
#if defined(__linux__) || defined(_WIN32)
#include <arpa/inet.h>
#elif defined(__APPLE__)
#include <arpa/inet.h>
#include <libkern/OSByteOrder.h>
#define htobe64(x) OSSwapHostToBigInt64(x)
#define be64toh(x) OSSwapBigToHostInt64(x)
#else

uint32_t htonl(uint32_t hostlong)
{
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
    return hostlong;
#else
    return ((hostlong & 0xff        ) << 24) |
           ((hostlong & 0xff00      ) <<  8) |
           ((hostlong & 0xff0000UL  ) >>  8) |
           ((hostlong & 0xff000000UL) >> 24);
#endif
}

uint32_t ntohl(uint32_t netlong)
{
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
    return netlong;
#else
    return ((netlong & 0xff        ) << 24) |
           ((netlong & 0xff00      ) <<  8) |
           ((netlong & 0xff0000UL  ) >>  8) |
           ((netlong & 0xff000000UL) >> 24);
#endif
}

uint64_t htobe64(uint64_t hostlong)
{
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
    return hostlong;
#else
    return ((hostlong & 0xff                ) << 56) |
           ((hostlong & 0xff00              ) << 40) |
           ((hostlong & 0xff0000UL          ) << 24) |
           ((hostlong & 0xff000000UL        ) <<  8) |
           ((hostlong & 0xff00000000UL      ) >>  8) |
           ((hostlong & 0xff0000000000UL    ) >> 24) |
           ((hostlong & 0xff000000000000UL  ) >> 40) |
           ((hostlong & 0xff00000000000000UL) >> 56);
#endif
}

uint64_t be64toh(uint64_t netlong)
{
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
    return netlong;
#else
    return ((netlong & 0xff                ) << 56) |
           ((netlong & 0xff00              ) << 40) |
           ((netlong & 0xff0000UL          ) << 24) |
           ((netlong & 0xff000000UL        ) <<  8) |
           ((netlong & 0xff00000000UL      ) >>  8) |
           ((netlong & 0xff0000000000UL    ) >> 24) |
           ((netlong & 0xff000000000000UL  ) >> 40) |
           ((netlong & 0xff00000000000000UL) >> 56);
#endif
}

#endif



static SINT32 peek_bits(sc_packer_t *packer, UINT32 *value, size_t bits);
static SINT32 read_bits(sc_packer_t *packer, UINT32 *value, size_t bits);
static SINT32 write_bits(sc_packer_t *packer, UINT32 value, size_t bits);

#if USE_64BIT_PACKER == 1

#define HOST_PACKER_BITS          64
#define HOST_PACKER_BYTES         8
#define HOST_PACKER_BYTES_SHIFT   3

static inline UINT64 u8_to_host(void *network)
{
    UINT8 *unaligned = (UINT8*) network;
    UINT64 tmp;

    memcpy(&tmp, unaligned, sizeof(tmp));
    return be64toh(tmp);
}

static inline SINT32 host_to_u8(void *network, UINT64 host)
{
    UINT8 *unaligned = (UINT8*) network;

    host = htobe64(host);
    memcpy((UINT8 *) unaligned, &host, sizeof(host));
    return SC_FUNC_SUCCESS;
}

#else

#define HOST_PACKER_BITS          32
#define HOST_PACKER_BYTES         4
#define HOST_PACKER_BYTES_SHIFT   2

static inline UINT32 u8_to_host(void *network)
{
    UINT8 *unaligned = (UINT8*) network;
    UINT32 tmp;

    memcpy(&tmp, unaligned, sizeof(tmp));
    return ntohl(tmp);
}

static inline SINT32 host_to_u8(void *network, UINT32 host)
{
    UINT8 *unaligned = (UINT8*) network;

    host = htonl(host);
    memcpy((UINT8 *) unaligned, &host, sizeof(host));
    return SC_FUNC_SUCCESS;
}

#endif

static sc_packer_t * create(safecrypto_t *sc, sc_entropy_t *coder,
    size_t max_bits, const UINT8 *ibuffer, size_t ilen,
    UINT8 **obuffer, size_t *olen)
{
    (void) coder;
    SINT32 use_internal_buffer = (NULL == obuffer) || (0 == *olen);

    // Allocate the maximum number of bits rounded up to the nearest factor of 32/64
    size_t max_bytes;
    if (use_internal_buffer) {
        max_bytes = (max_bits + 7) >> 3;
        if (ilen > max_bytes) max_bytes = ilen;
        max_bytes = ((max_bytes + HOST_PACKER_BYTES - 1) >> HOST_PACKER_BYTES_SHIFT) << HOST_PACKER_BYTES_SHIFT;
    }
    else {
        // If the fixed length buffer is too small then return NULL
        max_bytes = *olen;
        if (NULL == *obuffer || ((max_bits + 7) >> 3) > *olen || ilen > *olen) {
            return NULL;
        }
    }

    // Create an instance of the packer
    sc_packer_t *packer = SC_MALLOC(sizeof(sc_packer_t));
    if (NULL == packer) {
        return NULL;
    }

    // Indicate if an external buffer is to be used
    packer->use_internal_buffer = use_internal_buffer;

    // Assign memory or the output buffer pointer to the packer
    if (use_internal_buffer) {
        packer->buffer = SC_MALLOC(max_bytes);
        if (NULL == packer->buffer) {
            SC_FREE(packer, sizeof(sc_packer_t));
            return NULL;
        }
    }
    else {
        packer->buffer = *obuffer;
    }

    // If the buffer is not to be filled from the input arguments then initialise
    // it as empty, otherwise the buffer should be filled and the 32-bit scratch
    // buffer initialised as empty.
    if (NULL == ibuffer || 0 == ilen) {
        packer->bits        = max_bytes << 3;
        packer->bits_left   = HOST_PACKER_BITS; // i.e. 32/64 bits left to fill
        packer->scratch     = 0;
        packer->head        = 0;
        packer->tail        = 0;
        packer->in_bits     = SIZE_MAX;
    }
    else {
        packer->bits        = max_bytes << 3;
        packer->bits_left   = 0; // i.e. empty
        packer->scratch     = 0;
        packer->head        = max_bytes;
        packer->tail        = 0;
        packer->in_bits     = ilen << 3; // reads past the input fail

        // Copy the input buffer
        memcpy(packer->buffer, ibuffer, ilen);
    }

    // Initialise the remaining variables
    packer->buffer_alloc = max_bytes;
    packer->sc           = sc;
    packer->peek         = peek_bits;
    packer->read         = read_bits;
    packer->write        = write_bits;
    packer->bits_in      = 0;
    packer->bits_out     = 0;

    return packer;
}

static SINT32 destroy(sc_packer_t **packer)
{
    if (NULL == packer) {
        return SC_FUNC_FAILURE;
    }

    sc_packer_t *l_packer = *packer;

    if (NULL == l_packer) {
        return SC_FUNC_FAILURE;
    }

    size_t max_bytes = l_packer->buffer_alloc;
    if (l_packer->use_internal_buffer && l_packer->buffer) {
        SC_FREE(l_packer->buffer, max_bytes);
    }
    SC_FREE(*packer, sizeof(sc_packer_t));

    return SC_FUNC_SUCCESS;
}

static SINT32 peek_bits(sc_packer_t *packer, UINT32 *value, size_t bits)
{
    *value = 0;

    if (0 == bits) {
        return SC_FUNC_SUCCESS;
    }

    size_t bits_left = packer->bits_left;
#if USE_64BIT_PACKER == 1
    UINT64 scratch   = packer->scratch;
#else
    UINT32 scratch   = packer->scratch;
#endif

    if (0 == bits_left) {
        if (packer->tail + HOST_PACKER_BYTES > packer->buffer_alloc) {
            return SC_FUNC_FAILURE;
        }
        scratch     = u8_to_host(packer->buffer + packer->tail);
        bits_left   = HOST_PACKER_BITS;
    }

    if (bits <= bits_left) {
       *value = scratch >> (bits_left - bits);
       return SC_FUNC_SUCCESS;
    }

    *value = scratch << (bits - bits_left);
    bits -= bits_left;
    if (packer->tail + HOST_PACKER_BYTES > packer->buffer_alloc) {
        return SC_FUNC_FAILURE;
    }
    scratch = u8_to_host(packer->buffer + packer->tail);
    *value |= scratch >> (HOST_PACKER_BITS - bits);
    return SC_FUNC_SUCCESS;
}

static SINT32 read_bits(sc_packer_t *packer, UINT32 *value, size_t bits)
{
    *value = 0;

    if (0 == bits) {
        return SC_FUNC_SUCCESS;
    }
    if (bits > 32) {
        return SC_FUNC_FAILURE;
    }

    // Reject a read that would consume bits beyond the end of the input.
    // The internal buffer is rounded up to a whole scratch word, so without
    // this a short input would silently decode as if zero-padded.
    if (packer->in_bits != SIZE_MAX &&
        bits > packer->in_bits - ((packer->tail << 3) - packer->bits_left)) {
        return SC_FUNC_FAILURE;
    }

    for(;;) {
        if (0 == packer->bits_left) {
            // Compare without subtracting, so that a buffer shorter than a
            // scratch word cannot underflow the bound
            if (packer->tail + HOST_PACKER_BYTES > packer->buffer_alloc) {
                return SC_FUNC_FAILURE;
            }

            packer->scratch     = u8_to_host(packer->buffer + packer->tail);
            packer->tail       += HOST_PACKER_BYTES;
            packer->head       -= HOST_PACKER_BYTES;
            packer->bits_left   = HOST_PACKER_BITS;
        }

        if (bits <= packer->bits_left) {
            *value |= packer->scratch >> (packer->bits_left - bits);
            packer->scratch &= ((SCRATCH_TYPE)1 << (packer->bits_left - bits)) - 1;
            packer->bits_left -= bits;
            packer->bits_out += bits;
            return SC_FUNC_SUCCESS;
        }

        *value |= packer->scratch << (bits - packer->bits_left);
        bits -= packer->bits_left;
        packer->bits_left = 0;
    }
}

static SINT32 write_bits(sc_packer_t *packer, UINT32 value, size_t bits)
{
    if (0 == bits) {
        return SC_FUNC_SUCCESS;
    }
    if (bits > 32) {
        return SC_FUNC_FAILURE;
    }

    // Verify that there is sufficient space in the output buffer to continue.
    // The bound is the allocation, not packer->bits: that counter grows with
    // every write (it reports the bits written), so it never stopped a write.
    if (packer->head + HOST_PACKER_BYTES > packer->buffer_alloc) {
        return SC_FUNC_FAILURE;
    }

    // Mask the value to exclude unwanted bits
    value &= 0xFFFFFFFF >> (32 - bits);

    packer->bits += bits;

    // If the number of bits to be written is less than that available in the
    // scratch buffer then write the data and return
    if (bits <= packer->bits_left) {
        packer->scratch   |= (SCRATCH_TYPE)value << (packer->bits_left - bits);
        packer->bits_left -= bits;
        packer->bits_in   += bits;
        return SC_FUNC_SUCCESS;
    }

    // Update the scratch buffer to fill it and update the input data
    if (packer->bits_left) {
        packer->scratch |= value >> (bits - packer->bits_left);
    }

    // Copy the 32/64-bit scratch buffer contents to the output buffer
    host_to_u8(packer->buffer + packer->head, packer->scratch);
    packer->head       += HOST_PACKER_BYTES;
    packer->bits_in    += bits;
    bits                = HOST_PACKER_BITS - bits + packer->bits_left;
    packer->scratch     = (SCRATCH_TYPE)value << bits;
    packer->bits_left   = bits;
    return SC_FUNC_SUCCESS;
}

static SINT32 flush(sc_packer_t *packer)
{
    // Flush any outstanding bits in the flash buffer to the output buffer
    if (packer->bits_left < HOST_PACKER_BITS) {
        UINT8 tmp[HOST_PACKER_BYTES];
        size_t num_bytes = (HOST_PACKER_BITS - packer->bits_left + 7) >> 3;
        packer->bits_out += num_bytes << 3;

        if (packer->head > packer->buffer_alloc ||
            num_bytes > packer->buffer_alloc - packer->head) {
            return SC_FUNC_FAILURE;
        }

        // Write only the bytes that hold data: a whole scratch word could
        // run past the end of the buffer
        host_to_u8(tmp, packer->scratch);
        memcpy(packer->buffer + packer->head, tmp, num_bytes);
        packer->head       += num_bytes;
        packer->scratch     = 0;
        packer->bits_left   = HOST_PACKER_BITS;
    }

    return SC_FUNC_SUCCESS;
}

static size_t is_data_avail(sc_packer_t *packer)
{
    return packer->tail + HOST_PACKER_BYTES <= packer->buffer_alloc;
}

static size_t get_bits(sc_packer_t *packer)
{
    return packer->bits;
}

static SINT32 get_buffer(sc_packer_t *packer, UINT8 **buffer, size_t *len)
{
    // Flush the buffer
    if (SC_FUNC_FAILURE == flush(packer)) {
        return SC_FUNC_FAILURE;
    }

    // Assign the output buffer arguments
    *buffer = packer->buffer;
    *len    = packer->head;

    if (packer->use_internal_buffer) {
        // Allocate resources for a new buffer of the same size; the caller
        // now owns the old one
        packer->buffer = SC_MALLOC(packer->buffer_alloc);
        if (NULL == packer->buffer) {
            return SC_FUNC_FAILURE;
        }
    }

    packer->bits_left  = HOST_PACKER_BITS;
    packer->scratch    = 0;
    packer->head       = 0;
    packer->tail       = 0;

    return SC_FUNC_SUCCESS;
}

SINT32 encode(sc_packer_t *packer, UINT32 value, size_t bits)
{
    return packer->write(packer, value, bits);
}

SINT32 push(sc_packer_t *packer, UINT32 value, size_t bits)
{
    return write_bits(packer, value, bits);
}

SINT32 decode(sc_packer_t *packer, UINT32 *value, size_t bits)
{
    return packer->read(packer, value, bits);
}

SINT32 pull(sc_packer_t *packer, UINT32 *value, size_t bits)
{
    return read_bits(packer, value, bits);
}

UINT8* get_write_ptr(sc_packer_t *packer)
{
    return packer->buffer + packer->head;
}

SINT32 reset_io_count(sc_packer_t *packer)
{
    packer->bits_in = 0;
    packer->bits_out = 0;
    return SC_FUNC_SUCCESS;
}

SINT32 get_bits_in(sc_packer_t *packer)
{
    return packer->bits_in;
}

SINT32 get_bits_out(sc_packer_t *packer)
{
    return packer->bits_out;
}

utils_entropy_t utils_entropy = {
    create, destroy, encode, decode, push, pull, flush, is_data_avail, get_bits, get_buffer, get_write_ptr,
    reset_io_count, get_bits_in, get_bits_out
};


