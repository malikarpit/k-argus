#include "blake3.h"

int kargus_d06_blake3(const unsigned char *input, size_t input_len,
                      unsigned char output[BLAKE3_OUT_LEN]) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, input, input_len);
    blake3_hasher_finalize(&hasher, output, BLAKE3_OUT_LEN);
    return 0;
}
