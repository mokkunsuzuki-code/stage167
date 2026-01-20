// MIT License © 2025 Motohiro Suzuki
// Stage157B: ML-KEM (Kyber) wrapper for ctypes (Python)
//
// Exports (preferred):
//   qsp_mlkem_keypair(pk, sk)
//   qsp_mlkem_encaps(ct, ss, pk)
//   qsp_mlkem_decaps(ss, ct, sk)
//
// Backward compatible aliases:
//   qsp_mlkem_enc  -> qsp_mlkem_encaps
//   qsp_mlkem_dec  -> qsp_mlkem_decaps

#include <stdint.h>
#include <string.h>

// PQClean ML-KEM-768 clean API
#include "api.h"

// ---- size helpers (nice for Python) ----

int qsp_mlkem_publickeybytes(void) { return PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES; }
int qsp_mlkem_secretkeybytes(void) { return PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES; }
int qsp_mlkem_ciphertextbytes(void) { return PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES; }
int qsp_mlkem_sharedsecretbytes(void) { return PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES; }

// ---- core KEM ops ----

int qsp_mlkem_keypair(uint8_t *pk, uint8_t *sk) {
    return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);
}

// preferred names (Python expects these)
int qsp_mlkem_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    return PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pk);
}

int qsp_mlkem_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, sk);
}

// backward compatible aliases
int qsp_mlkem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    return qsp_mlkem_encaps(ct, ss, pk);
}

int qsp_mlkem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return qsp_mlkem_decaps(ss, ct, sk);
}
