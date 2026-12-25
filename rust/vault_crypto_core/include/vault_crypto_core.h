#ifndef PVAULT_CRYPTO_CORE_H
#define PVAULT_CRYPTO_CORE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
uint32_t pvault_abi_version(void);
int32_t pvault_core_status(void);
int32_t pvault_random_bytes(uint8_t *out, size_t out_len);
int32_t pvault_derive_kek(const uint8_t *password, size_t password_len,
    const uint8_t *salt, size_t salt_len, uint8_t *out_key, size_t out_len);
int32_t pvault_aes256gcm_encrypt(const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len, const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len, uint8_t *output,
    size_t output_capacity, size_t *output_len);
int32_t pvault_aes256gcm_decrypt(const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len, const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext, size_t ciphertext_len, uint8_t *output,
    size_t output_capacity, size_t *output_len);
int32_t pvault_derive_category_key(const uint8_t *vault_key, size_t key_len,
    const uint8_t *context, size_t context_len, uint8_t *out_key, size_t out_len);
void pvault_zeroize(uint8_t *buffer, size_t len);
/* Envelope operations; caller owns every buffer. */
int32_t pvault_generate_dek(uint8_t *out_key, size_t out_len);
int32_t pvault_wrap_key(const uint8_t *kek, size_t kek_len,
    const uint8_t *nonce, size_t nonce_len, const uint8_t *aad, size_t aad_len,
    const uint8_t *dek, size_t dek_len, uint8_t *output,
    size_t output_capacity, size_t *output_len);
int32_t pvault_unwrap_key(const uint8_t *kek, size_t kek_len,
    const uint8_t *nonce, size_t nonce_len, const uint8_t *aad, size_t aad_len,
    const uint8_t *wrapped, size_t wrapped_len, uint8_t *output_dek,
    size_t output_len);
#ifdef __cplusplus
}
#endif
#endif
