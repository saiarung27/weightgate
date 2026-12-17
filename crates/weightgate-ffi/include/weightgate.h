/*
 * weightgate: verify OpenSSF-signed AI models on the device before loading.
 *
 * Link with libweightgate_ffi (.a for iOS/static, .so for Android/JNI).
 *
 * Conventions
 *   - Strings passed in are NUL-terminated UTF-8. Paths are file-system
 *     paths in UTF-8.
 *   - Strings returned through `char **out` parameters are owned by the
 *     caller and must be released with wg_string_free(). Output pointers may
 *     be NULL if the caller does not want that output. Initialize outputs
 *     to NULL: an output the call does not set is left unchanged.
 *   - A wg_gate is immutable once created and safe to share across threads.
 *   - Only WG_OK means "load the model". Every other value means do not.
 */
#ifndef WEIGHTGATE_H
#define WEIGHTGATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The model passed every check: load it. */
#define WG_OK 0
/* The model was refused: do not load it. The result JSON says why. */
#define WG_REFUSED 1
/* A required argument was NULL, not UTF-8, or not valid JSON. */
#define WG_ERR_ARG (-1)
/* An internal error was caught (a bug; please report it). */
#define WG_ERR_PANIC (-2)
/* A receipt was required but could not be signed. Do not load. */
#define WG_ERR_RECEIPT (-3)

typedef struct WgGate wg_gate;

/*
 * Signs receipts with a platform key (iOS Secure Enclave via
 * SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256), Android
 * Keystore "SHA256withECDSA"). The key must be ECDSA P-256.
 *
 * `sign` writes the signature of `msg` (DER, or raw 64-byte r||s) into
 * `out` (capacity `out_cap`, 256 bytes are provided), sets `*out_len` and
 * returns 0. Any other return value is a failure.
 */
typedef struct WgSigner {
    void *ctx;
    const uint8_t *spki_der; /* DER SubjectPublicKeyInfo of the P-256 key */
    size_t spki_der_len;
    int32_t (*sign)(void *ctx, const uint8_t *msg, size_t msg_len,
                    uint8_t *out, size_t out_cap, size_t *out_len);
} wg_signer;

/* Library version, e.g. "0.1.0". Static storage; do not free. */
const char *wg_version(void);

/*
 * Creates a gate from a JSON policy (see examples/policy.json). Returns NULL
 * on error; if `err_out` is not NULL it receives a message.
 */
wg_gate *wg_gate_new(const char *policy_json, char **err_out);

/* Frees a gate. NULL is ignored. */
void wg_gate_free(wg_gate *gate);

/*
 * Verifies `model_path` (file or folder) against `signature_path`.
 * Returns WG_OK, WG_REFUSED, or a negative error. `result_json_out`
 * receives {"outcome":"loaded","report":{...}} or
 * {"outcome":"refused","code":"...","detail":"..."}.
 */
int32_t wg_gate_check(const wg_gate *gate, const char *model_path,
                      const char *signature_path, char **result_json_out);

/*
 * Like wg_gate_check, and also signs a receipt of the decision (refusals
 * included). `context_json` is NULL or a JSON object of string values that
 * is recorded in the receipt (do not put personal data in it). Returns
 * WG_ERR_RECEIPT if the receipt cannot be signed; then no receipt is
 * returned and the model must not be loaded.
 */
int32_t wg_gate_check_and_sign(const wg_gate *gate, const char *model_path,
                               const char *signature_path,
                               const char *context_json,
                               const wg_signer *signer,
                               char **result_json_out,
                               char **receipt_json_out);

/*
 * Two-step receipts, for platform keys that can't sign inside a callback
 * (for example behind a biometric prompt):
 *   1. wg_gate_check_for_receipt: verdict + opaque pending token
 *   2. wg_receipt_message: the bytes to sign (ECDSA P-256 / SHA-256)
 *   3. wg_receipt_finish: the platform signature -> signed receipt
 * Returns like wg_gate_check (WG_OK / WG_REFUSED), or WG_ERR_RECEIPT if no
 * receipt body could be built.
 */
int32_t wg_gate_check_for_receipt(const wg_gate *gate, const char *model_path,
                                  const char *signature_path,
                                  const char *context_json,
                                  char **result_json_out,
                                  char **pending_token_out);

/* The bytes to sign. Free with wg_bytes_free(*msg_out, *len_out). */
int32_t wg_receipt_message(const char *pending_token, uint8_t **msg_out,
                           size_t *len_out);

/* Frees bytes returned by wg_receipt_message. NULL is ignored. */
void wg_bytes_free(uint8_t *p, size_t len);

/*
 * Finishes a pending receipt. `signature` (DER or raw r||s) must verify
 * under `spki_der` (DER SubjectPublicKeyInfo, P-256); checked here. Returns
 * WG_OK and the envelope JSON, or WG_ERR_RECEIPT with the reason.
 */
int32_t wg_receipt_finish(const char *pending_token, const uint8_t *spki_der,
                          size_t spki_der_len, const uint8_t *signature,
                          size_t signature_len, char **receipt_json_out);

/*
 * Verifies a receipt against a PEM public key. Returns WG_OK if it verifies,
 * WG_REFUSED if it does not, WG_ERR_ARG for bad input.
 */
int32_t wg_receipt_verify(const char *receipt_json, const char *public_key_pem,
                          char **result_json_out);

/* Frees a string returned by this library. NULL is ignored. */
void wg_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* WEIGHTGATE_H */
