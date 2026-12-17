/* C smoke test for the weightgate ABI. Built and run by tests/c_abi.rs. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "weightgate.h"

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)n + 1);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(buf); return NULL; }
    buf[n] = '\0';
    fclose(f);
    return buf;
}

/* JSON-escape a PEM (newlines) into a policy document. */
static char *policy_for(const char *pem) {
    size_t n = strlen(pem);
    char *esc = malloc(n * 2 + 1), *p = esc;
    for (size_t i = 0; i < n; i++) {
        if (pem[i] == '\n') { *p++ = '\\'; *p++ = 'n'; } else { *p++ = pem[i]; }
    }
    *p = '\0';
    const char *fmt = "{\"version\":1,\"trusted_keys\":[{\"id\":\"release\",\"pem\":\"%s\"}],"
                      "\"license\":{\"on_missing\":\"allow\"}}";
    char *out = malloc(strlen(fmt) + strlen(esc) + 1);
    sprintf(out, fmt, esc);
    free(esc);
    return out;
}

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); return 1; } } while (0)

int main(int argc, char **argv) {
    CHECK(argc == 2);
    char path[4096];
    const char *fx = argv[1];

    CHECK(strcmp(wg_version(), "0.1.0") == 0);

    snprintf(path, sizeof path, "%s/keys/p256.pub.pem", fx);
    char *pem = slurp(path);
    CHECK(pem != NULL);
    char *policy = policy_for(pem);

    char *err = NULL;
    wg_gate *gate = wg_gate_new(policy, &err);
    CHECK(gate != NULL && err == NULL);

    char model[4096], sig[4096];
    snprintf(model, sizeof model, "%s/models/dir-model", fx);
    snprintf(sig, sizeof sig, "%s/sigs/dir-model.p256.sig", fx);
    char *json = NULL;
    CHECK(wg_gate_check(gate, model, sig, &json) == WG_OK);
    CHECK(json != NULL && strstr(json, "\"outcome\":\"loaded\"") != NULL);
    wg_string_free(json);

    snprintf(sig, sizeof sig, "%s/sigs/tiny-llama.gguf.sig", fx);
    json = NULL;
    CHECK(wg_gate_check(gate, model, sig, &json) == WG_REFUSED);
    CHECK(strstr(json, "integrity_mismatch") != NULL);
    wg_string_free(json);

    /* Two-step receipt: token, message bytes, and a bad signature refused. */
    char *token = NULL;
    json = NULL;
    CHECK(wg_gate_check_for_receipt(gate, model, sig, "{\"app\":\"c\"}", &json, &token) == WG_REFUSED);
    CHECK(token != NULL);
    uint8_t *msg = NULL;
    size_t msg_len = 0;
    CHECK(wg_receipt_message(token, &msg, &msg_len) == WG_OK);
    CHECK(msg_len > 7 && memcmp(msg, "DSSEv1 ", 7) == 0);
    wg_bytes_free(msg, msg_len);
    uint8_t junk[8] = {0};
    char *receipt = NULL;
    CHECK(wg_receipt_finish(token, junk, sizeof junk, junk, sizeof junk, &receipt) == WG_ERR_RECEIPT);
    wg_string_free(receipt);
    wg_string_free(token);
    wg_string_free(json);
    CHECK(wg_receipt_message("not a token", &msg, &msg_len) == WG_ERR_ARG);

    CHECK(wg_gate_check(gate, NULL, sig, NULL) == WG_ERR_ARG);
    CHECK(wg_gate_new("{\"version\":1}", &err) == NULL && err != NULL);
    wg_string_free(err);

    wg_gate_free(gate);
    wg_gate_free(NULL);
    wg_string_free(NULL);
    free(policy);
    free(pem);
    puts("c smoke ok");
    return 0;
}
