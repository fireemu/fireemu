#include "femu_auth_internal.h"
#include "femu_auth_token_scan.h"
#include "femu_appcheck_text_out.h"
#include "femu_auth_tenant_scan.h"

/* How Auth writes and reads the tokens of a session (ID tokens, session cookies and legacy Identity Toolkit tokens),
 * and how it verifies a custom token signed by a service account the configuration trusts.
 *
 * Without `auth.idTokenSigning` a token is unsigned (`alg: none`, an empty signature), as the official emulator
 * writes it, and only such a token is read back. With `auth.idTokenSigning: session-rsa` the session draws one
 * RSA-2048 key the first time Auth is asked anything, signs every token with it under RS256, names it by `kid`, and
 * reads back only a token whose header names that algorithm and `kid` and whose signature that key made: an
 * unsigned token, another key's and a broken signature are all refused alike.
 *
 * The private key stays in the services structure: it is never logged, written to a file, exported or answered. It is
 * process state (store.rs `restore_into` 6403-6405: "The signer is process state shared by every copy"): a reset and
 * a restore keep it and its `kid`, as the reference daemon does.
 *
 * Reference: `crates/fireemu-core-auth/src/jwt.rs` (`decode_token` 726-778: the algorithm, then the `kid`, then a
 * non-empty signature checked by the signer; without a signer only `alg: none` with an empty signature), and
 * `crates/fireemu-adapter-http/src/signing.rs` (`RsaSigner`, 60-82: the `kid` is the first 8 bytes of SHA-256 of
 * the big-endian modulus in lower-case hex; ID tokens carry `typ: JWT`, session cookies and legacy tokens do not). */

bool auth_session_key_ensure(femu_services_t *svc) {
  if (femu_auth_session_sign_mode(svc->profile.id_token_signing_session_rsa, svc->auth_session_key_ready) != FEMU_AUTH_SIGN_REFUSE) return true;
  if (!femu_rsa2048_generate(&svc->auth_session_key)) return false;
  uint8_t n_be[FEMU_RSA2048_BYTES];
  uint8_t digest[32];
  femu_rsa2048_public_modulus(&svc->auth_session_key, n_be);
  femu_sha256(femu_slice_from_bytes(n_be, sizeof(n_be)), digest);
  _Static_assert(sizeof(svc->auth_session_kid) >= 17U, "The key identifier includes a terminator");
  femu_appcheck_hex(digest, 8U, (uint8_t *)svc->auth_session_kid, sizeof(svc->auth_session_kid));
  svc->auth_session_key_ready = true;
  return true;
}

bool auth_encode_session_jwt(const femu_services_t *svc,
                             bool typed,
                             femu_slice_t payload_json,
                             femu_arena_t *arena,
                             femu_slice_t *out) {
  /* A session configured to sign whose key could not be drawn issues nothing rather than an unsigned token. */
  uint32_t mode = femu_auth_session_sign_mode(svc->profile.id_token_signing_session_rsa, svc->auth_session_key_ready);
  if (mode == FEMU_AUTH_SIGN_REFUSE) return false;
  bool sign = mode == FEMU_AUTH_SIGN_RS256;
  femu_sbuf_t hb;
  femu_sbuf_init(&hb, arena, 64U);
  if (sign) {
    (void)femu_sbuf_puts(&hb, "{\"alg\":\"RS256\",\"kid\":\"");
    (void)femu_sbuf_puts(&hb, svc->auth_session_kid);
    (void)femu_sbuf_puts(&hb, typed ? "\",\"typ\":\"JWT\"}" : "\"}");
  } else {
    (void)femu_sbuf_puts(&hb, typed ? "{\"alg\":\"none\",\"typ\":\"JWT\"}" : "{\"alg\":\"none\"}");
  }
  femu_slice_t header_json, header_b64, payload_b64;
  if (!femu_sbuf_finish_arena(&hb, &header_json) ||
      femu_base64url_encode(header_json, arena, &header_b64) != FEMU_CRYPTO_OK ||
      femu_base64url_encode(payload_json, arena, &payload_b64) != FEMU_CRYPTO_OK) {
    return false;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, header_b64.len + payload_b64.len + 352U);
  (void)femu_sbuf_put(&b, header_b64.ptr, header_b64.len);
  (void)femu_sbuf_put_byte(&b, '.');
  (void)femu_sbuf_put(&b, payload_b64.ptr, payload_b64.len);
  femu_slice_t signing_input;
  if (!femu_sbuf_finish_arena(&b, &signing_input)) return false;
  femu_slice_t sig_b64 = femu_slice_from_bytes(NULL, 0U);
  if (sign) {
    uint8_t sig[FEMU_RSA2048_BYTES];
    if (!femu_rsa2048_sign_pkcs1_sha256(&svc->auth_session_key, signing_input, sig) ||
        femu_base64url_encode(femu_slice_from_bytes(sig, sizeof(sig)), arena, &sig_b64) != FEMU_CRYPTO_OK) {
      return false;
    }
  }
  femu_sbuf_t tb;
  femu_sbuf_init(&tb, arena, signing_input.len + sig_b64.len + 2U);
  (void)femu_sbuf_put(&tb, signing_input.ptr, signing_input.len);
  (void)femu_sbuf_put_byte(&tb, '.');
  if (sig_b64.len > 0U) (void)femu_sbuf_put(&tb, sig_b64.ptr, sig_b64.len);
  return femu_sbuf_finish_arena(&tb, out);
}

bool auth_decode_session_jwt(const femu_services_t *svc,
                             femu_slice_t tok,
                             femu_arena_t *arena,
                             femu_json_val_t *out_claims) {
  if (!svc->profile.id_token_signing_session_rsa) {
    /* `alg: none`, an empty signature and an object of claims; anything else, a signed token included, is refused. */
    femu_jwt_verified_t jv;
    if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) != FEMU_CRYPTO_OK ||
        !femu_auth_text_is(jv.alg.ptr, jv.alg.len, (const uint8_t *)"none", 4U) || jv.payload.kind != FEMU_JSON_OBJECT) {
      return false;
    }
    *out_claims = jv.payload;
    return true;
  }
  size_t d1, d2;
  if (!femu_auth_jwt_dots(tok.ptr, tok.len, &d1, &d2)) return false;
  femu_slice_t header_raw, payload_raw;
  femu_json_val_t header;
  if (femu_base64url_decode_ex(femu_slice_from_bytes(tok.ptr, d1), false, arena, &header_raw) != FEMU_CRYPTO_OK ||
      femu_json_parse(header_raw, arena, &header) != FEMU_JSON_OK || header.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  femu_slice_t alg = auth_json_str_member(&header, "alg");
  femu_slice_t sig_b64 = femu_slice_from_bytes(tok.ptr + d2 + 1U, tok.len - d2 - 1U);
  femu_slice_t kid = auth_json_str_member(&header, "kid");
  if (!svc->auth_session_key_ready || !femu_auth_text_is(alg.ptr, alg.len, (const uint8_t *)"RS256", 5U) ||
      !femu_auth_text_is(kid.ptr, kid.len, (const uint8_t *)svc->auth_session_kid, strlen(svc->auth_session_kid))) {
    return false;
  }
  femu_slice_t sig;
  if (femu_base64url_decode_ex(sig_b64, false, arena, &sig) != FEMU_CRYPTO_OK || sig.len == 0U) return false;
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&svc->auth_session_key, n_be);
  if (!femu_rsa2048_verify_pkcs1_sha256(n_be, femu_slice_from_bytes(tok.ptr, d2), sig)) return false;
  femu_json_val_t claims;
  if (femu_base64url_decode_ex(femu_slice_from_bytes(tok.ptr + d1 + 1U, d2 - d1 - 1U), false, arena, &payload_raw) !=
          FEMU_CRYPTO_OK ||
      femu_json_parse(payload_raw, arena, &claims) != FEMU_JSON_OK || claims.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  *out_claims = claims;
  return true;
}

/* --- Signed Custom Tokens --- */

/* The project a service-account address belongs to (`custom_token.rs`, `service_account_project`): the `<project>` of
 * `name@<project>.iam.gserviceaccount.com`, or the local part of the App Engine default
 * `<project>@appspot.gserviceaccount.com`. `false` for any other address. */
static bool auth_service_account_project(femu_slice_t address, femu_slice_t *out_project) {
  static const char kIam[] = ".iam.gserviceaccount.com";
  static const char kApp[] = "appspot.gserviceaccount.com";
  size_t at = femu_svc_find(address.ptr, 0U, address.len, (uint8_t)'@');
  uint32_t kind = femu_auth_service_account_kind(address.ptr, address.len, at, (const uint8_t *)kIam, sizeof(kIam) - 1U,
                                                 (const uint8_t *)kApp, sizeof(kApp) - 1U);
  if (kind == FEMU_AUTH_SA_IAM) {
    *out_project = femu_slice_from_bytes(address.ptr + at + 1U, address.len - at - 1U - (sizeof(kIam) - 1U));
  } else if (kind == FEMU_AUTH_SA_APPSPOT) {
    *out_project = femu_slice_from_bytes(address.ptr, at);
  }
  return kind != FEMU_AUTH_SA_NONE;
}

/* A base64url segment decoded as a JSON object (`decode_object`). */
static bool auth_decode_jwt_object(femu_slice_t b64, femu_arena_t *arena, femu_json_val_t *out) {
  femu_slice_t raw;
  bool parsed = femu_base64url_decode_ex(b64, false, arena, &raw) == FEMU_CRYPTO_OK &&
                femu_json_parse(raw, arena, out) == FEMU_JSON_OK;
  return femu_auth_record_readable(parsed, parsed && out->kind == FEMU_JSON_OBJECT);
}

const char *auth_verify_signed_custom_token(const femu_services_t *svc,
                                            femu_slice_t token,
                                            femu_slice_t project,
                                            femu_arena_t *arena,
                                            femu_json_val_t *out_claims) {
  static const char kFormat[] = "INVALID_CUSTOM_TOKEN : Invalid assertion format. 3 dot separated segments required.";
  static const char kInvalid[] = "INVALID_CUSTOM_TOKEN";
  size_t d1, d2;
  if (!femu_auth_jwt_dots(token.ptr, token.len, &d1, &d2)) return kFormat;
  femu_slice_t header_b64 = femu_slice_from_bytes(token.ptr, d1);
  femu_slice_t payload_b64 = femu_slice_from_bytes(token.ptr + d1 + 1U, d2 - d1 - 1U);
  femu_slice_t sig_b64 = femu_slice_from_bytes(token.ptr + d2 + 1U, token.len - d2 - 1U);
  /* The algorithm is judged before the signature's presence. */
  femu_json_val_t header, claims;
  if (!auth_decode_jwt_object(header_b64, arena, &header)) return kInvalid;
  femu_slice_t alg = auth_json_str_member(&header, "alg");
  if (!femu_auth_text_is(alg.ptr, alg.len, (const uint8_t *)"RS256", 5U)) return kInvalid;
  if (sig_b64.len == 0U) return "INVALID_CUSTOM_TOKEN : Missing signature.";
  if (!auth_decode_jwt_object(payload_b64, arena, &claims)) return kInvalid;
  femu_slice_t issuer = auth_json_str_member(&claims, "iss");
  if (issuer.ptr == NULL) return kInvalid;
  femu_slice_t sig;
  if (femu_base64url_decode_ex(sig_b64, false, arena, &sig) != FEMU_CRYPTO_OK) return kInvalid;
  femu_slice_t kid = auth_json_str_member(&header, "kid");
  femu_slice_t signing_input = femu_slice_from_bytes(token.ptr, d2);
  bool trusted_issuer = false;
  bool verified = false;
  for (size_t i = 0U; i < svc->profile.auth_custom_token_signer_count && !verified; i++) {
    const femu_profile_signer_key_t *k = &svc->profile.auth_custom_token_signers[i];
    if (!femu_slice_eq(k->service_account, issuer)) continue;
    trusted_issuer = true;
    /* A `kid` on both sides picks the key; a key or token without one is tried. */
    bool both = kid.ptr != NULL && k->kid.len > 0U;
    if (!femu_auth_signer_key_tried(kid.ptr != NULL, k->kid.len > 0U, both && femu_slice_eq(k->kid, kid))) continue;
    verified = femu_rsa_verify_pkcs1_sha256(k->n_be, k->e_be, signing_input, sig);
  }
  if (!trusted_issuer || !verified) return kInvalid;
  femu_slice_t issuer_project;
  if (!auth_service_account_project(issuer, &issuer_project) || !femu_slice_eq(issuer_project, project)) {
    return "CREDENTIAL_MISMATCH";
  }
  *out_claims = claims;
  return NULL;
}
