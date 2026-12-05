//! Regression tests for critical authentication mutation gaps.

use fireemu_core_auth::jwt::{
    base64url_decode, base64url_encode, encode_unsigned,
    verify_firestore_rules_token_of_removed_tenant, IdTokenSigner, SignatureCheckedToken,
    TokenAcceptance,
};
use fireemu_core_auth::mfa::{
    ImportedFactorError, MfaState, PendingSignInContext, PendingSignInCredentials, TotpFactor,
    TotpPolicy, TotpSecret, MAX_FACTORS_PER_USER,
};
use fireemu_core_auth::store::{AuthStore, NewUser, RemovedTenantEpochs};
use fireemu_core_auth::totp::{time_step, TotpParams};
use fireemu_core_types::determinism::SplitMix64;
use fireemu_core_types::time::LogicalInstant;
use proptest::prelude::*;

fn factor(id: &str, step: Option<u64>) -> TotpFactor {
    TotpFactor {
        mfa_enrollment_id: id.into(),
        display_name: None,
        secret: TotpSecret::new(vec![1, 2, 3]),
        enrolled_at: LogicalInstant::UNIX_EPOCH,
        last_accepted_step: step,
    }
}

proptest! {
    #[test]
    fn base64url_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        prop_assert_eq!(base64url_decode(&base64url_encode(&bytes)).unwrap(), bytes);
    }
}

#[test]
fn base64url_rejects_one_mod_four() {
    assert!(base64url_decode("A").is_err());
    assert!(base64url_decode("AAAAA").is_err());
    assert_eq!(base64url_decode("AA").unwrap(), vec![0]);
}

struct Signer;
impl IdTokenSigner for Signer {
    fn alg(&self) -> &'static str {
        "test"
    }
    fn kid(&self) -> &'static str {
        "key"
    }
    fn sign(&self, _: &[u8]) -> Vec<u8> {
        Vec::new()
    }
    fn verify(&self, _: &[u8], _: &[u8]) -> bool {
        true
    }
    fn public_jwk_json(&self) -> String {
        String::new()
    }
}

#[test]
fn unsigned_signature_reuse_and_debug_output() {
    let mut store = AuthStore::new("demo-app", SplitMix64::new(1), TotpPolicy::default());
    let now = LogicalInstant::from_unix_seconds(1000);
    let uid = store
        .create_user(NewUser::email("a@example.test"), now)
        .unwrap();
    let token = encode_unsigned(&store.id_token_claims(&uid, None, now).unwrap());
    let checked = SignatureCheckedToken::decode(&token, &store).unwrap();
    assert!(checked.can_reuse_signature_for(&token, &store));
    assert!(!checked.can_reuse_signature_for("other", &store));
    assert_eq!(format!("{checked:?}"), "SignatureCheckedToken { .. }");
    let signer: &dyn IdTokenSigner = &Signer;
    assert_eq!(format!("{signer:?}"), "IdTokenSigner(test kid key)");
}

#[test]
fn removed_tenant_epoch_depends_on_matching_project_epoch() {
    let mut store = AuthStore::new("demo-app", SplitMix64::new(1), TotpPolicy::default());
    let now = LogicalInstant::from_unix_seconds(1000);
    let uid = store
        .create_user(NewUser::email("a@example.test"), now)
        .unwrap();
    let mut claims = store.id_token_claims(&uid, None, now).unwrap();
    claims.firebase.tenant = Some("tenant".into());
    claims.firebase.fireemu_session_epoch = Some("tenant-epoch".into());
    let token = encode_unsigned(&claims);
    let matching = RemovedTenantEpochs {
        project: None,
        tenant: Some("tenant-epoch".into()),
    };
    // A store without a lifecycle epoch has no project epoch to match, so the removed-tenant epochs
    // are not applied to it: this case pins that a project mismatch never widens acceptance. The
    // case that pins the tenant epoch itself is `wrong` below.
    let mismatching = RemovedTenantEpochs {
        project: Some("old-project".into()),
        tenant: Some("different".into()),
    };
    assert!(verify_firestore_rules_token_of_removed_tenant(
        &token,
        &store,
        now,
        TokenAcceptance::Verified,
        None,
        Some(&matching)
    )
    .is_ok());
    assert!(verify_firestore_rules_token_of_removed_tenant(
        &token,
        &store,
        now,
        TokenAcceptance::Verified,
        None,
        Some(&mismatching)
    )
    .is_ok());
    let wrong = RemovedTenantEpochs {
        project: None,
        tenant: Some("different".into()),
    };
    assert!(verify_firestore_rules_token_of_removed_tenant(
        &token,
        &store,
        now,
        TokenAcceptance::Verified,
        None,
        Some(&wrong)
    )
    .is_err());
}

#[test]
fn factor_limit_rebinding_and_replay_reset() {
    let mut state = MfaState::default();
    let factors: Vec<_> = (0..MAX_FACTORS_PER_USER)
        .map(|i| factor(&format!("id-{i}"), Some(3)))
        .collect();
    state.import_factors(factors.clone(), vec![]).unwrap();
    assert!(state.has_factor("id-0"));
    assert!(!state.has_factor("absent"));
    let mut too_many = factors.clone();
    too_many.push(factor("extra", None));
    assert_eq!(
        state.import_factors(too_many, vec![]),
        Err(ImportedFactorError::TooMany)
    );
    assert_eq!(
        ImportedFactorError::TooMany.to_string(),
        "an imported account has more than 5 second factors"
    );
    let live = state.clone();
    state.detach_totp_secrets();
    assert_eq!(state.rebind_totp_secrets(&live), 0);
    assert_eq!(
        state.totp_factors()[0].secret.expose_for_enrollment(),
        &[1, 2, 3]
    );
    assert_eq!(state.rebind_totp_secrets(&MfaState::default()), 0);
    state.reset_replay_state_for_test();
    assert!(state
        .totp_factors()
        .iter()
        .all(|f| f.last_accepted_step.is_none()));
    let mut subset = MfaState::default();
    subset
        .import_factors(vec![factor("id-1", Some(5))], vec![])
        .unwrap();
    state.detach_totp_secrets();
    assert_eq!(state.rebind_totp_secrets(&subset), MAX_FACTORS_PER_USER - 1);
    assert_eq!(state.totp_factors()[0].mfa_enrollment_id, "id-1");
    subset.detach_totp_secrets();
    state.detach_totp_secrets();
    assert_eq!(state.rebind_totp_secrets(&subset), 1);
    assert_eq!(state.totp_factors(), []);
}

#[test]
fn pending_credentials_getters_and_context_preserve_values() {
    let credentials = PendingSignInCredentials::new(
        Some("access".into()),
        Some("identity".into()),
        Some("refresh".into()),
    );
    assert_eq!(credentials.access_token(), Some("access"));
    assert_eq!(credentials.id_token(), Some("identity"));
    assert_eq!(credentials.refresh_token(), Some("refresh"));
    let debug = format!("{credentials:?}");
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains("identity"));
    let empty = PendingSignInCredentials::default();
    assert_eq!(
        (
            empty.access_token(),
            empty.id_token(),
            empty.refresh_token()
        ),
        (None, None, None)
    );
    assert!(PendingSignInContext::new(None, true, None).is_new_user());
    assert!(!PendingSignInContext::new(None, false, None).is_new_user());
}

#[test]
fn time_step_clamps_nonpositive_time_and_zero_period() {
    let normal = TotpParams {
        period_seconds: 30,
        digits: 6,
    };
    let zero = TotpParams {
        period_seconds: 0,
        digits: 6,
    };
    assert_eq!(time_step(&normal, LogicalInstant::from_unix_seconds(-1)), 0);
    assert_eq!(time_step(&normal, LogicalInstant::from_unix_seconds(60)), 2);
    assert_eq!(time_step(&zero, LogicalInstant::from_unix_seconds(60)), 0);
}

#[test]
fn has_factor_matches_phone_factors_by_exact_id() {
    let mut state = MfaState::default();
    let phone = fireemu_core_auth::mfa::PhoneFactor {
        mfa_enrollment_id: "phone-1".into(),
        display_name: None,
        phone_number: "+15555550100".into(),
        enrolled_at: LogicalInstant::UNIX_EPOCH,
    };
    state.import_factors(vec![], vec![phone]).unwrap();
    assert!(state.has_factor("phone-1"));
    assert!(!state.has_factor("phone-2"));
}

#[test]
fn decode_token_rejects_mismatched_kid_and_empty_or_invalid_signature() {
    use fireemu_core_auth::jwt::{decode_token, JwtError};

    struct CheckingSigner;
    impl IdTokenSigner for CheckingSigner {
        fn alg(&self) -> &'static str {
            "RS256"
        }
        fn kid(&self) -> &'static str {
            "expected-kid"
        }
        fn sign(&self, input: &[u8]) -> Vec<u8> {
            input.iter().rev().copied().collect()
        }
        fn verify(&self, input: &[u8], signature: &[u8]) -> bool {
            let expected: Vec<u8> = input.iter().rev().copied().collect();
            signature == expected
        }
        fn public_jwk_json(&self) -> String {
            String::new()
        }
    }

    struct PermissiveRs256Signer;
    impl IdTokenSigner for PermissiveRs256Signer {
        fn alg(&self) -> &'static str {
            "RS256"
        }
        fn kid(&self) -> &'static str {
            "expected-kid"
        }
        fn sign(&self, _: &[u8]) -> Vec<u8> {
            vec![1]
        }
        fn verify(&self, _: &[u8], _: &[u8]) -> bool {
            true
        }
        fn public_jwk_json(&self) -> String {
            String::new()
        }
    }

    let signer = CheckingSigner;
    let payload_b64 = base64url_encode(br#"{"sub":"u1"}"#);

    // Valid signature + matching kid succeeds.
    let good_header = base64url_encode(br#"{"alg":"RS256","kid":"expected-kid","typ":"JWT"}"#);
    let good_input = format!("{good_header}.{payload_b64}");
    let good_sig = base64url_encode(&signer.sign(good_input.as_bytes()));
    let good_token = format!("{good_input}.{good_sig}");
    assert!(decode_token(&good_token, Some(&signer)).is_ok());

    // Valid signature but different kid must fail with UnknownKeyId.
    let wrong_kid_header = base64url_encode(br#"{"alg":"RS256","kid":"other-kid","typ":"JWT"}"#);
    let wrong_kid_input = format!("{wrong_kid_header}.{payload_b64}");
    let wrong_kid_sig = base64url_encode(&signer.sign(wrong_kid_input.as_bytes()));
    let wrong_kid_token = format!("{wrong_kid_input}.{wrong_kid_sig}");
    assert_eq!(
        decode_token(&wrong_kid_token, Some(&signer)).unwrap_err(),
        JwtError::UnknownKeyId
    );

    // Empty signature segment must fail with BadSignature even if a signer would otherwise accept.
    let empty_sig_token = format!("{good_input}.");
    assert_eq!(
        decode_token(&empty_sig_token, Some(&signer)).unwrap_err(),
        JwtError::BadSignature
    );
    // Also verify empty signature against a permissive signer that returns true from verify().
    assert_eq!(
        decode_token(&empty_sig_token, Some(&PermissiveRs256Signer)).unwrap_err(),
        JwtError::BadSignature
    );

    // Non-empty wrong signature must fail with BadSignature.
    let bad_sig_token = format!("{good_input}.{}", base64url_encode(b"tampered"));
    assert_eq!(
        decode_token(&bad_sig_token, Some(&signer)).unwrap_err(),
        JwtError::BadSignature
    );
}

#[test]
fn validate_token_claims_enforces_sub_presence_and_exp_leeway_boundary() {
    use fireemu_core_auth::jwt::{verify_id_token_decoded_with_leeway, JwtError};

    let mut store = AuthStore::new("demo-app", SplitMix64::new(7), TotpPolicy::default());
    let issued_at = LogicalInstant::from_unix_seconds(1_000);
    let uid = store
        .create_user(NewUser::email("boundary@example.test"), issued_at)
        .unwrap();
    let claims = store.id_token_claims(&uid, None, issued_at).unwrap();
    let exp = claims.exp;
    let token = encode_unsigned(&claims);

    // At exp + leeway - 1, token is still valid.
    let leeway = 30;
    assert!(verify_id_token_decoded_with_leeway(
        &token,
        &store,
        LogicalInstant::from_unix_seconds(exp + leeway - 1),
        leeway,
    )
    .is_ok());

    // At exactly exp + leeway, token is expired (`now_secs >= exp.saturating_add(leeway_seconds)`).
    assert_eq!(
        verify_id_token_decoded_with_leeway(
            &token,
            &store,
            LogicalInstant::from_unix_seconds(exp + leeway),
            leeway,
        )
        .unwrap_err(),
        JwtError::Expired
    );

    // A token missing `sub` must be rejected as Malformed.
    let header_b64 = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload_without_sub = format!(
        r#"{{"iss":"https://securetoken.google.com/demo-app","aud":"demo-app","iat":1000,"auth_time":1000,"exp":{exp},"firebase":{{"identities":{{}},"sign_in_provider":"password"}}}}"#
    );
    let no_sub_token = format!(
        "{header_b64}.{}.",
        base64url_encode(payload_without_sub.as_bytes())
    );
    assert_eq!(
        verify_id_token_decoded_with_leeway(&no_sub_token, &store, issued_at, 0).unwrap_err(),
        JwtError::Malformed
    );
}
