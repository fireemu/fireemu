//! A refresh session keeps every claim its sign-in accepted (2026-12-06 project review M2).
//!
//! Sign-in inserts Blocking Auth `sessionClaims` with the Functions SDK reserved-name list,
//! which is narrower than the Admin SDK list (`email`, `sub` and the empty name pass). The
//! refresh must accept exactly what issuance accepted, or every refresh of such a session
//! answers `INVALID_REFRESH_TOKEN` and client SDKs sign the user out after an hour.

use fireemu_core_auth::claims::{
    ClaimValue, CustomClaims, BLOCKING_RESPONSE_RESERVED_CLAIM_NAMES, RESERVED_CLAIM_NAMES,
};
use fireemu_core_auth::mfa::TotpPolicy;
use fireemu_core_auth::store::{AuthStore, NewUser};
use fireemu_core_types::determinism::SplitMix64;
use fireemu_core_types::time::LogicalInstant;
use proptest::prelude::*;

fn signed_in_store() -> (AuthStore, fireemu_core_auth::store::LocalId, LogicalInstant) {
    let mut store = AuthStore::new("demo-app", SplitMix64::new(7), TotpPolicy::default());
    let now = LogicalInstant::from_unix_seconds(1_788_004_860);
    let uid = store
        .create_user(NewUser::email("person@example.test"), now)
        .unwrap();
    (store, uid, now)
}

fn refreshed_custom_claims(claims: CustomClaims) -> Result<CustomClaims, String> {
    let (mut store, uid, now) = signed_in_store();
    let token = store
        .issue_refresh_session(&uid, now, None, claims, None)
        .unwrap();
    let session = store.refresh_session(&token).unwrap().clone();
    let later = LogicalInstant::from_unix_seconds(1_788_004_860 + 3_600);
    store
        .id_token_claims_for_session(&session, later)
        .map(|claims| claims.custom)
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn session_claims_with_admin_reserved_names_survive_refresh() {
    let mut claims = CustomClaims::default();
    for name in [
        "email",
        "email_verified",
        "sub",
        "phone_number",
        "identities",
        "sign_in_provider",
        "",
    ] {
        claims
            .insert_blocking_response(name, ClaimValue::String(format!("session-{name}")))
            .unwrap();
    }
    claims
        .insert_blocking_response("tier", ClaimValue::String("gold".to_owned()))
        .unwrap();
    let refreshed = refreshed_custom_claims(claims.clone()).expect("refresh accepted");
    assert_eq!(refreshed.entries(), claims.entries());
}

#[test]
fn a_session_without_claims_refreshes_with_none() {
    let refreshed = refreshed_custom_claims(CustomClaims::default()).unwrap();
    assert!(refreshed.entries().is_empty());
}

fn claim_name() -> impl Strategy<Value = String> {
    prop_oneof![
        proptest::sample::select(RESERVED_CLAIM_NAMES).prop_map(str::to_owned),
        proptest::sample::select(BLOCKING_RESPONSE_RESERVED_CLAIM_NAMES).prop_map(str::to_owned),
        Just(String::new()),
        "[a-z_]{1,12}",
    ]
}

proptest! {
    /// Whatever a Blocking Auth response may put into a session, its refresh accepts and
    /// carries unchanged; what it may not put there never reaches a session.
    #[test]
    fn refresh_accepts_every_session_claim_issuance_accepted(
        entries in proptest::collection::vec((claim_name(), any::<i32>()), 0..8)
    ) {
        let mut claims = CustomClaims::default();
        for (name, value) in &entries {
            let accepted = claims
                .insert_blocking_response(name, ClaimValue::Int(i64::from(*value)))
                .is_ok();
            prop_assert_eq!(
                accepted,
                !BLOCKING_RESPONSE_RESERVED_CLAIM_NAMES.contains(&name.as_str())
            );
        }
        let refreshed = refreshed_custom_claims(claims.clone());
        prop_assert!(refreshed.is_ok(), "{:?}", refreshed);
        let refreshed = refreshed.unwrap();
        prop_assert_eq!(refreshed.entries(), claims.entries());
    }
}
