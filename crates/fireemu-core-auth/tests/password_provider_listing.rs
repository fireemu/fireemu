//! Which accounts list a `password` provider (2026-12-06 project review M5): the lookup's
//! `providerUserInfo` and the Auth trigger events share `UserRecord::lists_password_provider`.

use fireemu_core_auth::mfa::TotpPolicy;
use fireemu_core_auth::store::{AuthStore, NewUser, Provider};
use fireemu_core_types::determinism::SplitMix64;
use fireemu_core_types::time::LogicalInstant;

#[test]
fn a_password_provider_needs_an_address_and_a_password_or_an_email_link() {
    let now = LogicalInstant::from_unix_seconds(1_788_004_860);
    let providers = [
        Provider::Password,
        Provider::EmailLink,
        Provider::Federated("google.com".to_owned()),
        Provider::Anonymous,
        Provider::Custom,
        Provider::Phone,
    ];
    for bits in 0_u8..8 {
        let (email, password, link) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
        for provider in &providers {
            let mut store = AuthStore::new("demo-app", SplitMix64::new(1), TotpPolicy::default());
            let uid = store
                .create_user(
                    NewUser {
                        email: email.then(|| "p@example.test".to_owned()),
                        email_verified: false,
                        provider: provider.clone(),
                    },
                    now,
                )
                .unwrap();
            if password {
                store.set_password(&uid, "hunter22", now).unwrap();
            }
            let mut user = store.user(&uid).unwrap().clone();
            user.provider = provider.clone();
            user.email_link_signin = link;
            assert_eq!(
                user.lists_password_provider(),
                email && (password || link || *provider == Provider::EmailLink),
                "email={email} password={password} link={link} provider={provider:?}"
            );
        }
    }
}
