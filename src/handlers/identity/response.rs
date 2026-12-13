use serde::Serialize;
use serde_json::{json, Value};

use crate::models::user::{User, UserDecryption};

#[derive(Serialize)]
pub(super) struct TokenResponse {
    access_token: String,
    expires_in: i64,
    token_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    scope: &'static str,
}

impl TokenResponse {
    pub(super) fn bearer(
        access_token: String,
        expires_in: i64,
        refresh_token: Option<String>,
        scope: &'static str,
    ) -> Self {
        Self {
            access_token,
            expires_in,
            token_type: "Bearer",
            refresh_token,
            scope,
        }
    }
}

// The identity envelope is PascalCase. Account keys and decryption options use camelCase.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct LoginResponse<'a> {
    #[serde(flatten)]
    tokens: TokenResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<&'a str>,
    private_key: Option<&'a str>,
    kdf: i32,
    kdf_iterations: i32,
    kdf_memory: Option<i32>,
    kdf_parallelism: Option<i32>,
    force_password_reset: bool,
    account_keys: Option<Value>,
    user_decryption_options: UserDecryptionOptions<'a>,
    #[serde(flatten)]
    password: Option<PasswordLoginFields>,
}

impl<'a> LoginResponse<'a> {
    pub(super) fn password(
        tokens: TokenResponse,
        user: &'a User,
        two_factor_token: Option<String>,
    ) -> Self {
        Self::new(
            tokens,
            user,
            (!user.key.is_empty()).then_some(user.key.as_str()),
            Some(PasswordLoginFields {
                master_password_policy: MASTER_PASSWORD_POLICY,
                two_factor_token,
            }),
        )
    }

    pub(super) fn api_key(tokens: TokenResponse, user: &'a User) -> Self {
        Self::new(tokens, user, Some(&user.key), None)
    }

    fn new(
        tokens: TokenResponse,
        user: &'a User,
        key: Option<&'a str>,
        password: Option<PasswordLoginFields>,
    ) -> Self {
        let private_key = (!user.private_key.is_empty()).then_some(user.private_key.as_str());
        let account_keys = private_key.map(|private_key| {
            json!({
                "publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": private_key,
                    "publicKey": user.public_key,
                    "signedPublicKey": null,
                    "object": "publicKeyEncryptionKeyPair",
                },
                "securityState": null,
                "signatureKeyPair": null,
                "object": "privateKeys",
            })
        });
        let decryption = UserDecryption::for_user(user);

        Self {
            tokens,
            key,
            private_key,
            kdf: user.kdf_type,
            kdf_iterations: user.kdf_iterations,
            kdf_memory: user.kdf_memory,
            kdf_parallelism: user.kdf_parallelism,
            force_password_reset: false,
            account_keys,
            user_decryption_options: UserDecryptionOptions {
                has_master_password: decryption.has_master_password(),
                decryption,
                object: "userDecryptionOptions",
            },
            password,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserDecryptionOptions<'a> {
    has_master_password: bool,
    #[serde(flatten)]
    decryption: UserDecryption<'a>,
    object: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct PasswordLoginFields {
    master_password_policy: MasterPasswordPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    two_factor_token: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct MasterPasswordPolicy {
    object: &'static str,
}

pub(super) const MASTER_PASSWORD_POLICY: MasterPasswordPolicy = MasterPasswordPolicy {
    object: "masterPasswordPolicy",
};

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> User {
        serde_json::from_value(json!({
            "id": "user-id",
            "email": "user@example.invalid",
            "email_verified": 0,
            "master_password_hash": "password-hash",
            "password_iterations": 600000,
            "key": "wrapped-user-key",
            "private_key": "wrapped-private-key",
            "public_key": "public-key",
            "key_id": "user-key-id",
            "kdf_type": 0,
            "kdf_iterations": 600000,
            "security_stamp": "stamp",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap()
    }

    #[test]
    fn login_uses_vaultwarden_fields_and_only_password_login_includes_policy() {
        let user = user();
        let session_tokens = TokenResponse::bearer(
            "access".into(),
            3600,
            Some("refresh".into()),
            "api offline_access",
        );
        let password = serde_json::to_value(LoginResponse::password(
            session_tokens,
            &user,
            Some("remember".into()),
        ))
        .unwrap();
        let api_tokens = TokenResponse::bearer("access".into(), 3600, None, "api");
        let api_key = serde_json::to_value(LoginResponse::api_key(api_tokens, &user)).unwrap();

        assert_eq!(password["refresh_token"], "refresh");
        assert_eq!(password["TwoFactorToken"], "remember");
        assert_eq!(
            password["MasterPasswordPolicy"],
            json!({"Object": "masterPasswordPolicy"})
        );
        assert_eq!(api_key["scope"], "api");
        for field in [
            "refresh_token",
            "MasterPasswordPolicy",
            "TwoFactorToken",
            "ResetMasterPassword",
        ] {
            assert!(api_key.get(field).is_none(), "unexpected field {field}");
        }
        let unlock = &api_key["UserDecryptionOptions"];
        assert_eq!(unlock, &password["UserDecryptionOptions"]);
        assert_eq!(unlock["hasMasterPassword"], true);
        assert_eq!(unlock["userKeyId"], "user-key-id");
        assert_eq!(
            unlock["masterPasswordUnlock"]["containedKeyId"],
            "user-key-id"
        );
        assert_eq!(unlock["masterPasswordUnlock"]["kdf"]["iterations"], 600000);
        let keys = &api_key["AccountKeys"];
        assert_eq!(
            keys["publicKeyEncryptionKeyPair"]["object"],
            "publicKeyEncryptionKeyPair"
        );
        assert_eq!(keys["signatureKeyPair"], Value::Null);
    }

    #[test]
    fn refresh_has_only_oauth_fields() {
        let tokens = TokenResponse::bearer(
            "access".into(),
            3600,
            Some("refresh".into()),
            "api offline_access",
        );
        assert_eq!(
            serde_json::to_value(tokens).unwrap(),
            json!({
                "access_token": "access",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "refresh",
                "scope": "api offline_access",
            })
        );
    }
}
