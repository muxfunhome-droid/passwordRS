use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum AuthError {
    #[error("Hashing error: {0}")]
    HashError(String),
    #[error("Invalid credentials")]
    InvalidCredentials,
    #[error("JWT encoding error: {0}")]
    JwtEncodeError(#[from] jsonwebtoken::errors::Error),
    #[error("JWT decoding error: {0}")]
    JwtDecodeError(String),
    #[error("Token has expired")]
    Expired,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // user_id
    pub exp: usize,  // expiration time
}

pub struct AuthManager;

impl AuthManager {
    /// Hashes a plain text password using Argon2id.
    pub fn hash_password(password: &str) -> Result<String, AuthError> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| AuthError::HashError(e.to_string()))?
            .to_string();
        Ok(password_hash)
    }

    /// Verifies a plain text password against an Argon2 hash.
    pub fn verify_password(password: &str, hash: &str) -> Result<bool, AuthError> {
        let parsed_hash =
            PasswordHash::new(hash).map_err(|e| AuthError::HashError(e.to_string()))?;
        let argon2 = Argon2::default();
        Ok(argon2
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok())
    }

    /// Generates a JWT token for a given user_id.
    pub fn create_jwt(user_id: &str, secret: &str) -> Result<String, AuthError> {
        let expiration = jsonwebtoken::get_current_timestamp() + 3600; // 1 hour
        let claims = Claims {
            sub: user_id.to_string(),
            exp: expiration as usize,
        };

        let header = Header::default();
        let encoding_key = EncodingKey::from_secret(secret.as_bytes());

        let token = encode(&header, &claims, &encoding_key)?;
        Ok(token)
    }

    /// Validates a JWT token and returns the claims.
    pub fn validate_jwt(token: &str, secret: &str) -> Result<Claims, AuthError> {
        let decoding_key = DecodingKey::from_secret(secret.as_bytes());
        let validation = Validation::default();

        let token_data =
            decode::<Claims>(token, &decoding_key, &validation).map_err(|e| match e.kind() {
                jsonwebtoken::errors::ErrorKind::ExpiredSignature => AuthError::Expired,
                _ => AuthError::JwtDecodeError(e.to_string()),
            })?;

        Ok(token_data.claims)
    }
}
