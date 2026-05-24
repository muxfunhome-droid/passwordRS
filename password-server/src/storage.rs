use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;
use tracing::{error, warn};

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("Sled persistence error: {0}")]
    SledError(#[from] sled::Error),
    #[error("Password not found for the given user and key")]
    NotFound,
    #[error("User already exists: {0}")]
    UserAlreadyExists(String),
    #[error("Internal storage error: {0}")]
    Internal(String),
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct User {
    pub username: String,
    pub password_hash: String,
    pub created_at: u64,
}

pub struct StorageManager {
    redis: redis::aio::ConnectionManager,
    sled: Arc<sled::Db>,
}

impl StorageManager {
    pub async fn new(redis_url: &str, sled_path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let client = redis::Client::open(redis_url)?;
        let manager = client.get_connection_manager().await?;
        let db = sled::open(sled_path)?;

        Ok(Self {
            redis: manager,
            sled: Arc::new(db),
        })
    }

    fn make_user_key(username: &str) -> String {
        format!("user:{}", username)
    }

    fn make_pwd_key(user_id: &str, key: &str) -> String {
        format!("pwd:{}:{}", user_id, key)
    }

    pub async fn create_user(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<(), StorageError> {
        let user_key = Self::make_user_key(username);

        // 1. Check if user exists in Sled (Source of Truth)
        let sled_db = self.sled.clone();
        let sled_key = user_key.clone();

        let exists = tokio::task::spawn_blocking(move || sled_db.get(sled_key))
            .await
            .map_err(|e| StorageError::Internal(format!("Join error: {}", e)))?;

        if exists.is_ok() && exists.unwrap().is_some() {
            return Err(StorageError::UserAlreadyExists(username.to_string()));
        }

        // 2. Create User record
        let user = User {
            username: username.to_string(),
            password_hash: password_hash.to_string(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };
        let user_json =
            serde_json::to_string(&user).map_err(|e| StorageError::Internal(e.to_string()))?;

        // 3. Persist to Sled
        let sled_db = self.sled.clone();
        let sled_key = user_key.clone();
        let sled_val = user_json.clone();
        tokio::task::spawn_blocking(move || sled_db.insert(sled_key, sled_val.as_bytes()))
            .await
            .map_err(|e| StorageError::Internal(format!("Join error: {}", e)))?
            .map_err(StorageError::SledError)?;

        // 4. Cache in Redis
        let mut conn = self.redis.clone();
        if let Err(e) = conn.set::<_, _, ()>(user_key, user_json).await {
            error!(
                "CRITICAL: Redis cache for user {} failed: {}. Using Sled only.",
                username, e
            );
        }

        Ok(())
    }

    pub async fn get_user_hash(&self, username: &str) -> Result<String, StorageError> {
        let user_key = Self::make_user_key(username);

        // 1. Try Redis
        let mut conn = self.redis.clone();
        let cached_val: Option<String> = match conn.get(&user_key).await {
            Ok(val) => val,
            Err(e) => {
                error!(
                    "CRITICAL: Redis read for user {} failed: {}. Falling back to Sled.",
                    username, e
                );
                None
            }
        };

        if let Some(val) = cached_val {
            // The cached value is a JSON string of the User struct
            let user: User = serde_json::from_str(&val)
                .map_err(|e| StorageError::Internal(format!("JSON decode error: {}", e)))?;
            return Ok(user.password_hash);
        }

        // 2. Try Sled
        let sled_db = self.sled.clone();
        let sled_key = user_key.clone();
        let persisted_val = tokio::task::spawn_blocking(move || sled_db.get(sled_key))
            .await
            .map_err(|e| StorageError::Internal(format!("Join error: {}", e)))?
            .map_err(StorageError::SledError)?;

        match persisted_val {
            Some(bytes) => {
                let val = String::from_utf8(bytes.to_vec())
                    .map_err(|e| StorageError::Internal(format!("UTF-8 error: {}", e)))?;

                let user: User = serde_json::from_str(&val)
                    .map_err(|e| StorageError::Internal(format!("JSON decode error: {}", e)))?;

                // Restore cache
                let mut redis_conn = self.redis.clone();
                let redis_key = user_key.clone();
                let redis_val = val.clone();
                tokio::spawn(async move {
                    let _: Result<(), _> = redis_conn.set(redis_key, redis_val).await;
                });

                Ok(user.password_hash)
            }
            None => Err(StorageError::NotFound),
        }
    }

    pub async fn save_encrypted_password(
        &self,
        user_id: &str,
        key: &str,
        encrypted_blob: &str,
    ) -> Result<(), StorageError> {
        let storage_key = Self::make_pwd_key(user_id, key);

        let sled_db = self.sled.clone();
        let sled_key = storage_key.clone();
        let sled_val = encrypted_blob.to_string();

        tokio::task::spawn_blocking(move || sled_db.insert(sled_key, sled_val.as_bytes()))
            .await
            .map_err(|e| StorageError::Internal(format!("Join error: {}", e)))?
            .map_err(StorageError::SledError)?;

        let mut conn = self.redis.clone();
        if let Err(e) = conn.set::<_, _, ()>(storage_key, encrypted_blob).await {
            error!(
                "CRITICAL: Redis password cache failed: {}. Using Sled only.",
                e
            );
        }

        Ok(())
    }

    pub async fn get_encrypted_password(
        &self,
        user_id: &str,
        key: &str,
    ) -> Result<String, StorageError> {
        let storage_key = Self::make_pwd_key(user_id, key);

        let mut conn = self.redis.clone();
        let cached_val: Option<String> = match conn.get(&storage_key).await {
            Ok(val) => val,
            Err(e) => {
                error!(
                    "CRITICAL: Redis password read failed: {}. Falling back to Sled.",
                    e
                );
                None
            }
        };

        if let Some(val) = cached_val {
            return Ok(val);
        }

        let sled_db = self.sled.clone();
        let sled_key = storage_key.clone();
        let persisted_val = tokio::task::spawn_blocking(move || sled_db.get(sled_key))
            .await
            .map_err(|e| StorageError::Internal(format!("Join error: {}", e)))?
            .map_err(StorageError::SledError)?;

        match persisted_val {
            Some(bytes) => {
                let val = String::from_utf8(bytes.to_vec())
                    .map_err(|e| StorageError::Internal(format!("UTF-8 error: {}", e)))?;

                let mut redis_conn = self.redis.clone();
                let redis_key = storage_key.clone();
                let redis_val = val.clone();
                tokio::spawn(async move {
                    let _: Result<(), _> = redis_conn.set(redis_key, redis_val).await;
                });

                Ok(val)
            }
            None => Err(StorageError::NotFound),
        }
    }

    pub fn flush(&self) -> Result<(), StorageError> {
        self.sled
            .flush()
            .map(|_| ())
            .map_err(StorageError::SledError)
    }
}
