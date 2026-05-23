use redis::AsyncCommands;
use std::sync::Arc;
use thiserror::Error;
use tracing::{error, warn};

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("Sled persistence error: {0}")]
    SledError(#[from] sled::Error),
    #[error("Password not found for the given user and key")]
    NotFound,
    #[error("Internal storage error: {0}")]
    Internal(String),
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

    fn make_key(user_id: &str, key: &str) -> String {
        format!("{}:{}", user_id, key)
    }

    pub async fn save_encrypted_password(
        &self,
        user_id: &str,
        key: &str,
        encrypted_blob: &str,
    ) -> Result<(), StorageError> {
        let storage_key = Self::make_key(user_id, key);

        // Sled is the source of truth. If this fails, the whole operation fails.
        let sled_db = self.sled.clone();
        let sled_key = storage_key.clone();
        let sled_val = encrypted_blob.to_string();

        tokio::task::spawn_blocking(move || sled_db.insert(sled_key, sled_val.as_bytes()))
            .await
            .map_err(|e| StorageError::Internal(format!("Join error: {}", e)))?
            .map_err(StorageError::SledError)?;

        // Redis is a cache. If it fails, we log it and continue.
        let mut conn = self.redis.clone();
        if let Err(e) = conn.set::<_, _, ()>(storage_key, encrypted_blob).await {
            error!(
                "CRITICAL: Redis cache update failed: {}. System operating in Sled-only mode.",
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
        let storage_key = Self::make_key(user_id, key);

        // Try cache first.
        let mut conn = self.redis.clone();
        let cached_val: Option<String> = match conn.get(&storage_key).await {
            Ok(val) => val,
            Err(e) => {
                error!(
                    "CRITICAL: Redis cache read failed: {}. Falling back to Sled.",
                    e
                );
                None
            }
        };

        if let Some(val) = cached_val {
            return Ok(val);
        }

        // Read from disk.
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

                // Background restore to Redis.
                let mut redis_conn = self.redis.clone();
                let redis_key = storage_key.clone();
                let redis_val = val.clone();
                tokio::spawn(async move {
                    if let Err(e) = redis_conn.set::<_, _, ()>(redis_key, redis_val).await {
                        warn!("Background cache restore failed: {}", e);
                    }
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
