mod auth;
mod storage;

use auth::{AuthManager, Claims};
use axum::{
    async_trait,
    extract::{FromRequestParts, State},
    http::{request::Parts, StatusCode},
    routing::{get, post},
    Json, Router,
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{error, info, warn};

struct AppState {
    storage: storage::StorageManager,
    jwt_secret: String,
}

#[derive(Deserialize)]
struct RegisterRequest {
    user_id: String,
    password: String,
}
#[derive(Deserialize)]
struct LoginRequest {
    user_id: String,
    password: String,
}
#[derive(Serialize)]
struct LoginResponse {
    token: String,
}
#[derive(Deserialize)]
struct PasswordStoreRequest {
    key: String,
    encrypted_blob: String,
}
#[derive(Serialize)]
struct PasswordResponse {
    encrypted_blob: String,
}

struct AuthUser(Claims);

#[async_trait]
impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, Json<serde_json::Value>);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = unsafe { &*(state as *const S as *const Arc<AppState>) };
        let auth_header = parts
            .headers
            .get("Authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "));

        match auth_header {
            Some(token) => match AuthManager::validate_jwt(token, &state.jwt_secret) {
                Ok(claims) => Ok(AuthUser(claims)),
                Err(e) => {
                    warn!("JWT validation failed: {}", e);
                    Err((
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "error": "Invalid token" })),
                    ))
                }
            },
            None => Err((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "No token provided" })),
            )),
        }
    }
}

async fn register(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RegisterRequest>,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    info!("Registration attempt for user: {}", payload.user_id);

    let password_hash = AuthManager::hash_password(&payload.password).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;

    state
        .storage
        .create_user(&payload.user_id, &password_hash)
        .await
        .map_err(|e| match e {
            storage::StorageError::UserAlreadyExists(u) => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": format!("User {} already exists", u) })),
            ),
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            ),
        })?;

    info!("User {} registered successfully", payload.user_id);
    Ok(StatusCode::CREATED)
}

async fn login(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, (StatusCode, Json<serde_json::Value>)> {
    info!("Login attempt for user: {}", payload.user_id);

    let stored_hash = state
        .storage
        .get_user_hash(&payload.user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Invalid credentials" })),
            )
        })?;

    if AuthManager::verify_password(&payload.password, &stored_hash).unwrap_or(false) {
        let token = AuthManager::create_jwt(&payload.user_id, &state.jwt_secret).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "Auth failedT"})),
            )
        })?;
        info!("User {} authenticated successfully", payload.user_id);
        Ok(Json(LoginResponse { token }))
    } else {
        warn!("Invalid password for user: {}", payload.user_id);
        Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid credentials" })),
        ))
    }
}

async fn store_password(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Json(payload): Json<PasswordStoreRequest>,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    state
        .storage
        .save_encrypted_password(&claims.sub, &payload.key, &payload.encrypted_blob)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
        })?;
    Ok(StatusCode::CREATED)
}

async fn retrieve_password(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<PasswordResponse>, (StatusCode, Json<serde_json::Value>)> {
    let key = params.get("key").ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "missing key"})),
        )
    })?;
    let blob = state
        .storage
        .get_encrypted_password(&claims.sub, key)
        .await
        .map_err(|e| match e {
            storage::StorageError::NotFound => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "not found"})),
            ),
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "storage error"})),
            ),
        })?;
    Ok(Json(PasswordResponse {
        encrypted_blob: blob,
    }))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    info!("Starting Secure Password Server...");

    let ca_cert = load_cert("certs/ca.crt").expect("CA cert missing");
    let mut root_store = RootCertStore::empty();
    root_store.add(ca_cert).expect("Root store failed");

    let client_verifier = WebPkiClientVerifier::builder(std::sync::Arc::new(root_store))
        .build()
        .unwrap();
    let server_cert = load_certs("certs/server.crt").expect("Server cert missing");
    let server_key = load_private_key("certs/server.key").expect("Server key missing");

    let config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_cert, server_key)
        .expect("Server config failed");

    let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let listener = TcpListener::bind(&addr).await.expect("Bind failed");

    let storage = storage::StorageManager::new("redis://127.0.0.1/", "password_db")
        .await
        .expect("Storage init failed");
    let state = Arc::new(AppState {
        storage,
        jwt_secret: "super_secret_key_12345".to_string(),
    });

    let app = Router::new()
        .route("/api/auth/register", post(register))
        .route("/api/auth/login", post(login))
        .route("/api/passwords/store", post(store_password))
        .route("/api/passwords/retrieve", get(retrieve_password))
        .with_state(state.clone());

    info!("Server listening on {}", addr);

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            res = listener.accept() => {
                let (stream, peer_addr) = res.expect("Accept failed");
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    match acceptor.accept(stream).await {
                        Ok(tls_stream) => {
                            let io = TokioIo::new(tls_stream);
                            let service = hyper::service::service_fn(move |req| {
                                let app = app.clone();
                                async move {
                                    let response = app.oneshot(req).await.expect("Router failed");
                                    Ok::<_, hyper::Error>(response)
                                }
                            });
                            if let Err(e) = hyper::server::conn::http1::Builder::new().serve_connection(io, service).await {
                                error!("Connection error {}: {}", peer_addr, e);
                            }
                        }
                        Err(e) => warn!("mTLS Handshake failed {}: {}", peer_addr, e),
                    }
                });
            }
            _ = &mut shutdown => {
                info!("Shutdown signal received. Flushing Sled...");
                if let Err(e) = state.storage.flush() {
                    error!("Failed to flush Sled during shutdown: {}", e);
                }
                info!("Server stopped gracefully.");
                break;
            }
        }
    }
}

fn load_cert(path: &str) -> Result<CertificateDer<'static>, Box<dyn std::error::Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    Ok(certs.into_iter().next().expect("No cert").into())
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, Box<dyn std::error::Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    Ok(certs.into_iter().map(|c| c.into()).collect())
}

fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    let key = rustls_pemfile::private_key(&mut reader)?.expect("No key");
    Ok(key)
}
