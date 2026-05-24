use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{password_hash::PasswordHasher, Argon2};
use clap::{Parser, Subcommand};
use rand::RngCore;
use reqwest::{Certificate, Identity};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self};
use std::path::PathBuf;
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize, Debug, Default)]
struct Config {
    server_url: String,
    ca_path: String,
    cert_path: String,
    key_path: String,
    jwt_token: String,
}

impl Config {
    fn get_path() -> PathBuf {
        let home = std::env::var("HOME").expect("HOME env not set");
        PathBuf::from(home).join(".config").join("pwd-client.toml")
    }

    fn load() -> Result<Self, Box<dyn std::error::Error>> {
        let content = fs::read_to_string(Self::get_path())?;
        let config: Config = toml::from_str(&content)?;
        Ok(config)
    }

    fn save(&self) -> Result<(), Box<dyn std::error::Error>> {
        let path = Self::get_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct LoginRequest {
    user_id: String,
    password: String,
}
#[derive(Serialize, Deserialize)]
struct RegisterRequest {
    user_id: String,
    password: String,
}
#[derive(Serialize, Deserialize)]
struct LoginResponse {
    token: String,
}
#[derive(Serialize)]
struct PasswordStoreRequest {
    key: String,
    encrypted_blob: String,
}
#[derive(Serialize, Deserialize)]
struct PasswordResponse {
    encrypted_blob: String,
}

struct Crypto;
impl Crypto {
    fn derive_key(password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut key = [0u8; 32];
        let argon2 = Argon2::default();
        argon2
            .hash_password_into(password.as_bytes(), salt, &mut key)
            .expect("KDF failed");
        Zeroizing::new(key)
    }

    fn encrypt(plaintext: &str, master_pw: &str) -> Vec<u8> {
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);

        let encryption_key = Self::derive_key(master_pw, &salt);
        let cipher =
            Aes256Gcm::new_from_slice(encryption_key.as_ref()).expect("Invalid key length");
        let nonce = Aes256Gcm::generate_nonce(&mut rand::thread_rng());

        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_bytes())
            .expect("Encryption failed");

        let mut result = salt.to_vec();
        result.extend_from_slice(&nonce);
        result.extend_from_slice(&ciphertext);
        result
    }

    fn decrypt(blob: &[u8], master_pw: &str) -> Result<String, Box<dyn std::error::Error>> {
        if blob.len() < 16 + 12 {
            return Err("Blob too short: missing salt or nonce".into());
        }

        let (salt, rest) = blob.split_at(16);
        let (nonce_slice, ciphertext) = rest.split_at(12);

        let encryption_key = Self::derive_key(master_pw, salt);
        let cipher =
            Aes256Gcm::new_from_slice(encryption_key.as_ref()).expect("Invalid key length");
        let nonce = Nonce::from_slice(nonce_slice);

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| "Decryption failed")?;
        Ok(String::from_utf8(plaintext)?)
    }
}

#[derive(Parser)]
#[command(name = "pwd-client")]
#[command(about = "Secure mTLS Password Manager CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Init,
    Register,
    Login,
    Set { key: String },
    Get { key: String },
}

async fn run_init() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::default();
    println!("Enter Server URL (e.g., https://localhost:8443):");
    config.server_url = read_line()?;
    println!("Enter path to CA certificate (ca.crt):");
    config.ca_path = read_line()?;
    println!("Enter path to Client certificate (client.crt):");
    config.cert_path = read_line()?;
    println!("Enter path to Client private key (client.key):");
    config.key_path = read_line()?;
    config.save()?;
    println!("Configuration saved to {}", Config::get_path().display());
    Ok(())
}

async fn run_register() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load()?;
    println!("Choose a username:");
    let user_id = read_line()?;
    println!("Choose a password:");
    let password = read_line_secret()?;

    let client = create_mtls_client(&config)?;
    let res = client
        .post(format!("{}/api/auth/register", config.server_url))
        .json(&RegisterRequest { user_id, password })
        .send()
        .await?;

    if res.status() == reqwest::StatusCode::CREATED {
        println!("Registration successful! You can now login.");
    } else {
        let err = res.text().await?;
        println!("Registration failed: {}", err);
    }
    Ok(())
}

async fn run_login() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::load()?;
    println!("Username:");
    let user_id = read_line()?;
    println!("Master Password:");
    let password = read_line_secret()?;

    let client = create_mtls_client(&config)?;
    let res = client
        .post(format!("{}/api/auth/login", config.server_url))
        .json(&LoginRequest { user_id, password })
        .send()
        .await?;

    if res.status().is_success() {
        let login_res: LoginResponse = res.json().await?;
        config.jwt_token = login_res.token;
        config.save()?;
        println!("Login successful! Token saved.");
    } else {
        println!("Login failed: {}", res.status());
    }
    Ok(())
}

async fn run_set(key: String) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load()?;
    println!("Enter Master Password for derivation:");
    let master_pw = read_line_secret()?;
    println!("Enter password to store for '{}':", key);
    let plaintext = read_line_secret()?;

    let encrypted_bytes = Crypto::encrypt(&plaintext, &master_pw);
    let encoded_blob = hex::encode(encrypted_bytes);

    let client = create_mtls_client(&config)?;
    let res = client
        .post(format!("{}/api/passwords/store", config.server_url))
        .bearer_auth(&config.jwt_token)
        .json(&PasswordStoreRequest {
            key,
            encrypted_blob: encoded_blob,
        })
        .send()
        .await?;

    if res.status() == reqwest::StatusCode::CREATED {
        println!("Password stored successfully!");
    } else {
        println!("Store failed: {}", res.status());
    }
    Ok(())
}

async fn run_get(key: String) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load()?;
    println!("Enter Master Password for decryption:");
    let master_pw = read_line_secret()?;

    let client = create_mtls_client(&config)?;
    let res = client
        .get(format!(
            "{}/api/passwords/retrieve?key={}",
            config.server_url, key
        ))
        .bearer_auth(&config.jwt_token)
        .send()
        .await?;

    if res.status().is_success() {
        let pass_res: PasswordResponse = res.json().await?;
        let encrypted_bytes = hex::decode(pass_res.encrypted_blob)?;
        let plaintext = Crypto::decrypt(&encrypted_bytes, &master_pw)?;
        println!("Decrypted password for {}: {}", key, plaintext);
    } else {
        println!("Retrieve failed: {}", res.status());
    }
    Ok(())
}

fn create_mtls_client(config: &Config) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    let cert_pem = fs::read(&config.cert_path)?;
    let key_pem = fs::read(&config.key_path)?;
    let ca_pem = fs::read(&config.ca_path)?;
    let identity = Identity::from_pem(&[cert_pem, key_pem].concat())?;
    let ca_cert = Certificate::from_pem(&ca_pem)?;
    Ok(reqwest::Client::builder()
        .identity(identity)
        .add_root_certificate(ca_cert)
        .use_rustls_tls()
        .build()?)
}

fn read_line() -> Result<String, Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_string())
}

fn read_line_secret() -> Result<String, Box<dyn std::error::Error>> {
    Ok(rpassword::prompt_password("Password: ")?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init => run_init().await?,
        Commands::Register => run_register().await?,
        Commands::Login => run_login().await?,
        Commands::Set { key } => run_set(key).await?,
        Commands::Get { key } => run_get(key).await?,
    }
    Ok(())
}
