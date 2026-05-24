# 🛡️ Secure mTLS Password Management System

A high-performance, zero-knowledge password storage architecture implemented in Rust. This system ensures that not even the server administrator can read the stored passwords, while enforcing strict mutual authentication.

## 🚀 Architecture Overview

The system employs a **Defense-in-Depth** strategy across three primary layers:

1.  **Transport Layer (mTLS)**: Mutual TLS ensures that only clients possessing a certificate signed by the internal CA can connect, and the client verifies the server's identity to prevent spoofing.
2.  **Session Layer (JWT)**: After a successful mTLS handshake, users must authenticate with a password. A signed JWT is issued for stateless, time-limited access to the API.
3.  **Data Layer (E2EE)**: The client performs all encryption. The server only stores and retrieves "encrypted blobs," meaning the plaintext passwords never touch the network or the server's memory.

---

## 📦 Dependency Analysis

### `password-server`
- **`tokio`**: Asynchronous runtime providing the non-blocking executor and signal handling.
- **`axum`**: High-level web framework used for routing and state management.
- **`tokio-rustls` & `rustls`**: Implements the mTLS handshake and certificate verification.
- **`redis`**: High-speed in-memory cache for rapid password retrieval.
- **`sled`**: Embedded key-value store providing WAL (Write-Ahead Logging) persistence.
- **`argon2`**: Used by the server to safely hash user passwords for authentication.
- **`jsonwebtoken`**: Handles the creation and validation of secure session tokens.
- **`tracing` & `tracing-subscriber`**: Provides structured, leveled logging for auditing and debugging.

### `password-cli`
- **`clap`**: Command-line argument parsing for a polished user interface.
- **`reqwest`**: HTTP client configured with custom TLS identities for mTLS.
- **`aes-gcm`**: Industry-standard authenticated encryption (AES-256-GCM) for local encryption.
- **`argon2`**: Used locally as a Key Derivation Function (KDF) to turn the master password into a 32-byte AES key.
- **`toml`**: Handles local configuration storage in `~/.config/pwd-client.toml`.
- **`hex`**: Encodes binary ciphertexts as strings for JSON transmission.

---

## 🛠️ Step-by-Step Execution Guide

### 1. Environment Setup
Ensure you have Redis running locally:
```bash
docker run -d -p 6379:6379 redis:latest
```

### 2. Generate Security Certificates
Run the script to create the local CA and the necessary certificates:
```bash
chmod +x gen_certs.sh
./gen_certs.sh
```

### 3. Start the Server
```bash
cargo run -p password-server
```

### 4. Configure and Use the Client
Open a new terminal and follow these steps:

**Step A: Initialization**
```bash
cargo run -p password-cli -- init
# Enter: https://localhost:8443
# Enter paths to certs/ca.crt, certs/client.crt, and certs/client.key
```

**Step B: Authentication**
```bash
cargo run -p password-cli -- login
# Use admin / password123
```

**Step C: Store a Secret**
```bash
cargo run -p password-cli -- set my_bank_account
# Enter Master Password -> Enter actual password
```

**Step D: Retrieve a Secret**
```bash
cargo run -p password-cli -- get my_bank_account
# Enter Master Password -> Decrypted password is printed
```

---

## 🧠 Technical Deep Dive

### 1. The mTLS Handshake
Unlike standard HTTPS, this server requires a certificate from the client.
- **Server Side**: The `TlsAcceptor` is configured with a `WebPkiClientVerifier` containing the `ca.crt`. It will reject any TCP connection that does not present a valid certificate signed by that CA.
- **Client Side**: `reqwest` is configured with an `Identity` (Client Cert + Key) and a root CA. This ensures the client only talks to the authentic server.

### 2. Client-Side Encryption (Zero-Knowledge)
The server is "blind" to the data it stores.
- **Key Derivation**: The client takes the `Master Password` + `Fixed Salt` and passes them through **Argon2id**. This produces a high-entropy 32-byte key.
- **Authenticated Encryption**: The plaintext is encrypted using **AES-256-GCM**. A random 12-byte **nonce** is generated for every save operation and prepended to the ciphertext.
- **Transmission**: Only the `nonce + ciphertext` (as a hex string) is sent to the server.

### 3. Server Authentication & JWT
- **Password Verification**: The server uses `Argon2` to verify the login password against a stored hash.
- **Session Management**: Upon success, the server signs a JWT containing the `user_id` (sub) and an expiration timestamp.
- **Statelessness**: Every subsequent request is validated by checking the JWT signature using a server-side secret, removing the need for server-side session lookups.

### 4. Hybrid Storage Mechanism
The system optimizes for both speed and durability:
- **Write Flow**: `Request` $\rightarrow$ `Sled` (Disk) $\rightarrow$ `Redis` (Cache). By writing to Sled first, the system guarantees that a crash immediately after the response doesn't lose data.
- **Read Flow**: `Request` $\rightarrow$ `Redis` $\rightarrow$ (if miss) $\rightarrow$ `Sled` $\rightarrow$ `Restore Redis`.
- **Resilience**: If Redis goes down, the `StorageManager` catches the error, logs a `CRITICAL` warning, and continues by serving requests directly from Sled, ensuring 100% availability.
- **Graceful Shutdown**: The server captures `SIGINT` (`Ctrl+C`), calls `sled.flush()` to commit all pending writes to disk, and then exits.
