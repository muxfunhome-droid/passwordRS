# Secure mTLS Password Management System

This project implements a Zero-Knowledge, high-performance password storage system with a client-server architecture.

## Architecture
- **Client**: Local CLI that encrypts passwords using AES-256-GCM with a key derived from a master password via Argon2id.
- **Server**: mTLS-protected Axum server.
- **Storage**: Hybrid layer using Redis (Cache) and Sled (Persistence).
- **Security**: mTLS (Mutual TLS) + JWT (JSON Web Tokens) for authentication.

## Quick Start

### 1. Prerequisites
- Rust (Stable)
- Redis Server (`redis-server`)
- OpenSSL (for certificate generation)

### 2. Setup Certificates
Run the certificate generation script to create a local CA, server, and client certs:
```bash
./gen_certs.sh
```

### 3. Start the Server
```bash
# Start Redis
docker run -d -p 6379:6379 redis

# Start Server
cargo run -p password-server
```

### 4. Use the Client
```bash
# Initialize configuration
cargo run -p password-cli -- init

# Login to get JWT session token
cargo run -p password-cli -- login

# Store a password (Local Encryption -> Server Upload)
cargo run -p password-cli -- set my_email_password

# Retrieve a password (Server Download -> Local Decryption)
cargo run -p password-cli -- get my_email_password
```

## Verification & Testing
To build the project for production:
```bash
cargo build --release
```

### Test Scenarios
1. **mTLS Verification**: Try to connect with a client that does NOT have a certificate. The server should drop the connection during the TLS handshake.
2. **JWT Verification**: Try to access `/api/passwords/retrieve` without a token. The server should return `401 Unauthorized`.
3. **Persistence Verification**: Stop the Redis server. Try to `get` a password. The server will log a `CRITICAL` Redis error but will successfully retrieve the password from Sled.
4. **Zero-Knowledge Proof**: Check the Redis/Sled database. You will find only the `encrypted_blob`, confirming that the server never sees the plaintext password.
