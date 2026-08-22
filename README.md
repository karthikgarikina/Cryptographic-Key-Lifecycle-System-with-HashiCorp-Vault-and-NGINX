# Cryptographic Key Lifecycle System

## Overview

This project is a five-service, Docker Compose application that protects property contact information with envelope encryption. PostgreSQL holds encrypted fields and a Vault-wrapped per-record data-encryption key (DEK). HashiCorp Vault Transit owns the `property-key` KEK and creates its versions. NGINX is the only application entry point and protects key rotation with an IP allowlist, HTTP Basic authentication, and a five-request-per-minute limit.

At startup, the database seed creates 100 property rows. The backend initializes Transit at `transit/`, creates `property-key` with `derived: true` and convergent encryption enabled, then replaces the seed placeholders with AES-256-GCM ciphertext and Vault-wrapped DEKs at key version 1 before it reports healthy. Vault uses a self-initializing file-backed Docker volume, so key history survives container restarts and remains aligned with the PostgreSQL ciphertext.

## Architecture

`client -> nginx:8080 -> backend:8000 -> PostgreSQL / Vault Transit`

The worker polls the `migration_jobs` table. Rotation creates a job; the worker claims it with `FOR UPDATE SKIP LOCKED`, locks only a configurable batch (default 10), decrypts each old DEK through Vault, generates and wraps a replacement DEK at the new key version, then atomically writes both ciphertext fields, the DEK, and `key_version`. Reads continue to work during this transaction because PostgreSQL exposes either the complete old record or the complete new record.

## Setup and run

1. Ensure Docker Desktop is running.
2. Review `.env` if you need to change local settings. `.env.example` documents every variable.
3. From this repository run:

   ```bash
   $env:DOCKER_BUILDKIT='0'; docker compose up --build -d
   ```

4. Wait for all services:

   ```bash
   docker compose ps
   curl http://localhost:8080/api/health
   ```

The single command above builds and starts `nginx`, `backend`, `worker`, `db`, and `vault`. Only NGINX (8080) and PostgreSQL (5432, debugging) are published. Backend and Vault stay on the Compose network.

To reset all seeded state, run `docker compose down -v` followed by the startup command.

## Endpoints

| Endpoint | Purpose | Test |
| --- | --- | --- |
| `GET /api/health` | Gateway/backend health status | `curl http://localhost:8080/api/health` |
| `GET /api/properties/{id}` | Reads a property and returns decrypted contact data | `curl http://localhost:8080/api/properties/1` |
| `POST /admin/rotate-key` | Rotates `property-key` and queues migration | `curl -u admin:Test!ng123 -X POST http://localhost:8080/admin/rotate-key` |

The admin credentials are deliberately supplied in `submission.json` as required by the specification. Calling this endpoint without credentials returns `401`; an external non-allowlisted IP is rejected with `403`. The sixth rapid authenticated request receives `503` from NGINX rate limiting. HTTP Basic Auth is the standard method. For compatibility with the API client shown in the task setup, `admin: Test!ng123` as an HTTP header is also accepted.

## Verify encryption and rotation

```bash
# 100 encrypted rows, initially all version 1
docker compose exec db psql -U user -d properties -c "SELECT count(*), key_version FROM properties GROUP BY key_version;"

# Inspect the Vault key (derived must be true)
docker compose exec backend sh -c 'python -c "import requests; print(requests.get(\"http://vault:8200/v1/transit/keys/property-key\",headers={\"X-Vault-Token\":\"root\"}).json())"'

# Start rotation and observe batch logs
curl -u admin:Test!ng123 -X POST http://localhost:8080/admin/rotate-key
docker compose logs -f worker
```

The backend and worker emit JSON audit records. Encryption/decryption entries contain `timestamp`, `operation`, `key_version`, and `property_id`; NGINX logs every administrative attempt. During a migration, repeatedly run `curl http://localhost:8080/api/properties/1` to confirm zero-downtime reads.

## Configuration

`WORKER_BATCH_SIZE` controls the number of rows locked at once (default `10`), and `WORKER_POLL_SECONDS` controls job polling. The remaining variables retain the prescribed database names, database URL, Vault address, mount (`transit`), and key name (`property-key`).
