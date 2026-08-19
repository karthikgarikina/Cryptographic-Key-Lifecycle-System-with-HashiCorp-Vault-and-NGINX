CREATE TABLE properties (
    id SERIAL PRIMARY KEY,
    address VARCHAR(255) NOT NULL,
    owner_contact_encrypted TEXT NOT NULL,
    agent_email_encrypted TEXT NOT NULL,
    dek TEXT NOT NULL,
    key_version INTEGER NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_properties_key_version ON properties(key_version);
CREATE TABLE migration_jobs (
    id SERIAL PRIMARY KEY,
    target_key_version INTEGER NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE
);
INSERT INTO properties (address, owner_contact_encrypted, agent_email_encrypted, dek, key_version)
SELECT format('%s Example Avenue', n), 'pending-vault-encryption', 'pending-vault-encryption', 'pending-vault-encryption', 1
FROM generate_series(1, 100) AS n;
