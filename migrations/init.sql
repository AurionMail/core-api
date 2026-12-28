CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(255) UNIQUE NOT NULL,
    wkd_hash VARCHAR(32) UNIQUE,
    token_version INT NOT NULL DEFAULT 1,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_users_wkd_hash ON users(wkd_hash);

ALTER TABLE users 
    ADD COLUMN IF NOT EXISTS opaque_record TEXT,
    ADD COLUMN IF NOT EXISTS state TEXT DEFAULT 'active',
    ADD COLUMN IF NOT EXISTS unlock_code TEXT,
    ADD COLUMN IF NOT EXISTS cp_sso_seed TEXT,
    ADD column IF NOT EXISTS cp_public_key TEXT,
    ADD column IF NOT EXISTS cp_block TEXT;

CREATE TABLE IF NOT EXISTS user_vault (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    format VARCHAR(64) NOT NULL DEFAULT 'openpgp-plugin-backup',
    version INT NOT NULL DEFAULT 7,
    keys JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_message_cache (
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    message_id VARCHAR(64) NOT NULL,
    encrypted_payload TEXT NOT NULL,
    iv VARCHAR(64) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    PRIMARY KEY (user_id, message_id)
);

ALTER TABLE user_message_cache 
    ADD COLUMN IF NOT EXISTS key_record_id TEXT;

CREATE TABLE IF NOT EXISTS user_plugins_data (
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    plugin_id VARCHAR(255) NOT NULL,
    encrypted_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    PRIMARY KEY (user_id, plugin_id)
);

CREATE TABLE IF NOT EXISTS user_tree (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encrypted_payload TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_message_cache_user_id ON user_message_cache(user_id);

CREATE TABLE IF NOT EXISTS validation_chains (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    validation_chain TEXT NOT NULL UNIQUE,
    comment TEXT NOT NULL DEFAULT '',
    usage_count INTEGER NOT NULL DEFAULT 0 CHECK (usage_count >= 0),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    max_usage INTEGER CHECK (max_usage IS NULL OR max_usage > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_validation_chains_enabled
    ON validation_chains (enabled);

CREATE TABLE IF NOT EXISTS user_trust (
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    proxy_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (owner_id, proxy_id),
    CONSTRAINT chk_user_trust_not_self CHECK (owner_id <> proxy_id)
);

CREATE INDEX IF NOT EXISTS idx_user_trust_proxy_id ON user_trust (proxy_id);

CREATE TABLE IF NOT EXISTS user_recovery_vault (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    format VARCHAR(64) NOT NULL DEFAULT 'aurionmail-recovery-data',
    version INT NOT NULL DEFAULT 1,
    encrypted_master_key JSONB NOT NULL DEFAULT '{}'::jsonb,
    recovery_keys JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    type TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

/* Remove user_tree table in favor of new cryptpad plugin. There is no need anymore to backup the user tree*/
DROP TABLE IF EXISTS user_tree;