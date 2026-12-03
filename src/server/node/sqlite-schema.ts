export const schema = `
  CREATE TABLE vault (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    vault_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    owner_verifier TEXT NOT NULL,
    key_proof_verifier TEXT,
    encrypted_name TEXT,
    created_at INTEGER NOT NULL DEFAULT 0,
    revision INTEGER NOT NULL DEFAULT 0,
    namespace_revision INTEGER NOT NULL DEFAULT 0,
    last_backup_at INTEGER,
    blob_bytes INTEGER NOT NULL DEFAULT 0 CHECK (blob_bytes >= 0),
    quota_bytes INTEGER,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1))
  ) STRICT;
  CREATE TABLE users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
    quota_bytes INTEGER NOT NULL CHECK (quota_bytes > 0),
    created_at INTEGER NOT NULL,
    disabled_at INTEGER
  ) STRICT;
  CREATE TABLE user_invites (
    verifier TEXT PRIMARY KEY,
    invite_id TEXT NOT NULL UNIQUE,
    quota_bytes INTEGER NOT NULL CHECK (quota_bytes > 0),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX user_invites_expiry ON user_invites(expires_at);
  CREATE TABLE server_config (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    admin_username TEXT,
    admin_salt TEXT,
    admin_hash TEXT,
    registration_mode TEXT NOT NULL DEFAULT 'invite' CHECK (registration_mode IN ('invite', 'open', 'closed')),
    default_quota_bytes INTEGER NOT NULL DEFAULT 1073741824 CHECK (default_quota_bytes > 0),
    max_users INTEGER,
    setup_at INTEGER
  ) STRICT;
  CREATE TABLE admin_sessions (
    token_hash TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX admin_sessions_expiry ON admin_sessions(expires_at);
  CREATE TABLE registry (
    vault_id TEXT PRIMARY KEY,
    encrypted_name TEXT,
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE confirmed_devices (
    device_id TEXT PRIMARY KEY
  ) STRICT;
  CREATE TABLE account (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    auth_salt TEXT NOT NULL,
    auth_verifier TEXT NOT NULL,
    wrapped_master_key TEXT NOT NULL,
    recovery_salt TEXT NOT NULL,
    recovery_verifier TEXT NOT NULL,
    recovery_wrapped_key TEXT NOT NULL,
    totp_secret TEXT,
    totp_pending_secret TEXT,
    totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE requests (
    bucket TEXT PRIMARY KEY,
    resets_at INTEGER NOT NULL,
    count INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX requests_expiry ON requests(resets_at);
  CREATE TABLE invitations (
    verifier TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX invitations_expiry ON invitations(expires_at);
  CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    verifier TEXT NOT NULL UNIQUE,
    enrolled_at INTEGER NOT NULL,
    revoked_at INTEGER,
    device_name TEXT,
    last_seen_at INTEGER,
    observed_revision INTEGER,
    key_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (key_confirmed IN (0, 1))
  ) STRICT;
  CREATE TABLE blobs (
    id TEXT PRIMARY KEY,
    object_key TEXT NOT NULL UNIQUE,
    size INTEGER NOT NULL CHECK (size >= 16),
    digest TEXT NOT NULL,
    lease_until INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('staging', 'ready', 'reclaiming', 'released'))
  ) STRICT;
  CREATE INDEX blob_reclamation ON blobs(state, lease_until);
  CREATE TABLE versions (
    revision INTEGER PRIMARY KEY,
    file_id TEXT NOT NULL,
    version_id TEXT NOT NULL UNIQUE,
    committed_at INTEGER NOT NULL,
    descriptor TEXT NOT NULL
  ) STRICT;
  CREATE INDEX file_history ON versions(file_id, revision);
  CREATE INDEX version_expiry ON versions(committed_at);
  CREATE TABLE heads (
    file_id TEXT PRIMARY KEY,
    revision INTEGER NOT NULL UNIQUE REFERENCES versions(revision),
    path_tag TEXT UNIQUE
  ) STRICT;
  CREATE TABLE version_blobs (
    revision INTEGER NOT NULL REFERENCES versions(revision) ON DELETE CASCADE,
    blob_id TEXT NOT NULL REFERENCES blobs(id),
    PRIMARY KEY (revision, blob_id)
  ) STRICT;
  CREATE INDEX blob_references ON version_blobs(blob_id, revision);
  CREATE TABLE operations (
    id TEXT PRIMARY KEY,
    version_id TEXT NOT NULL UNIQUE,
    digest TEXT NOT NULL,
    result TEXT,
    expires_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX operation_expiry ON operations(expires_at) WHERE result IS NOT NULL;
  CREATE TABLE snapshots (
    id TEXT PRIMARY KEY,
    revision INTEGER NOT NULL,
    namespace_revision INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX snapshot_expiry ON snapshots(expires_at);
  CREATE TABLE snapshot_versions (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    file_id TEXT NOT NULL,
    revision INTEGER NOT NULL REFERENCES versions(revision),
    PRIMARY KEY (snapshot_id, file_id)
  ) STRICT;
  CREATE INDEX snapshot_pins ON snapshot_versions(revision, snapshot_id);
  CREATE TABLE cursors (
    token TEXT PRIMARY KEY,
    state TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX cursor_expiry ON cursors(expires_at);
`;
