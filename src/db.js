import pg from "pg";
import bcrypt from "bcryptjs";
import { config } from "./config.js";

const { Pool } = pg;
export const pool = new Pool({ connectionString: config.databaseUrl });

const schema = `
  CREATE TABLE IF NOT EXISTS families (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    code_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  DO $$
  BEGIN
    IF EXISTS (
      SELECT 1 FROM pg_constraint
      WHERE conname = 'families_name_key' AND conrelid = 'families'::regclass
    ) THEN
      ALTER TABLE families DROP CONSTRAINT families_name_key;
    END IF;
  END $$;
  ALTER TABLE families ADD COLUMN IF NOT EXISTS code_hash TEXT;

  CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    is_super_admin BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    family_id BIGINT REFERENCES families(id),
    avatar_url TEXT,
    theme TEXT NOT NULL DEFAULT 'green',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  ALTER TABLE users ADD COLUMN IF NOT EXISTS is_super_admin BOOLEAN NOT NULL DEFAULT FALSE;
  ALTER TABLE users ADD COLUMN IF NOT EXISTS family_id BIGINT REFERENCES families(id);
  ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT;
  ALTER TABLE users ADD COLUMN IF NOT EXISTS theme TEXT NOT NULL DEFAULT 'green';

  CREATE TABLE IF NOT EXISTS family_memberships (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id BIGINT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (user_id, family_id)
  );
  CREATE INDEX IF NOT EXISTS family_memberships_family_idx ON family_memberships(family_id);
  CREATE TABLE IF NOT EXISTS app_migrations (
    name TEXT PRIMARY KEY
  );

  CREATE TABLE IF NOT EXISTS invitations (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS family_registration_links (
    id BIGSERIAL PRIMARY KEY,
    family_id BIGINT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
    created_by BIGINT NOT NULL REFERENCES users(id),
    token_hash TEXT NOT NULL UNIQUE,
    max_uses INTEGER NOT NULL CHECK (max_uses > 0),
    uses_count INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS family_registration_verifications (
    id BIGSERIAL PRIMARY KEY,
    link_id BIGINT NOT NULL REFERENCES family_registration_links(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (link_id, email)
  );

  CREATE TABLE IF NOT EXISTS password_resets (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE INDEX IF NOT EXISTS password_resets_expires_idx ON password_resets(expires_at);

  CREATE TABLE IF NOT EXISTS uploads (
    id UUID PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id BIGINT NOT NULL REFERENCES families(id),
    kind TEXT NOT NULL CHECK (kind IN ('avatar', 'message')),
    file_name TEXT UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE INDEX IF NOT EXISTS uploads_family_created_idx ON uploads(family_id, created_at DESC);
  CREATE TABLE IF NOT EXISTS upload_file_deletions (
    file_name TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS rooms (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    created_by BIGINT NOT NULL REFERENCES users(id),
    family_id BIGINT REFERENCES families(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (family_id, name)
  );
  ALTER TABLE rooms ADD COLUMN IF NOT EXISTS family_id BIGINT REFERENCES families(id);

  INSERT INTO families (name)
  SELECT 'Default Family'
  WHERE NOT EXISTS (SELECT 1 FROM families WHERE lower(name) = 'default family')
    AND NOT EXISTS (SELECT 1 FROM app_migrations WHERE name = 'default_family_deleted');
  UPDATE users SET family_id = (SELECT id FROM families WHERE name = 'Default Family')
    WHERE family_id IS NULL;
  WITH migration AS (
    INSERT INTO app_migrations (name) VALUES ('family_memberships')
    ON CONFLICT DO NOTHING RETURNING name
  )
  INSERT INTO family_memberships (user_id, family_id, is_admin)
  SELECT u.id, u.family_id, u.is_admin FROM users u, migration
  WHERE u.family_id IS NOT NULL
  ON CONFLICT DO NOTHING;
  UPDATE rooms SET family_id = (
    SELECT u.family_id FROM users u WHERE u.id = rooms.created_by
  ) WHERE family_id IS NULL;
  ALTER TABLE rooms ALTER COLUMN family_id SET NOT NULL;

  DO $$
  BEGIN
    IF EXISTS (
      SELECT 1 FROM pg_constraint
      WHERE conname = 'rooms_name_key' AND conrelid = 'rooms'::regclass
    ) THEN
      ALTER TABLE rooms DROP CONSTRAINT rooms_name_key;
    END IF;
  END $$;

  DO $$
  BEGIN
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint
      WHERE conname = 'rooms_family_id_name_key' AND conrelid = 'rooms'::regclass
    ) THEN
      ALTER TABLE rooms ADD CONSTRAINT rooms_family_id_name_key UNIQUE (family_id, name);
    END IF;
  END $$;
  CREATE INDEX IF NOT EXISTS rooms_family_idx ON rooms(family_id);
  INSERT INTO rooms (name, created_by, family_id)
  SELECT 'Sala', owner.id, owner.family_id
  FROM (
    SELECT DISTINCT ON (family_id) id, family_id
    FROM users
    WHERE family_id IS NOT NULL
    ORDER BY family_id, id
  ) owner
  ON CONFLICT (family_id, name) DO NOTHING;

  CREATE OR REPLACE FUNCTION protect_sala_room() RETURNS trigger
  LANGUAGE plpgsql AS $$
  BEGIN
    IF OLD.name = 'Sala'
       AND current_setting('familycomms.deleting_family', true) IS DISTINCT FROM OLD.family_id::text THEN
      RAISE EXCEPTION 'The default Sala room cannot be deleted' USING ERRCODE = 'P0001';
    END IF;
    RETURN OLD;
  END;
  $$;

  DO $$
  BEGIN
    IF NOT EXISTS (
      SELECT 1 FROM pg_trigger
      WHERE tgname = 'rooms_protect_sala_delete' AND tgrelid = 'rooms'::regclass
    ) THEN
      CREATE TRIGGER rooms_protect_sala_delete
      BEFORE DELETE ON rooms
      FOR EACH ROW EXECUTE FUNCTION protect_sala_room();
    END IF;
  END $$;

  CREATE TABLE IF NOT EXISTS messages (
    id BIGSERIAL PRIMARY KEY,
    room_id BIGINT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id),
    body TEXT NOT NULL,
    image_url TEXT,
    ip_address INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  ALTER TABLE messages ADD COLUMN IF NOT EXISTS image_url TEXT;
  ALTER TABLE messages ALTER COLUMN user_id DROP NOT NULL;
  ALTER TABLE messages ADD COLUMN IF NOT EXISTS guest_name TEXT;
  ALTER TABLE messages ADD COLUMN IF NOT EXISTS guest_id UUID;
  DO $$
  BEGIN
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint
      WHERE conname = 'messages_author_check' AND conrelid = 'messages'::regclass
    ) THEN
      ALTER TABLE messages ADD CONSTRAINT messages_author_check CHECK (
        (user_id IS NOT NULL AND guest_name IS NULL AND guest_id IS NULL) OR
        (user_id IS NULL AND guest_name IS NOT NULL AND guest_id IS NOT NULL)
      );
    END IF;
  END $$;
  CREATE INDEX IF NOT EXISTS messages_room_created_idx ON messages(room_id, created_at DESC);

  CREATE TABLE IF NOT EXISTS message_reads (
    message_id BIGINT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    read_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (message_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS message_pins (
    message_id BIGINT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    pinned_by BIGINT NOT NULL REFERENCES users(id),
    pinned_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS family_digest_state (
    family_id BIGINT PRIMARY KEY REFERENCES families(id) ON DELETE CASCADE,
    last_message_id BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  INSERT INTO family_digest_state (family_id, last_message_id)
  SELECT f.id, COALESCE(MAX(m.id), 0)
  FROM families f
  LEFT JOIN rooms r ON r.family_id = f.id
  LEFT JOIN messages m ON m.room_id = r.id
  GROUP BY f.id
  ON CONFLICT (family_id) DO NOTHING;

  CREATE TABLE IF NOT EXISTS family_digest_batches (
    family_id BIGINT PRIMARY KEY REFERENCES families(id) ON DELETE CASCADE,
    start_message_id BIGINT NOT NULL,
    last_message_id BIGINT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS family_digest_recipients (
    family_id BIGINT NOT NULL REFERENCES family_digest_batches(family_id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    delivered_at TIMESTAMPTZ,
    PRIMARY KEY (family_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS device_statuses (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id BIGINT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    accuracy DOUBLE PRECISION,
    battery_level SMALLINT CHECK (battery_level BETWEEN 0 AND 100),
    location_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    device_id TEXT NOT NULL DEFAULT 'legacy',
    device_name TEXT,
    device_model TEXT,
    platform TEXT,
    PRIMARY KEY (user_id, family_id, device_id)
  );
  ALTER TABLE device_statuses ADD COLUMN IF NOT EXISTS device_id TEXT NOT NULL DEFAULT 'legacy';
  ALTER TABLE device_statuses ADD COLUMN IF NOT EXISTS device_name TEXT;
  ALTER TABLE device_statuses ADD COLUMN IF NOT EXISTS device_model TEXT;
  ALTER TABLE device_statuses ADD COLUMN IF NOT EXISTS platform TEXT;
  ALTER TABLE device_statuses DROP CONSTRAINT IF EXISTS device_statuses_pkey;
  ALTER TABLE device_statuses ADD PRIMARY KEY (user_id, family_id, device_id);
  CREATE INDEX IF NOT EXISTS device_statuses_family_updated_idx
    ON device_statuses(family_id, updated_at DESC);

  CREATE TABLE IF NOT EXISTS device_status_history (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id BIGINT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    accuracy DOUBLE PRECISION,
    battery_level SMALLINT CHECK (battery_level BETWEEN 0 AND 100),
    location_at TIMESTAMPTZ,
    device_id TEXT NOT NULL DEFAULT 'legacy',
    device_name TEXT,
    device_model TEXT,
    platform TEXT,
    reported_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  ALTER TABLE device_status_history ADD COLUMN IF NOT EXISTS device_id TEXT NOT NULL DEFAULT 'legacy';
  ALTER TABLE device_status_history ADD COLUMN IF NOT EXISTS device_name TEXT;
  ALTER TABLE device_status_history ADD COLUMN IF NOT EXISTS device_model TEXT;
  ALTER TABLE device_status_history ADD COLUMN IF NOT EXISTS platform TEXT;
  CREATE INDEX IF NOT EXISTS device_status_history_member_time_idx
    ON device_status_history(family_id, user_id, reported_at DESC);
  CREATE INDEX IF NOT EXISTS device_status_history_device_time_idx
    ON device_status_history(family_id, user_id, device_id, reported_at DESC);

  CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT REFERENCES users(id),
    family_id BIGINT REFERENCES families(id),
    action TEXT NOT NULL,
    ip_address INET,
    details JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS family_id BIGINT REFERENCES families(id);
  CREATE INDEX IF NOT EXISTS audit_logs_created_idx ON audit_logs(created_at DESC);
  CREATE INDEX IF NOT EXISTS audit_logs_family_created_idx ON audit_logs(family_id, created_at DESC);

  CREATE TABLE IF NOT EXISTS sessions (
    sid VARCHAR NOT NULL COLLATE "default",
    sess JSON NOT NULL,
    expire TIMESTAMP(6) NOT NULL,
    CONSTRAINT sessions_pkey PRIMARY KEY (sid)
  );
  CREATE INDEX IF NOT EXISTS sessions_expire_idx ON sessions(expire);
`;

export async function initializeDatabase() {
  await pool.query(schema);
  const existing = await pool.query("SELECT id FROM users WHERE email = $1", [config.adminEmail.toLowerCase()]);
  if (existing.rowCount === 0) {
    await pool.query(
      `INSERT INTO families (name) SELECT 'Default Family'
       WHERE NOT EXISTS (SELECT 1 FROM families WHERE name = 'Default Family')`
    );
    const passwordHash = await bcrypt.hash(config.adminPassword, 12);
    await pool.query(
      `INSERT INTO users (
         email, display_name, password_hash, is_admin, is_super_admin, is_active, family_id
       ) VALUES (
         $1, 'Administrator', $2, TRUE, TRUE, TRUE,
         (SELECT id FROM families WHERE name = 'Default Family')
       )`,
      [config.adminEmail.toLowerCase(), passwordHash]
    );
  } else {
    await pool.query(
      "UPDATE users SET is_admin = TRUE, is_super_admin = TRUE, family_id = COALESCE(family_id, (SELECT id FROM families WHERE name = 'Default Family')) WHERE email = $1",
      [config.adminEmail.toLowerCase()]
    );
  }
  await pool.query(
    `INSERT INTO family_memberships (user_id, family_id, is_admin)
     SELECT id, family_id, TRUE FROM users WHERE email = $1 AND family_id IS NOT NULL
     ON CONFLICT DO NOTHING`,
    [config.adminEmail.toLowerCase()]
  );
  await pool.query(
    `INSERT INTO rooms (name, created_by, family_id)
     SELECT 'Sala', u.id, f.id
     FROM users u CROSS JOIN families f
     WHERE u.email = $1
     ON CONFLICT (family_id, name) DO NOTHING`,
    [config.adminEmail.toLowerCase()]
  );
}

export function publicUser(row) {
  return {
    id: row.guest_id ? `guest:${row.guest_id}` : String(row.id),
    email: row.email,
    displayName: row.display_name,
    isAdmin: row.is_admin,
    isSuperAdmin: row.is_super_admin,
    isActive: row.is_active,
    isGuest: Boolean(row.guest_id),
    familyId: row.family_id ? String(row.family_id) : null,
    familyName: row.family_name ?? null,
    avatarUrl: row.avatar_url ?? null
  };
}
