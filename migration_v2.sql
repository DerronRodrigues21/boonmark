-- Version 2 non-destructive migration for existing V1 `boonmark` databases.
-- Run as your Postgres admin/local user:
--   psql boonmark -f migration_v2.sql

ALTER TABLE entries ADD COLUMN IF NOT EXISTS site TEXT NOT NULL DEFAULT 'example-reader';
ALTER TABLE entries ADD COLUMN IF NOT EXISTS external_id TEXT;
ALTER TABLE entries ADD COLUMN IF NOT EXISTS source_url TEXT;

UPDATE entries SET external_id = id::text WHERE external_id IS NULL;
ALTER TABLE entries ALTER COLUMN external_id SET NOT NULL;

DO $$
DECLARE
  c_name TEXT;
BEGIN
  FOR c_name IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'entries'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%999999999%'
      AND conname <> 'entries_id_v2_check'
  LOOP
    EXECUTE format('ALTER TABLE entries DROP CONSTRAINT %I', c_name);
  END LOOP;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'entries'::regclass
      AND conname = 'entries_id_v2_check'
  ) THEN
    ALTER TABLE entries
      ADD CONSTRAINT entries_id_v2_check CHECK (id > 0 AND id <= 999999999999);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'entries'::regclass
      AND conname = 'entries_site_external_id_key'
  ) THEN
    ALTER TABLE entries
      ADD CONSTRAINT entries_site_external_id_key UNIQUE (site, external_id);
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS entries_site_idx ON entries (site);
CREATE SEQUENCE IF NOT EXISTS entries_id_seq START WITH 1000000000;

CREATE TABLE IF NOT EXISTS allowed_sites (
  id             SERIAL PRIMARY KEY,
  slug           TEXT UNIQUE NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,48}$'),
  label          TEXT NOT NULL,
  site_host      TEXT NOT NULL,
  path_pattern   TEXT NOT NULL DEFAULT '/*',
  cover_hosts    TEXT[] NOT NULL DEFAULT '{}',
  referer        TEXT,
  adapter_type   TEXT NOT NULL DEFAULT 'generic' CHECK (adapter_type IN ('custom_css', 'generic')),
  adapter_config JSONB NOT NULL DEFAULT '{}'::jsonb,
  enabled        BOOLEAN NOT NULL DEFAULT true,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO allowed_sites (slug, label, site_host, path_pattern, cover_hosts, referer, adapter_type, adapter_config, enabled)
VALUES (
  'example-reader',
  'Example Reader',
  'example.com',
  '/read/*',
  ARRAY['cdn.example.com'],
  'https://example.com/',
  'generic',
  '{}'::jsonb,
  false
)
ON CONFLICT (slug) DO NOTHING;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE allowed_sites TO boonmark_app;
GRANT USAGE, SELECT ON SEQUENCE allowed_sites_id_seq TO boonmark_app;
GRANT USAGE, SELECT ON SEQUENCE entries_id_seq TO boonmark_app;
