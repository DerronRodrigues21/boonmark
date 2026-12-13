-- Fresh V2 schema for database `boonmark` and least-privilege role `boonmark_app`.
-- Run as your Postgres admin/local user AFTER creating database `boonmark` and role `boonmark_app`.

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE SEQUENCE IF NOT EXISTS entries_id_seq START WITH 1000000000;

CREATE TABLE IF NOT EXISTS entries (
  id            BIGINT PRIMARY KEY DEFAULT nextval('entries_id_seq') CHECK (id > 0 AND id <= 999999999999),
  site          TEXT NOT NULL DEFAULT 'example-reader',
  external_id   TEXT NOT NULL,
  source_url    TEXT,
  title         TEXT,
  english_title TEXT,
  authors       TEXT[] NOT NULL DEFAULT '{}',
  publishers    TEXT[] NOT NULL DEFAULT '{}',
  series        TEXT[] NOT NULL DEFAULT '{}',
  characters    TEXT[] NOT NULL DEFAULT '{}',
  tags          TEXT[] NOT NULL DEFAULT '{}',
  languages     TEXT[] NOT NULL DEFAULT '{}',
  categories    TEXT[] NOT NULL DEFAULT '{}',
  page_count    INT CHECK (page_count IS NULL OR (page_count > 0 AND page_count <= 10000)),
  cover_url     TEXT,
  cover_file    TEXT CHECK (cover_file IS NULL OR cover_file ~ '^\d+\.(jpg|png|webp)$'),
  rating        SMALLINT CHECK (rating BETWEEN 1 AND 5),
  favorite      BOOLEAN NOT NULL DEFAULT false,
  notes         TEXT,
  read_count    INT NOT NULL DEFAULT 1,
  first_read_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_read_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT entries_site_external_id_key UNIQUE (site, external_id)
);

CREATE TABLE IF NOT EXISTS read_events (
  id       BIGSERIAL PRIMARY KEY,
  entry_id BIGINT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
  read_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  source   TEXT NOT NULL DEFAULT 'browser'
);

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

-- Disabled example site row to demonstrate configuration structure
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

CREATE INDEX IF NOT EXISTS entries_site_idx       ON entries (site);
CREATE INDEX IF NOT EXISTS entries_tags_idx       ON entries USING GIN (tags);
CREATE INDEX IF NOT EXISTS entries_authors_idx    ON entries USING GIN (authors);
CREATE INDEX IF NOT EXISTS entries_series_idx     ON entries USING GIN (series);
CREATE INDEX IF NOT EXISTS entries_characters_idx ON entries USING GIN (characters);
CREATE INDEX IF NOT EXISTS entries_languages_idx  ON entries USING GIN (languages);
CREATE INDEX IF NOT EXISTS read_events_entry_idx  ON read_events (entry_id, read_at DESC);

-- Least-privilege grants for the application role `boonmark_app`
GRANT CONNECT ON DATABASE boonmark TO boonmark_app;
GRANT USAGE ON SCHEMA public TO boonmark_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE entries TO boonmark_app;
GRANT SELECT, INSERT, DELETE ON TABLE read_events TO boonmark_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE allowed_sites TO boonmark_app;
GRANT USAGE, SELECT ON SEQUENCE entries_id_seq TO boonmark_app;
GRANT USAGE, SELECT ON SEQUENCE read_events_id_seq TO boonmark_app;
GRANT USAGE, SELECT ON SEQUENCE allowed_sites_id_seq TO boonmark_app;
