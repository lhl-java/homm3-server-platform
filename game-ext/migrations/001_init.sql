-- SQLite WAL / Postgres / MySQL compatible reference schema for homm3 platform game-ext.
-- Enable WAL on SQLite: PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS players (
  player_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  channel TEXT NOT NULL,
  platform TEXT NOT NULL,
  owned_skus_json TEXT NOT NULL,
  active_trial_json TEXT,
  revoked_gift_bitmap_json TEXT NOT NULL DEFAULT '[]',
  created_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  order_id TEXT PRIMARY KEY,
  idempotency_key TEXT UNIQUE,
  player_id TEXT NOT NULL,
  platform TEXT NOT NULL,
  channel TEXT NOT NULL,
  sku_id TEXT NOT NULL,
  grant_items_json TEXT NOT NULL,
  gift_recipient_id TEXT,
  gift_id TEXT,
  amount_fen BIGINT NOT NULL,
  status TEXT NOT NULL,
  external_tx_id TEXT,
  created_unix BIGINT NOT NULL,
  paid_unix BIGINT,
  refunded_unix BIGINT
);

CREATE TABLE IF NOT EXISTS gift_grants (
  gift_id TEXT NOT NULL,
  slot_bit BIGINT PRIMARY KEY,
  order_id TEXT NOT NULL,
  from_player_id TEXT NOT NULL,
  to_player_id TEXT NOT NULL,
  sku_id TEXT NOT NULL,
  revoked BOOLEAN NOT NULL DEFAULT FALSE,
  granted_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS pve_templates (
  code CHAR(6) PRIMARY KEY,
  name TEXT NOT NULL,
  author_id TEXT NOT NULL,
  personality TEXT NOT NULL,
  hp_mult DOUBLE PRECISION NOT NULL,
  speed_mult DOUBLE PRECISION NOT NULL,
  spawn_rate_mult DOUBLE PRECISION NOT NULL,
  feint_freq DOUBLE PRECISION NOT NULL,
  enable_llm BOOLEAN NOT NULL,
  enable_easter BOOLEAN NOT NULL,
  reward_cap_mult DOUBLE PRECISION NOT NULL,
  created_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts BIGINT NOT NULL,
  action TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  target_id TEXT,
  detail TEXT NOT NULL,
  remote_ip TEXT
);
