CREATE TABLE IF NOT EXISTS challenges (
  id TEXT PRIMARY KEY,
  mode TEXT NOT NULL,
  key BLOB NOT NULL,
  expires INTEGER NOT NULL,
  answer TEXT
);
CREATE TABLE IF NOT EXISTS pow_compatibility (
  id INTEGER PRIMARY KEY CHECK(id=1),
  sha256_compat INTEGER NOT NULL CHECK(sha256_compat IN (0,1))
) STRICT;
INSERT OR IGNORE INTO pow_compatibility VALUES(1,1);
CREATE TABLE IF NOT EXISTS chunk_build_settings (
  id INTEGER PRIMARY KEY CHECK(id=1),
  chunk_count INTEGER NOT NULL CHECK(chunk_count IN (0,3,4,5)),
  self_defending INTEGER NOT NULL CHECK(self_defending IN (0,1)),
  string_calls INTEGER NOT NULL CHECK(string_calls IN (0,1))
) STRICT;
INSERT OR IGNORE INTO chunk_build_settings VALUES(1,0,1,1);
CREATE TABLE IF NOT EXISTS hashwx_gates (
  id TEXT PRIMARY KEY, mark TEXT NOT NULL, salt TEXT NOT NULL,
  difficulty INTEGER NOT NULL CHECK(difficulty BETWEEN 10 AND 14),
  source TEXT NOT NULL, device TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS hashwx_gate_expiry ON hashwx_gates(expires);
CREATE TABLE IF NOT EXISTS reputation (
  subject TEXT PRIMARY KEY, score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 16), expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS reputation_expiry ON reputation(expires);
CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS limits (bucket TEXT PRIMARY KEY, expires INTEGER NOT NULL, hits INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS challenge_expiry ON challenges(expires);
CREATE INDEX IF NOT EXISTS token_expiry ON tokens(expires);
CREATE INDEX IF NOT EXISTS limit_expiry ON limits(expires);
CREATE TABLE IF NOT EXISTS js_generations (
  id TEXT PRIMARY KEY,
  created INTEGER NOT NULL,
  retired INTEGER,
  successes INTEGER NOT NULL DEFAULT 0,
  widget TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS js_transport_keys_v7 (
  generation TEXT PRIMARY KEY, private_key TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS js_active_generation ON js_generations((1)) WHERE retired IS NULL;
CREATE TABLE IF NOT EXISTS js_chunks (
  generation TEXT NOT NULL, id TEXT NOT NULL, source TEXT NOT NULL,
  PRIMARY KEY(generation, id)
);
CREATE TABLE IF NOT EXISTS js_build_lock (id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT NOT NULL, until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS configuration (
  id INTEGER PRIMARY KEY CHECK(id=1),
  rotation_minutes INTEGER NOT NULL DEFAULT 60 CHECK(rotation_minutes BETWEEN 5 AND 1440),
  lead_minutes INTEGER NOT NULL DEFAULT 10 CHECK(lead_minutes BETWEEN 0 AND 120),
  success_limit INTEGER NOT NULL DEFAULT 500 CHECK(success_limit BETWEEN 1 AND 100000),
  grace_minutes INTEGER NOT NULL DEFAULT 10 CHECK(grace_minutes BETWEEN 1 AND 120),
  ip_limit INTEGER NOT NULL DEFAULT 90 CHECK(ip_limit BETWEEN 1 AND 10000),
  outside_limit INTEGER NOT NULL DEFAULT 45 CHECK(outside_limit BETWEEN 1 AND 10000),
  fingerprint_limit INTEGER NOT NULL DEFAULT 120 CHECK(fingerprint_limit BETWEEN 1 AND 10000),
  retired_weight INTEGER NOT NULL DEFAULT 1 CHECK(retired_weight BETWEEN 0 AND 10),
  scatter INTEGER NOT NULL DEFAULT 2 CHECK(scatter BETWEEN 0 AND 6),
  ipnet_enabled INTEGER NOT NULL DEFAULT 0 CHECK(ipnet_enabled BETWEEN 0 AND 1),
  ipnet_per_minute INTEGER NOT NULL DEFAULT 20 CHECK(ipnet_per_minute BETWEEN 1 AND 20),
  obfuscation TEXT NOT NULL DEFAULT 'original' CHECK(obfuscation IN ('original','light')),
  rotation_request INTEGER NOT NULL DEFAULT 0 CHECK(rotation_request>=0),
  rotation_applied INTEGER NOT NULL DEFAULT 0 CHECK(rotation_applied BETWEEN 0 AND rotation_request),
  CHECK(lead_minutes < rotation_minutes)
) STRICT;
INSERT OR IGNORE INTO configuration(id) VALUES(1);
CREATE VIEW IF NOT EXISTS runtime_policy AS
 SELECT rotation_minutes*60 AS lifetime, lead_minutes*60 AS lead,
        success_limit AS successes, grace_minutes*60 AS grace, obfuscation,
        ip_limit, outside_limit, fingerprint_limit AS fp_limit, retired_weight, scatter,
        ipnet_enabled AS ipnet, ipnet_per_minute AS ipnet_rate, rotation_request, rotation_applied
 FROM configuration WHERE id=1;
CREATE TABLE IF NOT EXISTS widget_delivery (
  salt TEXT PRIMARY KEY, generation TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS widget_delivery_expiry ON widget_delivery(expires);
CREATE TABLE IF NOT EXISTS widget_protected_generations_v7_split (generation TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS widget_protected_generations_v7 (generation TEXT PRIMARY KEY);
CREATE VIEW IF NOT EXISTS current_widget_v7_split AS
 SELECT g.widget FROM js_generations g CROSS JOIN runtime_policy p
 WHERE g.retired IS NULL AND g.created+p.lifetime-p.lead>CAST(strftime('%s','now') AS INTEGER)
   AND g.successes<p.successes AND p.rotation_request=p.rotation_applied
   AND EXISTS (SELECT 1 FROM widget_protected_generations_v7_split k WHERE k.generation=g.id)
   AND EXISTS (SELECT 1 FROM js_chunks c WHERE c.generation=g.id);
CREATE VIEW IF NOT EXISTS protected_widget_chunks_v7 AS
 SELECT c.generation,c.id,c.source FROM js_chunks c
 JOIN js_generations g ON g.id=c.generation JOIN widget_protected_generations_v7 k ON k.generation=g.id CROSS JOIN runtime_policy
 WHERE coalesce(g.retired,g.created+lifetime)>CAST(strftime('%s','now') AS INTEGER);
CREATE TABLE IF NOT EXISTS backgrounds (id INTEGER PRIMARY KEY, rgb BLOB NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ip_regions (
  hash TEXT PRIMARY KEY, pending_ip TEXT, country TEXT, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ip_region_expiry ON ip_regions(expires);
