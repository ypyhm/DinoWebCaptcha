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
CREATE TABLE IF NOT EXISTS obfuscation_settings (
  id INTEGER PRIMARY KEY CHECK(id=1),
  flatten_percent INTEGER NOT NULL CHECK(flatten_percent IN (-1,0,5,10,15,20))
) STRICT;
INSERT OR IGNORE INTO obfuscation_settings VALUES(1,-1);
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
CREATE TABLE IF NOT EXISTS behavior_policy (
  id INTEGER PRIMARY KEY CHECK(id=1),
  mode INTEGER NOT NULL DEFAULT 2 CHECK(mode IN (0,1,2))
) STRICT;
INSERT OR IGNORE INTO behavior_policy(id) VALUES (1);
CREATE TABLE IF NOT EXISTS behavior_model_settings (
  id INTEGER PRIMARY KEY CHECK(id=1),
  frozen_at INTEGER CHECK(frozen_at>0)
) STRICT;
INSERT OR IGNORE INTO behavior_model_settings(id) VALUES (1);
CREATE TABLE IF NOT EXISTS behavior_daily (
  day INTEGER PRIMARY KEY, assessed INTEGER NOT NULL, elevated INTEGER NOT NULL, retried INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS behavior_bursts (
  device TEXT PRIMARY KEY, hits INTEGER NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS behavior_burst_expiry ON behavior_bursts(expires);
CREATE TABLE IF NOT EXISTS behavior_models (
  site_key TEXT NOT NULL, challenge_mode TEXT NOT NULL, input TEXT NOT NULL,
  samples INTEGER NOT NULL CHECK(samples BETWEEN 1 AND 1000000),
  elapsed_center REAL NOT NULL, elapsed_deviation REAL NOT NULL,
  first_center REAL NOT NULL, first_deviation REAL NOT NULL,
  updated INTEGER NOT NULL, PRIMARY KEY(site_key,challenge_mode,input)
) STRICT;
CREATE TABLE IF NOT EXISTS behavior_training_claims (
  site_key TEXT NOT NULL, challenge_mode TEXT NOT NULL, input TEXT NOT NULL,
  device TEXT NOT NULL, source TEXT NOT NULL, expires INTEGER NOT NULL,
  PRIMARY KEY(site_key,challenge_mode,input,device)
) STRICT;
CREATE TABLE IF NOT EXISTS behavior_motion_models (
  site_key TEXT NOT NULL, challenge_mode TEXT NOT NULL, metric TEXT NOT NULL,
  samples INTEGER NOT NULL CHECK(samples BETWEEN 1 AND 1000000),
  center REAL NOT NULL, deviation REAL NOT NULL, expires INTEGER NOT NULL,
  PRIMARY KEY(site_key,challenge_mode,metric)
) STRICT;
CREATE INDEX IF NOT EXISTS behavior_motion_expiry ON behavior_motion_models(expires);
CREATE INDEX IF NOT EXISTS behavior_training_expiry ON behavior_training_claims(expires);
CREATE INDEX IF NOT EXISTS behavior_training_source ON behavior_training_claims(site_key,challenge_mode,input,source,expires);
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
CREATE TABLE IF NOT EXISTS js_transport_keys_v8 (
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
CREATE TABLE IF NOT EXISTS widget_protected_generations_v8_split (generation TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS widget_protected_generations_v8 (generation TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS widget_protocol_v9 (generation TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS widget_wire_formats (
  generation TEXT PRIMARY KEY, format TEXT NOT NULL UNIQUE
) STRICT;
CREATE VIEW IF NOT EXISTS current_widget_v8_split AS
 SELECT g.widget FROM js_generations g CROSS JOIN runtime_policy p
 WHERE g.retired IS NULL AND g.created+p.lifetime-p.lead>CAST(strftime('%s','now') AS INTEGER)
   AND g.successes<p.successes AND p.rotation_request=p.rotation_applied
   AND EXISTS (SELECT 1 FROM widget_protected_generations_v8_split k WHERE k.generation=g.id)
   AND EXISTS (SELECT 1 FROM js_chunks c WHERE c.generation=g.id);
CREATE VIEW IF NOT EXISTS protected_widget_chunks_v8 AS
 SELECT c.generation,c.id,c.source FROM js_chunks c
 JOIN js_generations g ON g.id=c.generation JOIN widget_protected_generations_v8 k ON k.generation=g.id CROSS JOIN runtime_policy
 WHERE coalesce(g.retired,g.created+lifetime)>CAST(strftime('%s','now') AS INTEGER);
CREATE TABLE IF NOT EXISTS backgrounds (id INTEGER PRIMARY KEY, rgb BLOB NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ip_regions (
  hash TEXT PRIMARY KEY, pending_ip TEXT, country TEXT, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ip_region_expiry ON ip_regions(expires);

CREATE TABLE IF NOT EXISTS captcha_sites (
  site_key TEXT PRIMARY KEY, origin TEXT NOT NULL, audience TEXT NOT NULL,
  purposes TEXT NOT NULL CHECK(json_valid(purposes)),
  allowed_modes TEXT NOT NULL CHECK(json_valid(allowed_modes))
) STRICT;
CREATE TABLE IF NOT EXISTS challenge_scope (
  id TEXT PRIMARY KEY, site_key TEXT NOT NULL, purpose TEXT NOT NULL, origin TEXT NOT NULL,
  audience TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS challenge_scope_expiry ON challenge_scope(expires);
CREATE TABLE IF NOT EXISTS captcha_app_credentials (
  site_key TEXT PRIMARY KEY REFERENCES captcha_sites(site_key),
  auth_hash TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE IF NOT EXISTS demo_settings (
  id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1))
) STRICT;
INSERT OR IGNORE INTO demo_settings(id) VALUES(1);
CREATE TABLE IF NOT EXISTS demo_sites (
  site_key TEXT PRIMARY KEY REFERENCES captcha_sites(site_key)
) STRICT;
CREATE TABLE IF NOT EXISTS scoped_tokens (
  hash TEXT PRIMARY KEY, site_key TEXT NOT NULL, purpose TEXT NOT NULL, origin TEXT NOT NULL,
  audience TEXT NOT NULL, mode TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS scoped_token_expiry ON scoped_tokens(expires);
CREATE TABLE IF NOT EXISTS challenge_scope_v9 (
  id TEXT PRIMARY KEY, site_key TEXT NOT NULL, purpose TEXT NOT NULL, origin TEXT NOT NULL,
  audience TEXT NOT NULL, flow TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS challenge_scope_v9_expiry ON challenge_scope_v9(expires);
CREATE TABLE IF NOT EXISTS scoped_tokens_v9 (
  hash TEXT PRIMARY KEY, site_key TEXT NOT NULL, purpose TEXT NOT NULL, origin TEXT NOT NULL,
  audience TEXT NOT NULL, mode TEXT NOT NULL, flow TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS scoped_token_v9_expiry ON scoped_tokens_v9(expires);
CREATE TABLE IF NOT EXISTS request_load (
  second INTEGER PRIMARY KEY, requests INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS widget_limits (
  bucket TEXT PRIMARY KEY, expires INTEGER NOT NULL, hits INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS widget_limit_expiry ON widget_limits(expires);
CREATE VIEW IF NOT EXISTS available_widget_v8 AS
 SELECT g.widget FROM js_generations g CROSS JOIN runtime_policy p
 WHERE coalesce(g.retired,g.created+p.lifetime)>CAST(strftime('%s','now') AS INTEGER)
   AND EXISTS (SELECT 1 FROM widget_protected_generations_v8_split k WHERE k.generation=g.id)
   AND EXISTS (SELECT 1 FROM js_chunks c WHERE c.generation=g.id)
 ORDER BY (g.retired IS NULL) DESC,g.created DESC LIMIT 1;

CREATE TABLE IF NOT EXISTS widget_ticket_source (
  salt TEXT PRIMARY KEY, source TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS widget_ticket_source_expiry ON widget_ticket_source(expires);
CREATE INDEX IF NOT EXISTS widget_ticket_source_address ON widget_ticket_source(source, expires);

CREATE TABLE IF NOT EXISTS challenge_timing (
  id TEXT PRIMARY KEY, shown_ms INTEGER NOT NULL, expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS challenge_timing_expiry ON challenge_timing(expires);
CREATE TRIGGER IF NOT EXISTS challenge_timing_v8
 AFTER UPDATE OF answer ON challenges
 WHEN OLD.answer IS NULL AND NEW.answer IS NOT NULL
 BEGIN
   INSERT OR REPLACE INTO challenge_timing VALUES(NEW.id,CAST((julianday()-2440587.5)*86400000 AS INTEGER),NEW.expires);
 END;
