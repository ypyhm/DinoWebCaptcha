-- Run once on a legacy SQLite database after applying schema.sql.
BEGIN IMMEDIATE;
UPDATE configuration
SET rotation_minutes=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='rotation_minutes'),rotation_minutes),
    lead_minutes=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='lead_minutes'),lead_minutes),
    success_limit=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='success_limit'),success_limit),
    grace_minutes=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='grace_minutes'),grace_minutes),
    ip_limit=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='ip_limit'),ip_limit),
    outside_limit=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='outside_limit'),outside_limit),
    fingerprint_limit=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='fingerprint_limit'),fingerprint_limit),
    retired_weight=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='retired_weight'),retired_weight),
    scatter=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='scatter'),scatter),
    ipnet_enabled=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='ipnet_enabled'),ipnet_enabled),
    ipnet_per_minute=COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='ipnet_per_minute'),ipnet_per_minute),
    obfuscation=COALESCE((SELECT value FROM settings WHERE key='obfuscation'),obfuscation),
    rotation_request=rotation_request+1
WHERE id=1;
DROP VIEW IF EXISTS available_js_chunks;
DROP VIEW IF EXISTS ready_split_widget;
DROP VIEW IF EXISTS ready_widget;
DROP VIEW IF EXISTS runtime_settings;
DROP TABLE settings;
COMMIT;
