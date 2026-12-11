INSERT INTO behavior_bursts(device,hits,expires) VALUES (?,1,?)
ON CONFLICT(device) DO UPDATE SET
  hits=CASE WHEN expires=excluded.expires THEN min(8,hits+1) ELSE 1 END,
  expires=excluded.expires;
