INSERT INTO behavior_daily(day, assessed, elevated, retried) VALUES (?,1,?,?)
ON CONFLICT(day) DO UPDATE SET assessed=assessed+1,elevated=elevated+excluded.elevated,retried=retried+excluded.retried;
