INSERT INTO behavior_training_claims(site_key,challenge_mode,input,device,source,expires)
SELECT s.site_key,?2,?3,g.device,g.source,?4+21600
  FROM challenge_scope_v9 s JOIN hashwx_gates g USING(id)
 WHERE id=?1 AND (SELECT frozen_at IS NULL FROM behavior_model_settings WHERE id=1) AND NOT EXISTS (
   SELECT 1 FROM behavior_training_claims recent
    WHERE recent.site_key=s.site_key AND recent.challenge_mode=?2 AND recent.input=?3
      AND recent.source=g.source AND recent.expires>?4+21000
 )
ON CONFLICT(site_key,challenge_mode,input,device) DO UPDATE SET source=excluded.source,expires=excluded.expires
WHERE behavior_training_claims.expires<=?4;
