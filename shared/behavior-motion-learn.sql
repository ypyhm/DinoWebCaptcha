INSERT INTO behavior_motion_models(site_key,challenge_mode,metric,samples,center,deviation,expires)
SELECT s.site_key,?2,j.key,1,j.value,max(0.12,j.value*0.25),?4+172800
  FROM challenge_scope_v9 s, json_each(?3) j
 WHERE s.id=?1
ON CONFLICT(site_key,challenge_mode,metric) DO UPDATE SET
  samples=CASE WHEN expires<=?4 THEN 1 ELSE min(1000000,samples+1) END,
  center=CASE WHEN expires<=?4 THEN excluded.center ELSE
    center+0.08*max(-2.5*deviation,min(2.5*deviation,excluded.center-center)) END,
  deviation=CASE WHEN expires<=?4 THEN excluded.deviation ELSE
    max(CASE metric WHEN 'speed_variation' THEN 0.06 WHEN 'pause_ratio' THEN 0.08 ELSE 0.03 END,
        0.92*deviation+0.08*min(2.5*deviation,abs(excluded.center-center))) END,
  expires=excluded.expires;
