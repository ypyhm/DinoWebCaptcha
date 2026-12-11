INSERT INTO behavior_models
SELECT site_key,?2,?3,1,?4,max(90,?4*0.25),?5,max(45,?5*0.25),?6
  FROM challenge_scope_v9 WHERE id=?1
ON CONFLICT(site_key,challenge_mode,input) DO UPDATE SET
  samples=CASE WHEN updated<=excluded.updated-172800 THEN 1 ELSE min(1000000,samples+1) END,
  elapsed_center=CASE WHEN updated<=excluded.updated-172800 THEN excluded.elapsed_center ELSE
    elapsed_center+0.08*max(-2.5*elapsed_deviation,min(2.5*elapsed_deviation,excluded.elapsed_center-elapsed_center)) END,
  elapsed_deviation=CASE WHEN updated<=excluded.updated-172800 THEN excluded.elapsed_deviation ELSE
    max(90,elapsed_deviation*0.92+0.08*min(2.5*elapsed_deviation,abs(excluded.elapsed_center-elapsed_center))) END,
  first_center=CASE WHEN updated<=excluded.updated-172800 THEN excluded.first_center ELSE
    first_center+0.08*max(-2.5*first_deviation,min(2.5*first_deviation,excluded.first_center-first_center)) END,
  first_deviation=CASE WHEN updated<=excluded.updated-172800 THEN excluded.first_deviation ELSE
    max(45,first_deviation*0.92+0.08*min(2.5*first_deviation,abs(excluded.first_center-first_center))) END,
  updated=excluded.updated;
