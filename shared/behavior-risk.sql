WITH inputs(id, signals, source, now, challenge_mode) AS (
  SELECT ?1, CASE WHEN length(?2) <= 512 AND json_valid(?2) THEN ?2 ELSE '{}' END, ?3, ?4, ?5
), context AS (
  SELECT inputs.*, s.site_key, p.mode AS policy,
         json_extract(signals,'$.input') AS modality,
         json_extract(signals,'$.elapsed') AS elapsed,
         json_extract(signals,'$.first_ms') AS first_ms,
         max(0, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) - t.shown_ms) AS wall,
         inputs.source <> g.source AS moved,
         EXISTS (SELECT 1 FROM behavior_bursts WHERE device=g.device AND expires>inputs.now AND hits>=3) AS burst,
         (SELECT coalesce(sum(score),0) FROM reputation WHERE subject IN (g.source,g.device) AND expires>inputs.now) AS prior
    FROM inputs JOIN challenge_timing t USING(id) JOIN hashwx_gates g USING(id) JOIN challenge_scope_v9 s USING(id)
    CROSS JOIN behavior_policy p
   WHERE p.id=1 AND p.mode<>0
), checked AS (
  SELECT *, wall BETWEEN 180 AND 750 AS fast,
         json_type(signals,'$.first_ms')='integer' AND first_ms BETWEEN 0 AND elapsed AS has_first,
         json_type(signals,'$.v')='integer' AND json_extract(signals,'$.v')=1
           AND json_type(signals,'$.elapsed')='integer' AND json_extract(signals,'$.elapsed') BETWEEN 0 AND 180000
           AND json_type(signals,'$.trusted')='integer' AND json_extract(signals,'$.trusted') BETWEEN 0 AND 255
           AND json_type(signals,'$.synthetic')='integer' AND json_extract(signals,'$.synthetic') BETWEEN 0 AND 255
           AND json_extract(signals,'$.input') IN ('mouse','touch','pen','keyboard','assistive','unknown') AS valid
    FROM context
), features AS (
  SELECT c.*, burst AND fast AS repeated,
         coalesce(valid AND json_extract(signals,'$.trusted')=0 AND json_extract(signals,'$.synthetic')>0,0) AS synthetic,
         coalesce(valid AND json_extract(signals,'$.elapsed')>wall+1200,0) AS inconsistent,
         coalesce(fast AND valid AND json_type(signals,'$.drag_moves')='integer'
           AND json_extract(signals,'$.drag_moves') BETWEEN 10 AND 255 AND json_extract(signals,'$.drag_turns')=0,0) AS straight,
         valid AND json_extract(signals,'$.input')='mouse' AND json_extract(signals,'$.trusted')>=4
           AND json_extract(signals,'$.min_gap')>=0 AND json_extract(signals,'$.max_gap')<=30
           AND json_extract(signals,'$.max_gap')>=json_extract(signals,'$.min_gap')
           AND json_extract(signals,'$.max_gap')-json_extract(signals,'$.min_gap')<=8 AS uniform,
         coalesce(valid AND has_first AND m.samples>=32
           AND elapsed<max(220,min(m.elapsed_center*0.60,m.elapsed_center-3.0*m.elapsed_deviation)),0) AS short_total,
         coalesce(valid AND has_first AND m.samples>=32
           AND first_ms<max(60,min(m.first_center*0.60,m.first_center-3.0*m.first_deviation)),0) AS early_start
    FROM checked c LEFT JOIN behavior_models m ON m.site_key=c.site_key AND m.challenge_mode=c.challenge_mode
      AND m.input=c.modality AND m.updated>c.now-172800
), evaluated AS (
  SELECT *,
         CASE WHEN short_total AND early_start THEN 2
              WHEN (short_total OR early_start) AND (repeated OR coalesce(uniform,0)) THEN 1 ELSE 0 END AS learned,
         valid AND has_first AND modality IN ('mouse','touch','pen','keyboard','assistive')
           AND json_extract(signals,'$.trusted')>0 AND json_extract(signals,'$.synthetic')=0
           AND elapsed BETWEEN 450 AND 20000 AND first_ms>=90 AND wall BETWEEN 900 AND 30000 AND elapsed<=wall+150
           AND NOT moved AND prior=0 AND NOT burst AND NOT inconsistent AND NOT coalesce(uniform,0)
           AND NOT (short_total AND early_start) AS train
    FROM features
), rated AS (
  SELECT policy, fast, moved, prior, train, coalesce(valid,0) OR repeated AS assessed,
         2 * synthetic + 2 * inconsistent + coalesce(uniform,0)
           + 2 * repeated + learned
           + (straight AND coalesce(uniform,0))
           + (fast AND (synthetic OR coalesce(uniform,0))) AS score,
         synthetic OR inconsistent OR (learned=2 AND repeated AND moved AND prior>=10) AS corroborated
    FROM evaluated
)
SELECT coalesce(max(assessed),0) AS assessed, coalesce(max(score),0) AS score,
       coalesce(max(CASE WHEN policy=2 THEN min(score,3) ELSE 0 END),0) AS penalty,
       coalesce(max(policy=2 AND fast AND score>=4 AND corroborated AND (moved OR prior>=10)),0) AS retry,
       coalesce(max(fast),0) AS fast,
       coalesce(max(train),0) AS train
  FROM rated;
