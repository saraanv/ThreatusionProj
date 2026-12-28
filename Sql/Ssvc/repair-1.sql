-- REVIEW ONLY. Execute separately after approval and preview. Target is deliberately fixed.
-- Any SQL error aborts the transaction. Issue ROLLBACK before retrying.
BEGIN;
SET LOCAL lock_timeout = '5s';

WITH evidence AS MATERIALIZED (
    SELECT s."Id" AS sid, s."ExternalRecordId" AS cve, s."PayloadHash" AS original_hash,
           s."PayloadJson"::json AS doc
    FROM "SourceRecords" s JOIN "ThreatSources" p ON p."Id" = s."ThreatSourceId"
    WHERE p."Code" = 'NVD' AND s."Id" = 1 AND s."ExternalRecordId" = 'CVE-2026-104931'
      AND EXISTS (SELECT 1 FROM "VulnerabilitySsvcAssessments" a
                  WHERE a."SourceRecordId" = s."Id" AND
                    (a."Exploitation" IS NULL OR a."Automatable" IS NULL OR a."TechnicalImpact" IS NULL))
    FOR UPDATE OF s FOR SHARE OF p
), matched AS (
    SELECT e.*, a."Id" AS aid, a."EvidencePath" AS path, a."Contributor" AS contributor,
           a."AssessmentVersion" AS version, a."Role" AS role_name,
           a."Exploitation" AS old_e, a."Automatable" AS old_a, a."TechnicalImpact" AS old_t,
           j.item, j.item->'ssvcData' AS data
    FROM evidence e
    JOIN "VulnerabilitySsvcAssessments" a ON a."SourceRecordId" = e.sid
    LEFT JOIN LATERAL json_array_elements(
        CASE WHEN json_typeof(e.doc #> '{metrics,ssvcV203}') = 'array'
             THEN e.doc #> '{metrics,ssvcV203}' ELSE '[]'::json END
    ) WITH ORDINALITY AS j(item, pos)
      ON a."EvidencePath" = '$.metrics.ssvcV203[' || (j.pos - 1)::text || ']'
    WHERE a."Exploitation" IS NULL OR a."Automatable" IS NULL OR a."TechnicalImpact" IS NULL
), candidates AS (
    SELECT m.*, v.new_e, v.new_a, v.new_t, v.ambiguous, v.malformed, v.repeated,
        -- Use json rather than jsonb so duplicate object keys remain observable.
        EXISTS (
            SELECT 1 FROM (VALUES (doc), (doc->'metrics'), (item), (data)) AS objects(obj)
            CROSS JOIN LATERAL (
                SELECT key FROM json_each(CASE WHEN json_typeof(obj) = 'object' THEN obj ELSE '{}'::json END)
                GROUP BY key HAVING count(*) > 1
            ) duplicates
        ) AS duplicate_keys
    FROM matched m
    CROSS JOIN LATERAL (
        WITH objects AS (
            SELECT 0::bigint AS position_no, m.data AS obj
            UNION ALL
            SELECT pos, opt FROM json_array_elements(
                CASE WHEN json_typeof(m.data->'options') = 'array' THEN m.data->'options'
                     ELSE '[]'::json END
            ) WITH ORDINALITY opts(opt, pos)
        ), entries AS (
            SELECT o.position_no, pair.key, pair.value,
                   CASE pair.key
                     WHEN 'exploitation' THEN 'e' WHEN 'Exploitation' THEN 'e'
                     WHEN 'automatable' THEN 'a' WHEN 'Automatable' THEN 'a'
                     WHEN 'technicalImpact' THEN 't' WHEN 'Technical Impact' THEN 't'
                   END AS field,
                   (pair.value #>> '{}') COLLATE "C" AS val
            FROM objects o CROSS JOIN LATERAL json_each(
                CASE WHEN json_typeof(o.obj) = 'object' THEN o.obj ELSE '{}'::json END
            ) pair
            WHERE o.position_no > 0 OR pair.key IN ('exploitation','automatable','technicalImpact')
        )
        SELECT min(val) FILTER (WHERE field = 'e') AS new_e,
               min(val) FILTER (WHERE field = 'a') AS new_a,
               min(val) FILTER (WHERE field = 't') AS new_t,
               EXISTS (SELECT 1 FROM entries WHERE field IS NOT NULL GROUP BY field
                       HAVING count(DISTINCT val) > 1) AS ambiguous,
               EXISTS (SELECT 1 FROM entries WHERE field IS NOT NULL GROUP BY field
                       HAVING count(*) > 1) AS repeated,
               EXISTS (SELECT 1 FROM objects WHERE json_typeof(obj) IS DISTINCT FROM 'object')
               OR EXISTS (SELECT 1 FROM entries GROUP BY position_no, key HAVING count(*) > 1)
               OR EXISTS (SELECT 1 FROM entries WHERE field IS NOT NULL AND
                   (json_typeof(value) <> 'string' OR val !~ '[^[:space:]]' OR octet_length(val) > 100))
                   AS malformed
        FROM entries
    ) v
), review AS (
    SELECT sid, cve, aid, path, original_hash, contributor, version, role_name,
           old_e, old_a, old_t, new_e, new_a, new_t, repeated, ambiguous,
           CASE
             WHEN item IS NULL THEN 'path mismatch'
             WHEN duplicate_keys OR malformed OR json_typeof(data->'options') IS DISTINCT FROM 'array'
                 THEN 'malformed or duplicate keys'
             WHEN doc->>'id' IS DISTINCT FROM cve OR item->>'source' IS DISTINCT FROM contributor
               OR data->>'version' IS DISTINCT FROM version OR data->>'role' IS DISTINCT FROM role_name
                 THEN 'identity or metadata mismatch'
             WHEN ambiguous THEN 'conflicting options'
             WHEN (old_e IS NOT NULL AND old_e IS DISTINCT FROM new_e)
               OR (old_a IS NOT NULL AND old_a IS DISTINCT FROM new_a)
               OR (old_t IS NOT NULL AND old_t IS DISTINCT FROM new_t)
                 THEN 'stored value mismatch'
             WHEN (old_e IS NULL AND new_e IS NOT NULL) OR (old_a IS NULL AND new_a IS NOT NULL)
               OR (old_t IS NULL AND new_t IS NOT NULL) THEN 'eligible'
             ELSE 'no supported gap'
           END AS decision
    FROM candidates
)
UPDATE "VulnerabilitySsvcAssessments" a
SET "Exploitation" = COALESCE(a."Exploitation", r.new_e),
    "Automatable" = COALESCE(a."Automatable", r.new_a),
    "TechnicalImpact" = COALESCE(a."TechnicalImpact", r.new_t)
FROM review r
WHERE r.decision = 'eligible' AND r.sid = 1 AND a."SourceRecordId" = r.sid
  AND a."Id" = r.aid AND a."EvidencePath" = r.path
  AND a."Contributor" IS NOT DISTINCT FROM r.contributor
  AND a."AssessmentVersion" IS NOT DISTINCT FROM r.version
  AND a."Role" IS NOT DISTINCT FROM r.role_name
  AND a."Exploitation" IS NOT DISTINCT FROM r.old_e
  AND a."Automatable" IS NOT DISTINCT FROM r.old_a
  AND a."TechnicalImpact" IS NOT DISTINCT FROM r.old_t
RETURNING a."Id", a."SourceRecordId", a."EvidencePath", r.original_hash,
          a."Exploitation", a."Automatable", a."TechnicalImpact";

COMMIT;

-- Verification. Compare with the preview, then rerun preview-1.sql (no eligible rows expected).
SELECT s."Id", s."PayloadHash", a."Id" AS assessment_id, a."EvidencePath", a."Contributor",
       a."AssessmentVersion", a."Role", a."AssessedAtUtc",
       a."Exploitation", a."Automatable", a."TechnicalImpact"
FROM "SourceRecords" s
JOIN "ThreatSources" p ON p."Id" = s."ThreatSourceId"
JOIN "VulnerabilitySsvcAssessments" a ON a."SourceRecordId" = s."Id"
WHERE p."Code" = 'NVD' AND s."Id" = 1 AND s."ExternalRecordId" = 'CVE-2026-104931'
ORDER BY a."Id";
