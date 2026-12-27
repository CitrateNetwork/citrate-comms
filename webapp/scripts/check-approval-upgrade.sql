-- Optional Comms 0004 preflight on an isolated snapshot. Use a read-only role
-- and psql -X -v ON_ERROR_STOP=1 -f scripts/check-approval-upgrade.sql.
-- Nothing is migrated. This check covers only the approval table prerequisite.
-- Stop on any error. Never clear pending decisions or invent a tool or payload.
-- Retain the original snapshot and journal for an owner-reviewed conversion.
DO $check$
DECLARE
  approvals boolean := to_regclass('public.agent_approvals') IS NOT NULL;
  journal boolean := to_regclass('drizzle.__drizzle_migrations') IS NOT NULL;
  tags bigint[] := ARRAY[]::bigint[];
  expected constant bigint[] := ARRAY[1782147923453,1782166267161,1782224555192,1782239776931,1782242600576]::bigint[];
  n integer;
  tool_present boolean;
BEGIN
  IF journal THEN
    SELECT coalesce(array_agg(created_at ORDER BY id), ARRAY[]::bigint[])
      INTO tags FROM drizzle.__drizzle_migrations;
  END IF;
  n := cardinality(tags);
  IF tags[1:least(n,5)] IS DISTINCT FROM expected[1:least(n,5)] THEN
    RAISE EXCEPTION 'STOP: unexpected migration history through step 0004';
  END IF;
  IF n < 3 THEN
    IF approvals OR (n = 0 AND to_regclass('public.workspaces') IS NOT NULL) THEN
      RAISE EXCEPTION 'STOP: application tables and migration history disagree';
    END IF;
    RAISE NOTICE 'Approval table not yet introduced. No existing approvals to carry through 0004.';
    RETURN;
  END IF;
  IF NOT approvals THEN
    RAISE EXCEPTION 'STOP: approval table missing from a versioned database';
  END IF;
  SELECT EXISTS (
    SELECT 1 FROM pg_catalog.pg_attribute
    WHERE attrelid = 'public.agent_approvals'::regclass
      AND attname = 'tool' AND NOT attisdropped
  ) INTO tool_present;
  IF n >= 5 THEN
    IF NOT tool_present OR NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_attribute
      WHERE attrelid = 'public.agent_approvals'::regclass
        AND attname = 'tool' AND NOT attisdropped AND attnotnull
        AND atttypid = 'text'::regtype
    ) THEN
      RAISE EXCEPTION 'STOP: step 0004 is recorded but required tool definition is missing';
    END IF;
    RAISE NOTICE 'Step 0004 already recorded. Required tool column present.';
    RETURN;
  END IF;
  IF tool_present THEN
    RAISE EXCEPTION 'STOP: tool column already present before step 0004';
  END IF;
  IF EXISTS (SELECT 1 FROM public.agent_approvals) THEN
    RAISE EXCEPTION 'STOP: step 0004 requires an empty legacy approval table. Preserve records and obtain a reviewed conversion.';
  END IF;
  RAISE NOTICE 'No existing approval rows at snapshot time. Recheck with writers paused before upgrade.';
END
$check$;
