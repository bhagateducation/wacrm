-- ============================================================
-- 071: Defense-in-depth for the `anon` (not signed in) role.
--
-- Hosted Supabase projects created with "Grant API access to new
-- tables automatically" give `anon` full privileges on every table
-- in `public`. Row Level Security still hides every row from a
-- signed-out caller, but the app never queries a table without a
-- session (064 grants tables to `authenticated` only), so `anon`
-- needs no table access at all. Removing it means RLS is no longer
-- the only lock.
--
-- SECURITY DEFINER functions are executable by PUBLIC by default.
-- Of the ones in this schema only peek_invitation() is meant to be
-- called before sign-in (the /join/<token> preview). The rest are
-- either trigger functions (never called through the API; a
-- trigger fires regardless of EXECUTE privilege) or RPCs that
-- require auth.uid().
--
-- Also pins search_path on the four helper functions the Supabase
-- linter reports as "Function Search Path Mutable".
--
-- Idempotent: safe to re-run.
-- ============================================================

-- 1. No direct table / sequence access for signed-out callers.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM anon;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM anon;

-- 2. SECURITY DEFINER functions: signed-in only, or trigger-only.
DO $$
DECLARE
  fn TEXT;
BEGIN
  -- Trigger functions: nobody calls these through the API.
  FOREACH fn IN ARRAY ARRAY[
    'public.broadcast_recipient_aggregate_trigger()',
    'public.handle_new_user()',
    'public.notify_conversation_assigned()'
  ] LOOP
    IF to_regprocedure(fn) IS NOT NULL THEN
      EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon, authenticated', fn);
    END IF;
  END LOOP;

  -- RPCs / RLS helpers that need a signed-in user.
  FOREACH fn IN ARRAY ARRAY[
    'public.is_account_member(uuid, public.account_role_enum)',
    'public.touch_presence(text)',
    'public.redeem_invitation(text)',
    'public.set_member_role(uuid, public.account_role_enum)',
    'public.transfer_account_ownership(uuid)'
  ] LOOP
    IF to_regprocedure(fn) IS NOT NULL THEN
      EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon', fn);
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO authenticated, service_role', fn);
    END IF;
  END LOOP;
END $$;

-- 3. Pin search_path on helper functions flagged by the linter.
DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN
    SELECT p.oid::regprocedure AS sig
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.proname IN (
        'update_updated_at_column',
        '_bcast_cols_for_status',
        'update_ai_configs_updated_at',
        'update_ai_knowledge_documents_updated_at'
      )
  LOOP
    EXECUTE format('ALTER FUNCTION %s SET search_path = public, pg_temp', r.sig);
  END LOOP;
END $$;
