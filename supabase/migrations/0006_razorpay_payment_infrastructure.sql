-- Migration 0006: Razorpay payment infrastructure (additive phase)
-- Implements the approved fifth-pass design with sixth-pass B1-B4 corrections.
-- Additive only: legacy refund integrity is enforced by Migration 0007 after
-- the operator reconciliation window. This file must be applied transactionally
-- with Migration 0007 held back until that window completes.

BEGIN;

-- B3 prerequisite: pgcrypto provides the in-database SHA-256 digest used by
-- register_webhook_event. The environment must provide the extensions schema;
-- availability is verified at staging before this is applied anywhere.
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

DO $pgcrypto_check$
BEGIN
  IF pg_catalog.to_regprocedure('extensions.digest(bytea,text)') IS NULL THEN
    RAISE EXCEPTION 'pgcrypto must provide extensions.digest(bytea,text); install pgcrypto into the extensions schema before applying this migration';
  END IF;
END;
$pgcrypto_check$;

-- Dedicated operator role for RPC #14 (correction) only. No password is ever
-- stored in source control; credential provisioning happens interactively by a
-- DBA-equivalent session and is distributed only as a server-side secret.
-- Reachable ONLY via direct pgwire login as this role (see RPC #14 header);
-- never via PostgREST, where session_user is always the authenticator role.
CREATE ROLE dailo_refund_operator LOGIN CONNECTION LIMIT 2;

-- ---------------------------------------------------------------------------
-- Orders: payment/creation columns and integrity constraints
-- ---------------------------------------------------------------------------
ALTER TABLE public.orders
  ADD COLUMN IF NOT EXISTS razorpay_creation_status text NOT NULL DEFAULT 'none'
    CHECK (razorpay_creation_status IN ('none', 'in_progress', 'uncertain', 'created', 'quarantined')),
  ADD COLUMN IF NOT EXISTS razorpay_creation_claim_token uuid,
  ADD COLUMN IF NOT EXISTS razorpay_creation_claim_epoch bigint NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS razorpay_creation_lease_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS paid_at timestamptz,
  ADD COLUMN IF NOT EXISTS payment_method text,
  ADD COLUMN IF NOT EXISTS refunded_amount_paise bigint NOT NULL DEFAULT 0;

ALTER TABLE public.orders
  ADD CONSTRAINT orders_total_amount_equals_quantity_unit_price
    CHECK (total_amount::bigint = quantity::bigint * unit_price::bigint),
  ADD CONSTRAINT orders_refunded_amount_paise_bounds
    CHECK (refunded_amount_paise >= 0
           AND refunded_amount_paise <= total_amount::bigint * 100);

-- B2/F2: a Razorpay order/payment belongs to exactly one DAILO order.
CREATE UNIQUE INDEX IF NOT EXISTS orders_razorpay_order_id_uidx
  ON public.orders (razorpay_order_id) WHERE razorpay_order_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS orders_razorpay_payment_id_uidx
  ON public.orders (razorpay_payment_id) WHERE razorpay_payment_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Creation attempts (B1: one-time POST authorization lives here)
-- ---------------------------------------------------------------------------
CREATE TABLE public.razorpay_creation_attempts (
  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
  order_id uuid NOT NULL REFERENCES public.orders (id),
  claim_token uuid NOT NULL,
  claim_epoch bigint NOT NULL,
  claim_origin text NOT NULL CHECK (claim_origin IN ('initial', 'reclaim')),
  requires_search boolean NOT NULL,
  status text NOT NULL DEFAULT 'started'
    CHECK (status IN ('started', 'created', 'rejected', 'uncertain', 'recovered', 'superseded')),
  search_result text CHECK (search_result IS NULL
    OR search_result IN ('found', 'not_found', 'inconclusive')),
  searched_receipt text,
  search_checked_at timestamptz,
  observed_razorpay_order_id text,
  razorpay_order_id text,
  post_authorization_id uuid,
  post_authorized_at timestamptz,
  error_detail text,
  started_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  finished_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  CONSTRAINT razorpay_creation_attempts_post_auth_paired CHECK (
    (post_authorization_id IS NULL AND post_authorized_at IS NULL)
    OR (post_authorization_id IS NOT NULL AND post_authorized_at IS NOT NULL)),
  CONSTRAINT razorpay_creation_attempts_found_requires_observed CHECK (
    search_result IS DISTINCT FROM 'found' OR observed_razorpay_order_id IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS razorpay_creation_attempts_one_started_uidx
  ON public.razorpay_creation_attempts (order_id) WHERE status = 'started';
CREATE UNIQUE INDEX IF NOT EXISTS razorpay_creation_attempts_post_authorization_uidx
  ON public.razorpay_creation_attempts (post_authorization_id)
  WHERE post_authorization_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS razorpay_creation_attempts_order_idx
  ON public.razorpay_creation_attempts (order_id, started_at);

-- ---------------------------------------------------------------------------
-- Webhook inbox: originals (bytea preserves exact signed bytes, incl. invalid UTF-8)
-- ---------------------------------------------------------------------------
CREATE TABLE public.webhook_events (
  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
  dedupe_key text NOT NULL,
  event_id text,
  payload_hash text NOT NULL
    CONSTRAINT webhook_events_payload_hash_format CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
  payload_hash_conflict boolean NOT NULL DEFAULT false,
  raw_body bytea NOT NULL,
  parsed_payload jsonb,
  payload_parse_error text,
  event_type text,
  razorpay_order_id text,
  razorpay_payment_id text,
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'in_progress', 'completed', 'dead_letter')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  lease_token uuid,
  lease_expires_at timestamptz,
  last_error text,
  quarantine_reason text,
  received_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  processed_at timestamptz,
  completed_order_id uuid REFERENCES public.orders (id),
  CONSTRAINT webhook_events_dedupe_key_unique UNIQUE (dedupe_key),
  CONSTRAINT webhook_events_dedupe_key_shape CHECK (
    dedupe_key LIKE 'evt:%' OR dedupe_key LIKE 'sha256:%'),
  CONSTRAINT webhook_events_parsed_or_error CHECK (
    parsed_payload IS NOT NULL OR payload_parse_error IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS webhook_events_claim_idx
  ON public.webhook_events (status, next_attempt_at, received_at);
CREATE INDEX IF NOT EXISTS webhook_events_payment_idx
  ON public.webhook_events (razorpay_payment_id);

-- Conflicting deliveries: preserved separately, never mutating the original.
CREATE TABLE public.webhook_conflict_deliveries (
  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
  original_event_id uuid NOT NULL REFERENCES public.webhook_events (id),
  dedupe_key text NOT NULL,
  payload_hash text NOT NULL
    CONSTRAINT webhook_conflict_deliveries_payload_hash_format
    CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
  raw_body bytea NOT NULL,
  received_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  conflict_reason text NOT NULL
);
CREATE INDEX IF NOT EXISTS webhook_conflict_deliveries_original_idx
  ON public.webhook_conflict_deliveries (original_event_id, received_at);

-- ---------------------------------------------------------------------------
-- Refund ledger: provider refunds + linked corrections (B2)
-- ---------------------------------------------------------------------------
CREATE TABLE public.razorpay_refunds (
  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
  entry_kind text NOT NULL CHECK (entry_kind IN ('refund', 'correction')),
  razorpay_refund_id text,
  corrects_refund_id uuid REFERENCES public.razorpay_refunds (id),
  order_id uuid NOT NULL REFERENCES public.orders (id),
  razorpay_payment_id text NOT NULL,
  amount_paise bigint NOT NULL,
  currency text NOT NULL DEFAULT 'INR' CHECK (currency = 'INR'),
  status text NOT NULL
    CHECK (status IN ('pending', 'succeeded', 'failed')),
  provider_status text,
  provider_created_at timestamptz,
  recorded_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  provenance text NOT NULL CHECK (provenance IN (
    'provider_event', 'provider_fetch', 'provider_reconciliation',
    'legacy_backfill_inferred', 'correction', 'manual_reconciliation')),
  correction_reason text,
  corrected_by text,
  resulting_cumulative_paise bigint,
  webhook_event_id uuid REFERENCES public.webhook_events (id),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  CONSTRAINT razorpay_refunds_kind_shape CHECK (
    (entry_kind = 'refund' AND razorpay_refund_id IS NOT NULL
      AND corrects_refund_id IS NULL AND amount_paise > 0)
    OR
    (entry_kind = 'correction' AND razorpay_refund_id IS NULL
      AND corrects_refund_id IS NOT NULL AND amount_paise <> 0)),
  CONSTRAINT razorpay_refunds_correction_status CHECK (
    entry_kind <> 'correction' OR status = 'succeeded'),
  CONSTRAINT razorpay_refunds_correction_provenance CHECK (
    entry_kind <> 'correction' OR provenance = 'provider_reconciliation'
    OR (provenance = 'correction'
        AND correction_reason IS NOT NULL AND pg_catalog.btrim(correction_reason) <> ''
        AND corrected_by IS NOT NULL AND pg_catalog.btrim(corrected_by) <> ''
        AND resulting_cumulative_paise IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS razorpay_refunds_provider_refund_id_uidx
  ON public.razorpay_refunds (razorpay_refund_id) WHERE entry_kind = 'refund';
CREATE UNIQUE INDEX IF NOT EXISTS razorpay_refunds_corrects_refund_id_uidx
  ON public.razorpay_refunds (corrects_refund_id) WHERE entry_kind = 'correction';
CREATE INDEX IF NOT EXISTS razorpay_refunds_order_idx
  ON public.razorpay_refunds (order_id, status);

-- Legacy paid timestamp backfill from pre-existing columns only (inferred
-- approximation, documented in the design). Runs before the guard trigger
-- exists so existing rows are consistent when the trigger starts firing.
UPDATE public.orders
SET paid_at = COALESCE(updated_at, created_at)
WHERE payment_status IN ('paid', 'refunded') AND paid_at IS NULL;

UPDATE public.orders
SET razorpay_creation_status = 'created'
WHERE razorpay_order_id IS NOT NULL AND razorpay_creation_status = 'none';

-- ---------------------------------------------------------------------------
-- Row-level security and table privileges (F6: RPC-only mutation)
-- ---------------------------------------------------------------------------
ALTER TABLE public.razorpay_creation_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_conflict_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.razorpay_refunds ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.razorpay_creation_attempts, public.webhook_events,
  public.webhook_conflict_deliveries, public.razorpay_refunds
  FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.razorpay_creation_attempts, public.webhook_events,
  public.webhook_conflict_deliveries, public.razorpay_refunds TO service_role;
-- Orders privileges for service_role: SELECT plus a column-level INSERT
-- limited to exactly the columns the create-order Edge Function writes.
-- All other privileges (UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER) are
-- revoked; every financial column (Razorpay IDs, paid_at, payment_method,
-- refund cache, creation claim fields) is absent from the grant, so those
-- columns can only take their safe defaults on direct inserts. The
-- validate_financial_insert trigger below additionally rejects any insert
-- (by any role) carrying a forged paid/refunded state, provider identity,
-- or refund balance. Authenticated fulfilment policies/grants are untouched.
REVOKE ALL ON public.orders FROM service_role;
GRANT SELECT ON public.orders TO service_role;
GRANT INSERT (
  order_number, idempotency_key, customer_name, customer_phone,
  customer_email, house_building, street_locality, landmark, city, state,
  pincode, product_name, quantity, unit_price, total_amount,
  payment_status, fulfilment_status
) ON public.orders TO service_role;
REVOKE ALL ON public.orders FROM anon;

-- INSERT guard: a newly inserted order must start financially pristine.
-- Forged paid/refunded states, provider identifiers, or refund balances
-- are rejected regardless of the inserting role; legitimate create-order
-- inserts (pending, awaiting fulfilment, no provider identity) pass.
CREATE OR REPLACE FUNCTION public.validate_financial_insert()
RETURNS trigger
LANGUAGE plpgsql SET search_path = ''
AS $trg$
BEGIN
  IF NEW.payment_status IS DISTINCT FROM 'pending'
     OR NEW.fulfilment_status IS DISTINCT FROM 'awaiting_bhunel_order'
     OR NEW.razorpay_order_id IS NOT NULL
     OR NEW.razorpay_payment_id IS NOT NULL
     OR NEW.paid_at IS NOT NULL
     OR NEW.payment_method IS NOT NULL
     OR NEW.refunded_amount_paise <> 0
     OR NEW.razorpay_creation_status IS DISTINCT FROM 'none'
     OR NEW.razorpay_creation_claim_token IS NOT NULL
     OR COALESCE(NEW.razorpay_creation_claim_epoch, -1) <> 0
     OR NEW.razorpay_creation_lease_expires_at IS NOT NULL THEN
    RAISE EXCEPTION 'forged financial state on INSERT';
  END IF;
  RETURN NEW;
END;
$trg$;

DROP TRIGGER IF EXISTS validate_financial_insert ON public.orders;
CREATE TRIGGER validate_financial_insert
BEFORE INSERT ON public.orders
FOR EACH ROW
EXECUTE FUNCTION public.validate_financial_insert();

-- ---------------------------------------------------------------------------
-- Financial guard trigger (B3)
-- Invariants: immutability, write-once IDs, legal transitions, and whenever
-- protected fields change the cache must equal the ledger's succeeded sum.
-- Privileged transitions additionally require the transaction-local RPC flag;
-- fulfilment-only updates do not fire this trigger (WHEN clause).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.validate_financial_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $trg$
DECLARE
  v_sum bigint;
  v_legal boolean;
BEGIN
  -- Immutable commercial fields.
  IF NEW.order_number IS DISTINCT FROM OLD.order_number
     OR NEW.quantity IS DISTINCT FROM OLD.quantity
     OR NEW.unit_price IS DISTINCT FROM OLD.unit_price
     OR NEW.total_amount IS DISTINCT FROM OLD.total_amount THEN
    RAISE EXCEPTION 'financial fields are immutable';
  END IF;

  -- Privileged transitions require the RPC financial-write flag.
  IF pg_catalog.current_setting('dailo.financial_write', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'financial transition requires RPC';
  END IF;

  -- Write-once provider identity.
  IF OLD.razorpay_order_id IS NOT NULL AND NEW.razorpay_order_id IS DISTINCT FROM OLD.razorpay_order_id THEN
    RAISE EXCEPTION 'razorpay_order_id is write-once';
  END IF;
  IF OLD.razorpay_payment_id IS NOT NULL AND NEW.razorpay_payment_id IS DISTINCT FROM OLD.razorpay_payment_id THEN
    RAISE EXCEPTION 'razorpay_payment_id is write-once';
  END IF;
  IF OLD.paid_at IS NOT NULL AND NEW.paid_at IS DISTINCT FROM OLD.paid_at THEN
    RAISE EXCEPTION 'paid_at is write-once';
  END IF;

  -- Creation-state legality (same-state always permitted).
  v_legal := (NEW.razorpay_creation_status = OLD.razorpay_creation_status)
    OR (OLD.razorpay_creation_status = 'none' AND NEW.razorpay_creation_status IN ('in_progress', 'quarantined'))
    OR (OLD.razorpay_creation_status = 'in_progress' AND NEW.razorpay_creation_status IN ('created', 'uncertain', 'none', 'quarantined'))
    OR (OLD.razorpay_creation_status = 'uncertain' AND NEW.razorpay_creation_status IN ('in_progress', 'created', 'quarantined'))
    OR (OLD.razorpay_creation_status = 'quarantined' AND NEW.razorpay_creation_status = 'uncertain');
  IF NOT v_legal THEN
    RAISE EXCEPTION 'illegal creation status transition';
  END IF;
  IF NEW.razorpay_creation_status = 'created' AND NEW.razorpay_order_id IS NULL THEN
    RAISE EXCEPTION 'created requires razorpay_order_id';
  END IF;
  IF NEW.razorpay_creation_status <> 'created' AND NEW.razorpay_order_id IS NOT NULL THEN
    RAISE EXCEPTION 'razorpay_order_id requires created creation status';
  END IF;

  -- Payment-status legality (same-state always permitted).
  v_legal := (NEW.payment_status = OLD.payment_status)
    OR (OLD.payment_status = 'pending' AND NEW.payment_status IN ('paid', 'failed'))
    OR (OLD.payment_status = 'failed' AND NEW.payment_status = 'paid')
    OR (OLD.payment_status = 'paid' AND NEW.payment_status = 'refunded')
    OR (OLD.payment_status = 'refunded' AND NEW.payment_status = 'paid');
  IF NOT v_legal THEN
    RAISE EXCEPTION 'illegal payment status transition';
  END IF;
  IF NEW.payment_status IN ('paid', 'refunded') AND NEW.paid_at IS NULL THEN
    RAISE EXCEPTION 'paid_at required for paid/refunded';
  END IF;
  IF NEW.payment_status IN ('paid', 'refunded')
     AND (NEW.razorpay_payment_id IS NULL
          OR NEW.razorpay_payment_id !~ '\S') THEN
    RAISE EXCEPTION 'valid razorpay_payment_id required for paid/refunded';
  END IF;
  IF NEW.payment_status IN ('pending', 'failed') AND NEW.paid_at IS NOT NULL THEN
    RAISE EXCEPTION 'paid_at must be null until paid';
  END IF;

  -- Cache bounds and status consistency.
  IF NEW.refunded_amount_paise < 0
     OR NEW.refunded_amount_paise > NEW.total_amount::bigint * 100 THEN
    RAISE EXCEPTION 'refunded_amount_paise out of bounds';
  END IF;
  IF NEW.payment_status = 'refunded'
     AND NEW.refunded_amount_paise <> NEW.total_amount::bigint * 100 THEN
    RAISE EXCEPTION 'refunded requires full cumulative refund';
  END IF;
  IF NEW.payment_status = 'paid'
     AND NEW.refunded_amount_paise = NEW.total_amount::bigint * 100 THEN
    RAISE EXCEPTION 'fully refunded order must be refunded';
  END IF;

  -- Ledger is authoritative: cache must equal succeeded signed sum.
  SELECT COALESCE(SUM(amount_paise), 0)::bigint INTO v_sum
  FROM public.razorpay_refunds
  WHERE order_id = NEW.id AND status = 'succeeded';
  IF v_sum <> NEW.refunded_amount_paise THEN
    RAISE EXCEPTION 'refunded_amount_paise does not match refund ledger';
  END IF;

  RETURN NEW;
END;
$trg$;

DROP TRIGGER IF EXISTS validate_financial_guard ON public.orders;
CREATE TRIGGER validate_financial_guard
BEFORE UPDATE ON public.orders
FOR EACH ROW
WHEN (
  OLD.payment_status IS DISTINCT FROM NEW.payment_status
  OR OLD.refunded_amount_paise IS DISTINCT FROM NEW.refunded_amount_paise
  OR OLD.razorpay_order_id IS DISTINCT FROM NEW.razorpay_order_id
  OR OLD.razorpay_payment_id IS DISTINCT FROM NEW.razorpay_payment_id
  OR OLD.paid_at IS DISTINCT FROM NEW.paid_at
  OR OLD.payment_method IS DISTINCT FROM NEW.payment_method
  OR OLD.razorpay_creation_status IS DISTINCT FROM NEW.razorpay_creation_status
  OR OLD.razorpay_creation_claim_token IS DISTINCT FROM NEW.razorpay_creation_claim_token
  OR OLD.razorpay_creation_claim_epoch IS DISTINCT FROM NEW.razorpay_creation_claim_epoch
  OR OLD.razorpay_creation_lease_expires_at IS DISTINCT FROM NEW.razorpay_creation_lease_expires_at
  OR OLD.order_number IS DISTINCT FROM NEW.order_number
  OR OLD.quantity IS DISTINCT FROM NEW.quantity
  OR OLD.unit_price IS DISTINCT FROM NEW.unit_price
  OR OLD.total_amount IS DISTINCT FROM NEW.total_amount
)
EXECUTE FUNCTION public.validate_financial_guard();

-- Ledger guard: identity immutable; status forward-only from pending;
-- correction rows fully immutable.
CREATE OR REPLACE FUNCTION public.validate_refund_ledger_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $trg$
BEGIN
  IF OLD.entry_kind = 'correction' THEN
    RAISE EXCEPTION 'correction ledger entries are immutable';
  END IF;
  IF NEW.entry_kind IS DISTINCT FROM OLD.entry_kind
     OR NEW.razorpay_refund_id IS DISTINCT FROM OLD.razorpay_refund_id
     OR NEW.corrects_refund_id IS DISTINCT FROM OLD.corrects_refund_id
     OR NEW.order_id IS DISTINCT FROM OLD.order_id
     OR NEW.razorpay_payment_id IS DISTINCT FROM OLD.razorpay_payment_id
     OR NEW.amount_paise IS DISTINCT FROM OLD.amount_paise
     OR NEW.currency IS DISTINCT FROM OLD.currency
     OR NEW.provenance IS DISTINCT FROM OLD.provenance
     OR NEW.recorded_at IS DISTINCT FROM OLD.recorded_at
     OR NEW.correction_reason IS DISTINCT FROM OLD.correction_reason
     OR NEW.corrected_by IS DISTINCT FROM OLD.corrected_by
     OR NEW.resulting_cumulative_paise IS DISTINCT FROM OLD.resulting_cumulative_paise
     OR NEW.webhook_event_id IS DISTINCT FROM OLD.webhook_event_id
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'refund ledger identity fields are immutable';
  END IF;
  IF OLD.provider_created_at IS NOT NULL
     AND NEW.provider_created_at IS DISTINCT FROM OLD.provider_created_at THEN
    RAISE EXCEPTION 'provider_created_at is immutable once set';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status
     AND NOT (OLD.status = 'pending' AND NEW.status IN ('succeeded', 'failed')) THEN
    RAISE EXCEPTION 'illegal refund ledger status transition';
  END IF;
  RETURN NEW;
END;
$trg$;

DROP TRIGGER IF EXISTS razorpay_refunds_set_updated_at ON public.razorpay_refunds;
CREATE TRIGGER razorpay_refunds_set_updated_at
BEFORE UPDATE ON public.razorpay_refunds
FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS validate_refund_ledger_guard ON public.razorpay_refunds;
CREATE TRIGGER validate_refund_ledger_guard
BEFORE UPDATE ON public.razorpay_refunds
FOR EACH ROW EXECUTE FUNCTION public.validate_refund_ledger_guard();

DROP TRIGGER IF EXISTS razorpay_creation_attempts_set_updated_at
  ON public.razorpay_creation_attempts;
CREATE TRIGGER razorpay_creation_attempts_set_updated_at
BEFORE UPDATE ON public.razorpay_creation_attempts
FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ===========================================================================
-- RPC #1 claim_razorpay_order_creation
-- Lock order: orders -> attempts. Origin derives from the locked status.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.claim_razorpay_order_creation(
  p_order_id uuid, p_claim_token uuid, p_lease_seconds integer, p_max_uncertain_cycles integer
)
RETURNS TABLE (outcome text, attempt_id uuid, epoch bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_started public.razorpay_creation_attempts%ROWTYPE;
  v_started_count integer;
  v_uncertain_count integer;
  v_origin text;
  v_requires boolean;
  v_new_epoch bigint;
  v_new_attempt uuid;
BEGIN
  IF p_claim_token IS NULL OR p_lease_seconds IS NULL OR p_lease_seconds <= 0
     OR p_max_uncertain_cycles IS NULL OR p_max_uncertain_cycles < 0 THEN
    RAISE EXCEPTION 'invalid_claim_input';
  END IF;
  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found'; END IF;
  epoch := v_order.razorpay_creation_claim_epoch;
  attempt_id := NULL;

  IF v_order.razorpay_creation_status = 'created' THEN
    outcome := 'already_created'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.razorpay_creation_status = 'quarantined' THEN
    outcome := 'quarantined'; RETURN NEXT; RETURN;
  END IF;

  SELECT COUNT(*) INTO v_started_count FROM public.razorpay_creation_attempts
  WHERE order_id = p_order_id AND status = 'started';
  SELECT COUNT(*) INTO v_uncertain_count FROM public.razorpay_creation_attempts
  WHERE order_id = p_order_id AND status = 'uncertain';

  v_origin := CASE WHEN v_order.razorpay_creation_status = 'none'
                   THEN 'initial' ELSE 'reclaim' END;
  v_requires := (v_origin = 'reclaim');

  -- Corruption or exhausted uncertain cycles: quarantine under the order lock.
  IF v_started_count > 1 OR (v_requires AND v_uncertain_count >= p_max_uncertain_cycles) THEN
    PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
    UPDATE public.orders
    SET razorpay_creation_status = 'quarantined',
        razorpay_creation_claim_token = NULL,
        razorpay_creation_lease_expires_at = NULL
    WHERE id = p_order_id;
    UPDATE public.razorpay_creation_attempts
    SET status = 'superseded', finished_at = pg_catalog.now()
    WHERE order_id = p_order_id AND status = 'started';
    outcome := 'quarantined'; RETURN NEXT; RETURN;
  END IF;

  IF v_started_count = 1 THEN
    SELECT * INTO v_started FROM public.razorpay_creation_attempts
    WHERE order_id = p_order_id AND status = 'started' FOR UPDATE;
    IF v_order.razorpay_creation_lease_expires_at > pg_catalog.now() THEN
      IF v_started.claim_token = p_claim_token THEN
        attempt_id := v_started.id;
      END IF;
      outcome := 'in_progress'; RETURN NEXT; RETURN;
    END IF;
    UPDATE public.razorpay_creation_attempts
    SET status = 'superseded', finished_at = pg_catalog.now()
    WHERE id = v_started.id AND status = 'started';
  END IF;

  v_new_epoch := v_order.razorpay_creation_claim_epoch + 1;
  BEGIN
    INSERT INTO public.razorpay_creation_attempts
      (order_id, claim_token, claim_epoch, claim_origin, requires_search)
    VALUES (p_order_id, p_claim_token, v_new_epoch, v_origin, v_requires)
    RETURNING id INTO v_new_attempt;
  EXCEPTION WHEN unique_violation THEN
    -- One-started-attempt backstop fired despite the order lock (corruption).
    PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
    UPDATE public.orders
    SET razorpay_creation_status = 'quarantined',
        razorpay_creation_claim_token = NULL,
        razorpay_creation_lease_expires_at = NULL
    WHERE id = p_order_id;
    UPDATE public.razorpay_creation_attempts
    SET status = 'superseded', finished_at = pg_catalog.now()
    WHERE order_id = p_order_id AND status = 'started';
    outcome := 'quarantined'; RETURN NEXT; RETURN;
  END;

  PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
  UPDATE public.orders
  SET razorpay_creation_status = 'in_progress',
      razorpay_creation_claim_token = p_claim_token,
      razorpay_creation_claim_epoch = v_new_epoch,
      razorpay_creation_lease_expires_at =
        pg_catalog.now() + (p_lease_seconds::text || ' seconds')::interval
  WHERE id = p_order_id;
  outcome := 'claimed'; attempt_id := v_new_attempt; epoch := v_new_epoch;
  RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #2 record_creation_search
-- Lock order: orders -> attempts. Evidence binds to token/epoch/lease/attempt.
-- Caller-supplied evidence is never accepted here: only the persisted result
-- is written, and only for the current started attempt.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.record_creation_search(
  p_order_id uuid, p_attempt_id uuid, p_claim_token uuid,
  p_search_result text, p_observed_razorpay_order_id text
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_attempt public.razorpay_creation_attempts%ROWTYPE;
BEGIN
  IF p_search_result NOT IN ('found', 'not_found', 'inconclusive') THEN
    RAISE EXCEPTION 'invalid_search_result';
  END IF;
  IF p_search_result = 'found'
     AND (p_observed_razorpay_order_id IS NULL OR pg_catalog.btrim(p_observed_razorpay_order_id) = '') THEN
    RAISE EXCEPTION 'found_requires_observed_razorpay_order_id';
  END IF;
  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found'; END IF;
  SELECT * INTO v_attempt FROM public.razorpay_creation_attempts
  WHERE id = p_attempt_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'attempt_not_found'; END IF;
  IF v_attempt.order_id <> p_order_id OR v_attempt.status <> 'started'
     OR v_attempt.claim_token IS DISTINCT FROM p_claim_token
     OR v_attempt.claim_token IS DISTINCT FROM v_order.razorpay_creation_claim_token
     OR v_attempt.claim_epoch <> v_order.razorpay_creation_claim_epoch
     OR v_order.razorpay_creation_lease_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'stale_creation_claim';
  END IF;
  IF v_attempt.search_result = 'found' THEN
    IF p_search_result = 'found'
       AND v_attempt.observed_razorpay_order_id = p_observed_razorpay_order_id THEN
      outcome := 'recorded'; RETURN NEXT; RETURN;
    END IF;
    RAISE EXCEPTION 'search_result_locked_found';
  END IF;
  UPDATE public.razorpay_creation_attempts
  SET search_result = p_search_result,
      searched_receipt = v_order.order_number,
      search_checked_at = pg_catalog.now(),
      observed_razorpay_order_id =
        CASE WHEN p_search_result = 'found' THEN p_observed_razorpay_order_id ELSE NULL END
  WHERE id = p_attempt_id AND status = 'started';
  outcome := 'recorded'; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #15 authorize_razorpay_creation_post (B1)
-- Atomically consumes the attempt's single POST authorization before any HTTP
-- request. The database cannot physically block HTTP calls; it guarantees at
-- most one authorization per attempt and that 'created' cannot persist
-- without one (enforced in RPC #3).
-- Lock order: orders -> attempts.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.authorize_razorpay_creation_post(
  p_order_id uuid, p_attempt_id uuid, p_claim_token uuid
)
RETURNS TABLE (outcome text, authorization_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_attempt public.razorpay_creation_attempts%ROWTYPE;
  v_count integer;
BEGIN
  authorization_id := NULL;
  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found'; END IF;
  SELECT * INTO v_attempt FROM public.razorpay_creation_attempts
  WHERE id = p_attempt_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'attempt_not_found'; END IF;
  IF v_attempt.order_id <> p_order_id OR v_attempt.status <> 'started'
     OR v_attempt.claim_token IS DISTINCT FROM p_claim_token
     OR v_attempt.claim_token IS DISTINCT FROM v_order.razorpay_creation_claim_token
     OR v_attempt.claim_epoch <> v_order.razorpay_creation_claim_epoch
     OR v_order.razorpay_creation_lease_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'stale_creation_claim';
  END IF;
  IF v_attempt.search_result = 'found' THEN
    outcome := 'adopt_only'; RETURN NEXT; RETURN;
  END IF;
  IF v_attempt.search_result = 'inconclusive' THEN
    outcome := 'search_inconclusive'; RETURN NEXT; RETURN;
  END IF;
  IF v_attempt.requires_search
     AND (v_attempt.search_result IS DISTINCT FROM 'not_found'
          OR v_attempt.searched_receipt IS DISTINCT FROM v_order.order_number) THEN
    outcome := 'search_required'; RETURN NEXT; RETURN;
  END IF;
  UPDATE public.razorpay_creation_attempts
  SET post_authorization_id = pg_catalog.gen_random_uuid(),
      post_authorized_at = pg_catalog.now()
  WHERE id = p_attempt_id AND status = 'started' AND post_authorized_at IS NULL
  RETURNING post_authorization_id INTO authorization_id;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count = 0 THEN
    authorization_id := NULL;
    outcome := 'already_consumed'; RETURN NEXT; RETURN;
  END IF;
  outcome := 'authorized'; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #3 record_razorpay_creation_outcome
-- 'created' requires consumed POST authorization on this exact attempt (B1);
-- 'recovered' requires persisted 'found' evidence with matching observed ID.
-- Lock order: orders -> attempts.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.record_razorpay_creation_outcome(
  p_order_id uuid, p_attempt_id uuid, p_claim_token uuid,
  p_outcome text, p_razorpay_order_id text, p_error_detail text
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_attempt public.razorpay_creation_attempts%ROWTYPE;
  v_attempt_status text;
BEGIN
  IF p_outcome NOT IN ('created', 'rejected', 'uncertain', 'recovered') THEN
    RAISE EXCEPTION 'invalid_creation_outcome';
  END IF;
  IF p_outcome IN ('created', 'recovered')
     AND (p_razorpay_order_id IS NULL OR pg_catalog.btrim(p_razorpay_order_id) = '') THEN
    RAISE EXCEPTION 'razorpay_order_id_required';
  END IF;
  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found'; END IF;
  SELECT * INTO v_attempt FROM public.razorpay_creation_attempts
  WHERE id = p_attempt_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'attempt_not_found'; END IF;
  IF v_attempt.order_id <> p_order_id OR v_attempt.status <> 'started'
     OR v_attempt.claim_token IS DISTINCT FROM p_claim_token
     OR v_attempt.claim_token IS DISTINCT FROM v_order.razorpay_creation_claim_token
     OR v_attempt.claim_epoch <> v_order.razorpay_creation_claim_epoch
     OR v_order.razorpay_creation_lease_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'stale_creation_claim';
  END IF;

  IF p_outcome = 'created' THEN
    IF v_attempt.post_authorized_at IS NULL THEN
      RAISE EXCEPTION 'post_not_authorized';
    END IF;
    IF v_attempt.requires_search AND v_attempt.search_result IS DISTINCT FROM 'not_found' THEN
      RAISE EXCEPTION 'search_required_before_post';
    END IF;
    v_attempt_status := 'created';
  ELSIF p_outcome = 'recovered' THEN
    IF v_attempt.search_result IS DISTINCT FROM 'found'
       OR v_attempt.observed_razorpay_order_id IS DISTINCT FROM p_razorpay_order_id THEN
      RAISE EXCEPTION 'recovery_evidence_invalid';
    END IF;
    v_attempt_status := 'recovered';
  ELSIF p_outcome = 'rejected' THEN
    v_attempt_status := 'rejected';
  ELSE
    v_attempt_status := 'uncertain';
  END IF;

  IF p_outcome IN ('created', 'recovered') THEN
    IF v_order.razorpay_order_id IS NOT NULL
       AND v_order.razorpay_order_id <> p_razorpay_order_id THEN
      RAISE EXCEPTION 'razorpay_order_id_conflict';
    END IF;
    BEGIN
      PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
      UPDATE public.orders
      SET razorpay_order_id = p_razorpay_order_id,
          razorpay_creation_status = 'created',
          razorpay_creation_claim_token = NULL,
          razorpay_creation_lease_expires_at = NULL
      WHERE id = p_order_id;
    EXCEPTION WHEN unique_violation THEN
      -- ID already belongs to another order: persist nothing as created;
      -- drive this attempt/order to uncertain for search-based resolution.
      PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
      UPDATE public.orders
      SET razorpay_creation_status = 'uncertain',
          razorpay_creation_claim_token = NULL,
          razorpay_creation_lease_expires_at = NULL
      WHERE id = p_order_id;
      UPDATE public.razorpay_creation_attempts
      SET status = 'uncertain', finished_at = pg_catalog.now(),
          error_detail = 'razorpay_order_id_unique_conflict'
      WHERE id = p_attempt_id AND status = 'started';
      outcome := 'conflict'; RETURN NEXT; RETURN;
    END;
  ELSIF p_outcome = 'rejected' THEN
    IF v_order.razorpay_order_id IS NOT NULL THEN
      RAISE EXCEPTION 'razorpay_order_id_conflict';
    END IF;
    PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
    UPDATE public.orders
    SET razorpay_creation_status = 'none',
        razorpay_creation_claim_token = NULL,
        razorpay_creation_lease_expires_at = NULL
    WHERE id = p_order_id;
  ELSE
    IF v_order.razorpay_order_id IS NOT NULL THEN
      RAISE EXCEPTION 'razorpay_order_id_conflict';
    END IF;
    PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
    UPDATE public.orders
    SET razorpay_creation_status = 'uncertain',
        razorpay_creation_claim_token = NULL,
        razorpay_creation_lease_expires_at = NULL
    WHERE id = p_order_id;
  END IF;

  UPDATE public.razorpay_creation_attempts
  SET status = v_attempt_status,
      razorpay_order_id = CASE WHEN p_outcome IN ('created', 'recovered')
                               THEN p_razorpay_order_id ELSE razorpay_order_id END,
      finished_at = pg_catalog.now(),
      error_detail = p_error_detail
  WHERE id = p_attempt_id AND status = 'started';
  outcome := p_outcome; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #4 mark_order_paid (standalone reconciliation promotion)
-- Requires creation already persisted ('created' + matching Razorpay order
-- ID); otherwise returns 'needs_recovery' with no change. The conditional
-- UPDATE takes the order lock before any attempt modification; the fallback
-- SELECT ... FOR UPDATE precedes the already-paid branch.
-- Lock order: orders -> attempts.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.mark_order_paid(
  p_order_id uuid, p_razorpay_order_id text, p_razorpay_payment_id text,
  p_amount_paise bigint, p_currency text, p_provider_payment_status text,
  p_payment_method text
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_existing_payment_id text;
  v_count integer;
  v_promoted boolean := false;
  v_unique_conflict boolean := false;
BEGIN
  IF p_amount_paise IS NULL OR p_amount_paise <= 0 OR p_currency IS DISTINCT FROM 'INR'
     OR p_provider_payment_status IS DISTINCT FROM 'captured'
     OR p_razorpay_order_id IS NULL OR pg_catalog.btrim(p_razorpay_order_id) = ''
     OR p_razorpay_payment_id IS NULL OR p_razorpay_payment_id !~ '\S' THEN
    RAISE EXCEPTION 'invalid_payment_evidence';
  END IF;
  -- Explicit payment-identity conflict (unlocked fast-path read; the order
  -- lock is taken by the conditional UPDATE below and the write-once guard
  -- remains the race backstop).
  SELECT razorpay_payment_id INTO v_existing_payment_id
  FROM public.orders WHERE id = p_order_id;
  IF FOUND AND v_existing_payment_id IS NOT NULL
     AND v_existing_payment_id <> p_razorpay_payment_id THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
  BEGIN
    UPDATE public.orders
    SET payment_status = 'paid',
        razorpay_payment_id = p_razorpay_payment_id,
        paid_at = pg_catalog.now(),
        payment_method = p_payment_method,
        razorpay_creation_claim_token = NULL,
        razorpay_creation_lease_expires_at = NULL
    WHERE id = p_order_id
      AND payment_status IN ('pending', 'failed')
      AND razorpay_order_id = p_razorpay_order_id
      AND razorpay_creation_status = 'created'
      AND total_amount::bigint * 100 = p_amount_paise;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    v_promoted := (v_count = 1);
  EXCEPTION WHEN unique_violation THEN
    v_unique_conflict := true;
  END;

  IF v_promoted THEN
    UPDATE public.razorpay_creation_attempts
    SET status = 'created', finished_at = pg_catalog.now()
    WHERE order_id = p_order_id AND status = 'started';
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count > 1 THEN RAISE EXCEPTION 'multiple_active_attempts'; END IF;
    outcome := 'promoted'; RETURN NEXT; RETURN;
  END IF;

  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found'; END IF;
  IF v_unique_conflict THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.payment_status = 'paid' THEN
    IF v_order.razorpay_order_id = p_razorpay_order_id
       AND v_order.razorpay_payment_id = p_razorpay_payment_id THEN
      UPDATE public.razorpay_creation_attempts
      SET status = 'created', finished_at = pg_catalog.now()
      WHERE order_id = p_order_id AND status = 'started';
      GET DIAGNOSTICS v_count = ROW_COUNT;
      IF v_count > 1 THEN RAISE EXCEPTION 'multiple_active_attempts'; END IF;
      outcome := 'already_paid'; RETURN NEXT; RETURN;
    END IF;
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.payment_status = 'refunded' THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.razorpay_order_id = p_razorpay_order_id
     AND v_order.razorpay_creation_status = 'created' THEN
    outcome := 'validation_failed'; RETURN NEXT; RETURN;
  END IF;
  outcome := 'needs_recovery'; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #5 mark_paid_via_recovery (standalone recovery promotion)
-- Receipt/DAILO identity is derived from the locked order row, never from
-- caller-supplied expected values. Evidence is read from the locked attempt.
-- Lock order: orders -> attempts.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.mark_paid_via_recovery(
  p_order_id uuid, p_attempt_id uuid, p_claim_token uuid,
  p_razorpay_order_id text, p_razorpay_payment_id text,
  p_amount_paise bigint, p_currency text, p_provider_payment_status text,
  p_payment_method text
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_attempt public.razorpay_creation_attempts%ROWTYPE;
  v_count integer;
BEGIN
  IF p_amount_paise IS NULL OR p_amount_paise <= 0 OR p_currency IS DISTINCT FROM 'INR'
     OR p_provider_payment_status IS DISTINCT FROM 'captured'
     OR p_razorpay_payment_id IS NULL OR p_razorpay_payment_id !~ '\S' THEN
    RAISE EXCEPTION 'invalid_payment_evidence';
  END IF;
  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found'; END IF;
  SELECT * INTO v_attempt FROM public.razorpay_creation_attempts
  WHERE id = p_attempt_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'attempt_not_found'; END IF;
  IF v_attempt.order_id <> p_order_id OR v_attempt.status <> 'started'
     OR v_attempt.claim_token IS DISTINCT FROM p_claim_token
     OR v_attempt.claim_token IS DISTINCT FROM v_order.razorpay_creation_claim_token
     OR v_attempt.claim_epoch <> v_order.razorpay_creation_claim_epoch
     OR v_order.razorpay_creation_lease_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'stale_creation_claim';
  END IF;
  IF v_attempt.search_result IS DISTINCT FROM 'found'
     OR v_attempt.searched_receipt IS DISTINCT FROM v_order.order_number
     OR v_attempt.observed_razorpay_order_id IS DISTINCT FROM p_razorpay_order_id
     OR v_order.total_amount::bigint * 100 <> p_amount_paise THEN
    RAISE EXCEPTION 'recovery_evidence_invalid';
  END IF;

  IF v_order.payment_status = 'paid' THEN
    IF v_order.razorpay_order_id = p_razorpay_order_id
       AND v_order.razorpay_payment_id = p_razorpay_payment_id THEN
      UPDATE public.razorpay_creation_attempts
      SET status = 'recovered', finished_at = pg_catalog.now()
      WHERE id = p_attempt_id AND status = 'started';
      GET DIAGNOSTICS v_count = ROW_COUNT;
      IF v_count <> 1 THEN RAISE EXCEPTION 'multiple_active_attempts'; END IF;
      outcome := 'already_paid'; RETURN NEXT; RETURN;
    END IF;
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.payment_status = 'refunded' THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.razorpay_order_id IS NOT NULL
     AND v_order.razorpay_order_id <> p_razorpay_order_id THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.razorpay_payment_id IS NOT NULL
     AND v_order.razorpay_payment_id <> p_razorpay_payment_id THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;

  BEGIN
    PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
    UPDATE public.orders
    SET payment_status = 'paid',
        razorpay_order_id = p_razorpay_order_id,
        razorpay_payment_id = p_razorpay_payment_id,
        paid_at = pg_catalog.now(),
        payment_method = p_payment_method,
        razorpay_creation_status = 'created',
        razorpay_creation_claim_token = NULL,
        razorpay_creation_lease_expires_at = NULL
    WHERE id = p_order_id;
  EXCEPTION WHEN unique_violation THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END;
  UPDATE public.razorpay_creation_attempts
  SET status = 'recovered', finished_at = pg_catalog.now()
  WHERE id = p_attempt_id AND status = 'started';
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count <> 1 THEN RAISE EXCEPTION 'multiple_active_attempts'; END IF;
  outcome := 'promoted'; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #6 claim_webhook_events
-- Inbox-only. First sweeps exhausted rows (pending at/over the attempt cap,
-- or expired in-progress leases at/over the cap) to dead_letter in this
-- transaction (B6) so no exhausted event can remain permanently stuck, then
-- claims due rows with fresh leases. Rows are locked in (received_at, id)
-- order with SKIP LOCKED.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.claim_webhook_events(
  p_worker_id uuid, p_batch_size integer, p_lease_seconds integer, p_max_attempts integer
)
RETURNS SETOF public.webhook_events
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_row public.webhook_events%ROWTYPE;
  v_updated public.webhook_events%ROWTYPE;
BEGIN
  IF p_batch_size IS NULL OR p_batch_size <= 0 OR p_lease_seconds IS NULL
     OR p_lease_seconds <= 0 OR p_max_attempts IS NULL OR p_max_attempts <= 0 THEN
    RAISE EXCEPTION 'invalid_claim_input';
  END IF;
  UPDATE public.webhook_events
  SET status = 'dead_letter',
      quarantine_reason = 'max_attempts_exhausted',
      lease_token = NULL,
      lease_expires_at = NULL,
      last_error = COALESCE(last_error, 'max_attempts_exhausted')
  WHERE id IN (
    SELECT id FROM public.webhook_events
    WHERE (status = 'pending' AND attempts >= p_max_attempts)
       OR (status = 'in_progress' AND lease_expires_at <= pg_catalog.now()
           AND attempts >= p_max_attempts)
    ORDER BY received_at, id
    FOR UPDATE SKIP LOCKED
  );
  FOR v_row IN
    SELECT * FROM public.webhook_events
    WHERE ((status = 'pending' AND next_attempt_at <= pg_catalog.now()
            AND attempts < p_max_attempts)
        OR (status = 'in_progress' AND lease_expires_at <= pg_catalog.now()
            AND attempts < p_max_attempts))
    ORDER BY received_at, id
    LIMIT p_batch_size
    FOR UPDATE SKIP LOCKED
  LOOP
    UPDATE public.webhook_events
    SET status = 'in_progress',
        attempts = attempts + 1,
        lease_token = pg_catalog.gen_random_uuid(),
        lease_expires_at = pg_catalog.now() + (p_lease_seconds::text || ' seconds')::interval
    WHERE id = v_row.id
    RETURNING * INTO v_updated;
    RETURN NEXT v_updated;
  END LOOP;
  RETURN;
END;
$fn$;

-- ===========================================================================
-- RPC #7 register_webhook_event (B3: hash computed in-database over raw_body)
-- Receiver verifies the signature over the original bytes before calling.
-- Supplied hash is validated against the computed digest; mismatch raises
-- and stores nothing. Conflicting evt: deliveries insert a conflict row and
-- never mutate the original event.
-- Lock order: inbox -> conflict deliveries.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.register_webhook_event(
  p_dedupe_key text, p_event_id text, p_payload_hash text, p_raw_body bytea,
  p_parsed_payload jsonb, p_payload_parse_error text, p_event_type text,
  p_razorpay_order_id text, p_razorpay_payment_id text, p_initial_status text
)
RETURNS TABLE (outcome text, webhook_event_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_computed_hash text;
  v_existing public.webhook_events%ROWTYPE;
  v_new_id uuid;
BEGIN
  IF p_payload_hash IS NULL OR p_payload_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid_payload_hash';
  END IF;
  IF p_dedupe_key LIKE 'evt:%' THEN
    IF p_event_id IS NULL OR pg_catalog.btrim(p_event_id) = ''
       OR p_dedupe_key <> 'evt:' || p_event_id THEN
      RAISE EXCEPTION 'invalid_dedupe_key';
    END IF;
  ELSIF p_dedupe_key LIKE 'sha256:%' THEN
    IF p_dedupe_key <> 'sha256:' || p_payload_hash THEN
      RAISE EXCEPTION 'invalid_dedupe_key';
    END IF;
  ELSE
    RAISE EXCEPTION 'invalid_dedupe_key';
  END IF;
  IF p_initial_status NOT IN ('pending', 'dead_letter') THEN
    RAISE EXCEPTION 'invalid_initial_status';
  END IF;
  v_computed_hash := pg_catalog.encode(
    extensions.digest(p_raw_body, 'sha256'), 'hex');
  IF v_computed_hash <> p_payload_hash THEN
    RAISE EXCEPTION 'payload_hash_mismatch';
  END IF;

  BEGIN
    INSERT INTO public.webhook_events
      (dedupe_key, event_id, payload_hash, raw_body, parsed_payload,
       payload_parse_error, event_type, razorpay_order_id, razorpay_payment_id,
       status)
    VALUES (p_dedupe_key, p_event_id, v_computed_hash, p_raw_body, p_parsed_payload,
            p_payload_parse_error, p_event_type, p_razorpay_order_id,
            p_razorpay_payment_id, p_initial_status)
    RETURNING id INTO v_new_id;
    outcome := 'stored'; webhook_event_id := v_new_id; RETURN NEXT; RETURN;
  EXCEPTION WHEN unique_violation THEN
    SELECT * INTO v_existing FROM public.webhook_events
    WHERE dedupe_key = p_dedupe_key FOR UPDATE;
    webhook_event_id := v_existing.id;
    IF v_existing.payload_hash = v_computed_hash THEN
      outcome := 'duplicate'; RETURN NEXT; RETURN;
    END IF;
    INSERT INTO public.webhook_conflict_deliveries
      (original_event_id, dedupe_key, payload_hash, raw_body, conflict_reason)
    VALUES (v_existing.id, p_dedupe_key, v_computed_hash, p_raw_body,
            'same_event_id_different_hash');
    outcome := 'conflict_stored'; RETURN NEXT; RETURN;
  END;
END;
$fn$;

-- ===========================================================================
-- RPC #11 complete_webhook_event
-- Inbox-only outcome recorder. Retry at max attempts commits dead_letter
-- (B6): no path returns an exhausted event to pending.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.complete_webhook_event(
  p_event_id uuid, p_lease_token uuid, p_outcome text, p_error_detail text,
  p_retry_delay_seconds integer, p_max_attempts integer
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_event public.webhook_events%ROWTYPE;
BEGIN
  IF p_outcome IS NULL OR p_outcome NOT IN ('completed_noop', 'retry', 'dead_letter') THEN
    RAISE EXCEPTION 'invalid_completion_outcome';
  END IF;
  IF p_event_id IS NULL OR p_lease_token IS NULL
     OR p_max_attempts IS NULL OR p_max_attempts <= 0
     OR p_retry_delay_seconds IS NULL OR p_retry_delay_seconds < 0 THEN
    RAISE EXCEPTION 'invalid_completion_input';
  END IF;
  SELECT * INTO v_event FROM public.webhook_events WHERE id = p_event_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'webhook_event_not_found'; END IF;
  IF v_event.status <> 'in_progress'
     OR v_event.lease_token IS DISTINCT FROM p_lease_token
     OR v_event.lease_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'stale_webhook_lease';
  END IF;
  IF p_outcome = 'completed_noop' THEN
    UPDATE public.webhook_events
    SET status = 'completed', processed_at = pg_catalog.now(),
        lease_token = NULL, lease_expires_at = NULL, last_error = p_error_detail
    WHERE id = p_event_id;
    outcome := 'completed'; RETURN NEXT; RETURN;
  END IF;
  IF p_outcome = 'dead_letter' THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'worker_dead_letter',
        lease_token = NULL, lease_expires_at = NULL, last_error = p_error_detail
    WHERE id = p_event_id;
    outcome := 'dead_lettered'; RETURN NEXT; RETURN;
  END IF;
  -- retry
  IF v_event.attempts >= p_max_attempts THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'max_attempts_exhausted',
        lease_token = NULL, lease_expires_at = NULL, last_error = p_error_detail
    WHERE id = p_event_id;
    outcome := 'dead_lettered'; RETURN NEXT; RETURN;
  END IF;
  UPDATE public.webhook_events
  SET status = 'pending',
      next_attempt_at = pg_catalog.now() + (p_retry_delay_seconds::text || ' seconds')::interval,
      lease_token = NULL, lease_expires_at = NULL, last_error = p_error_detail
  WHERE id = p_event_id;
  outcome := 'retry_scheduled'; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #8 mark_paid_and_complete_webhook (B1 fencing, derivation approach)
-- Fencing is derived from locked rows: the supplied attempt must be the
-- order's current claim holder (token + epoch stored on the order), lease
-- unexpired, with persisted 'found' evidence. No caller-supplied receipt,
-- DAILO UUID, or evidence text exists in this contract.
-- Lock order: inbox -> orders -> attempts.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.mark_paid_and_complete_webhook(
  p_webhook_event_id uuid, p_lease_token uuid, p_attempt_id uuid,
  p_razorpay_order_id text, p_razorpay_payment_id text,
  p_amount_paise bigint, p_currency text, p_provider_payment_status text,
  p_payment_method text
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_event public.webhook_events%ROWTYPE;
  v_order public.orders%ROWTYPE;
  v_attempt public.razorpay_creation_attempts%ROWTYPE;
  v_resolved_order_id uuid;
  v_order_resolved boolean := false;
  v_count integer;
BEGIN
  SELECT * INTO v_event FROM public.webhook_events WHERE id = p_webhook_event_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'webhook_event_not_found'; END IF;
  IF v_event.status <> 'in_progress'
     OR v_event.lease_token IS DISTINCT FROM p_lease_token
     OR v_event.lease_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'stale_webhook_lease';
  END IF;

  -- Recovery lookup: resolve the attempt's order WITHOUT locking the attempt
  -- first (preserves inbox -> orders -> attempts lock order), then lock the
  -- order by primary key and revalidate all evidence under lock below. This
  -- covers recovery where orders.razorpay_order_id is not yet saved. Falls
  -- back to the ordinary already-created provider-order lookup.
  IF p_attempt_id IS NOT NULL THEN
    SELECT order_id INTO v_resolved_order_id
    FROM public.razorpay_creation_attempts WHERE id = p_attempt_id;
    IF FOUND THEN
      SELECT * INTO v_order FROM public.orders
      WHERE id = v_resolved_order_id FOR UPDATE;
      IF FOUND THEN
        v_order_resolved := true;
      END IF;
    END IF;
  END IF;
  IF NOT v_order_resolved THEN
    SELECT * INTO v_order FROM public.orders
    WHERE razorpay_order_id = p_razorpay_order_id FOR UPDATE;
    IF FOUND THEN
      v_order_resolved := true;
    END IF;
  END IF;
  IF NOT v_order_resolved THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'unknown_order',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_unknown_order'; RETURN NEXT; RETURN;
  END IF;

  IF (v_event.razorpay_order_id IS NOT NULL AND v_event.razorpay_order_id <> p_razorpay_order_id)
     OR (v_event.razorpay_payment_id IS NOT NULL AND v_event.razorpay_payment_id <> p_razorpay_payment_id) THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'identity_mismatch',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_identity_mismatch'; RETURN NEXT; RETURN;
  END IF;

  IF p_amount_paise IS NULL OR p_currency IS DISTINCT FROM 'INR'
     OR p_provider_payment_status IS DISTINCT FROM 'captured'
     OR p_razorpay_payment_id IS NULL OR p_razorpay_payment_id !~ '\S'
     OR v_order.total_amount::bigint * 100 <> p_amount_paise THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'validation_failed',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_validation_failed'; RETURN NEXT; RETURN;
  END IF;

  IF p_attempt_id IS NOT NULL THEN
    SELECT * INTO v_attempt FROM public.razorpay_creation_attempts
    WHERE id = p_attempt_id FOR UPDATE;
    IF NOT FOUND OR v_attempt.order_id <> v_order.id OR v_attempt.status <> 'started'
       OR v_attempt.claim_token IS DISTINCT FROM v_order.razorpay_creation_claim_token
       OR v_attempt.claim_epoch <> v_order.razorpay_creation_claim_epoch THEN
      UPDATE public.webhook_events
      SET status = 'dead_letter', quarantine_reason = 'stale_attempt',
          lease_token = NULL, lease_expires_at = NULL
      WHERE id = p_webhook_event_id;
      outcome := 'quarantined_stale_attempt'; RETURN NEXT; RETURN;
    END IF;
    IF v_order.razorpay_creation_lease_expires_at <= pg_catalog.now() THEN
      UPDATE public.webhook_events
      SET status = 'pending', next_attempt_at = pg_catalog.now(),
          lease_token = NULL, lease_expires_at = NULL,
          last_error = 'lease_expired_reclaim_required'
      WHERE id = p_webhook_event_id;
      outcome := 'retry_after_reclaim'; RETURN NEXT; RETURN;
    END IF;
    IF v_attempt.search_result IS DISTINCT FROM 'found'
       OR v_attempt.searched_receipt IS DISTINCT FROM v_order.order_number
       OR v_attempt.observed_razorpay_order_id IS DISTINCT FROM p_razorpay_order_id THEN
      UPDATE public.webhook_events
      SET status = 'dead_letter', quarantine_reason = 'evidence_invalid',
          lease_token = NULL, lease_expires_at = NULL
      WHERE id = p_webhook_event_id;
      outcome := 'quarantined_evidence_invalid'; RETURN NEXT; RETURN;
    END IF;
  ELSE
    IF v_order.razorpay_creation_status <> 'created' THEN
      UPDATE public.webhook_events
      SET status = 'dead_letter', quarantine_reason = 'creation_not_persisted',
          lease_token = NULL, lease_expires_at = NULL
      WHERE id = p_webhook_event_id;
      outcome := 'quarantined_creation_not_persisted'; RETURN NEXT; RETURN;
    END IF;
  END IF;

  IF v_order.payment_status = 'paid' THEN
    IF v_order.razorpay_order_id = p_razorpay_order_id
       AND v_order.razorpay_payment_id = p_razorpay_payment_id THEN
      IF p_attempt_id IS NOT NULL THEN
        UPDATE public.razorpay_creation_attempts
        SET status = 'recovered', finished_at = pg_catalog.now()
        WHERE id = p_attempt_id AND status = 'started';
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count <> 1 THEN RAISE EXCEPTION 'multiple_active_attempts'; END IF;
      END IF;
      UPDATE public.webhook_events
      SET status = 'completed', processed_at = pg_catalog.now(),
          completed_order_id = v_order.id,
          lease_token = NULL, lease_expires_at = NULL
      WHERE id = p_webhook_event_id;
      outcome := 'completed_already_paid'; RETURN NEXT; RETURN;
    END IF;
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'payment_conflict',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_payment_conflict'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.payment_status = 'refunded' THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'already_refunded',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_already_refunded'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.razorpay_payment_id IS NOT NULL
     AND v_order.razorpay_payment_id <> p_razorpay_payment_id THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'payment_conflict',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_payment_conflict'; RETURN NEXT; RETURN;
  END IF;

  BEGIN
    PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
    UPDATE public.orders
    SET payment_status = 'paid',
        razorpay_order_id = p_razorpay_order_id,
        razorpay_payment_id = p_razorpay_payment_id,
        paid_at = pg_catalog.now(),
        payment_method = p_payment_method,
        razorpay_creation_status = 'created',
        razorpay_creation_claim_token = NULL,
        razorpay_creation_lease_expires_at = NULL
    WHERE id = v_order.id;
  EXCEPTION WHEN unique_violation THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'payment_id_conflict',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_payment_conflict'; RETURN NEXT; RETURN;
  END;

  IF p_attempt_id IS NOT NULL THEN
    UPDATE public.razorpay_creation_attempts
    SET status = 'recovered', finished_at = pg_catalog.now()
    WHERE id = p_attempt_id AND status = 'started';
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count <> 1 THEN RAISE EXCEPTION 'multiple_active_attempts'; END IF;
  ELSE
    UPDATE public.razorpay_creation_attempts
    SET status = 'created', finished_at = pg_catalog.now()
    WHERE order_id = v_order.id AND status = 'started';
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count > 1 THEN RAISE EXCEPTION 'multiple_active_attempts'; END IF;
  END IF;

  UPDATE public.webhook_events
  SET status = 'completed', processed_at = pg_catalog.now(),
      completed_order_id = v_order.id,
      lease_token = NULL, lease_expires_at = NULL
  WHERE id = p_webhook_event_id;
  outcome := 'completed_promoted'; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #9 record_failed_payment_and_complete_webhook
-- Lock order: inbox -> orders. Never downgrades paid/refunded; never writes
-- the failed payment ID to the captured-payment column.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.record_failed_payment_and_complete_webhook(
  p_webhook_event_id uuid, p_lease_token uuid, p_razorpay_order_id text,
  p_failed_payment_id text, p_amount_paise bigint, p_currency text,
  p_provider_payment_status text, p_payment_method text, p_failure_detail text
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_event public.webhook_events%ROWTYPE;
  v_order public.orders%ROWTYPE;
  v_was_failed boolean;
BEGIN
  SELECT * INTO v_event FROM public.webhook_events WHERE id = p_webhook_event_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'webhook_event_not_found'; END IF;
  IF v_event.status <> 'in_progress'
     OR v_event.lease_token IS DISTINCT FROM p_lease_token
     OR v_event.lease_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'stale_webhook_lease';
  END IF;
  SELECT * INTO v_order FROM public.orders
  WHERE razorpay_order_id = p_razorpay_order_id FOR UPDATE;
  IF NOT FOUND THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'unknown_order',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_unknown_order'; RETURN NEXT; RETURN;
  END IF;
  IF (v_event.razorpay_order_id IS NOT NULL AND v_event.razorpay_order_id <> p_razorpay_order_id)
     OR (v_event.razorpay_payment_id IS NOT NULL AND v_event.razorpay_payment_id <> p_failed_payment_id)
     OR p_amount_paise IS NULL OR p_currency IS DISTINCT FROM 'INR'
     OR p_provider_payment_status IS DISTINCT FROM 'failed'
     OR v_order.total_amount::bigint * 100 <> p_amount_paise THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'validation_failed',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_validation_failed'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.payment_status IN ('paid', 'refunded') THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'paid_order',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_paid_order'; RETURN NEXT; RETURN;
  END IF;
  v_was_failed := (v_order.payment_status = 'failed');
  PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
  UPDATE public.orders
  SET payment_status = 'failed', payment_method = p_payment_method
  WHERE id = v_order.id;
  UPDATE public.webhook_events
  SET status = 'completed', processed_at = pg_catalog.now(),
      completed_order_id = v_order.id,
      lease_token = NULL, lease_expires_at = NULL,
      last_error = p_failure_detail
  WHERE id = p_webhook_event_id;
  outcome := CASE WHEN v_was_failed THEN 'already_failed' ELSE 'recorded_failed' END;
  RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #10 record_refund_and_complete_webhook (B2 late-success + B4 race)
-- Lock order: inbox -> orders -> ledger. Expected unique violations are
-- caught by SQLSTATE-tagged savepoint blocks and committed as dead-letter
-- outcomes; unexpected errors propagate and roll back.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.record_refund_and_complete_webhook(
  p_webhook_event_id uuid, p_lease_token uuid, p_razorpay_payment_id text,
  p_razorpay_refund_id text, p_amount_paise bigint, p_currency text,
  p_refund_status text, p_provider_status text, p_provider_created_at timestamptz
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_event public.webhook_events%ROWTYPE;
  v_order public.orders%ROWTYPE;
  v_existing public.razorpay_refunds%ROWTYPE;
  v_correction public.razorpay_refunds%ROWTYPE;
  v_sum bigint;
  v_total bigint;
  v_final text;
BEGIN
  SELECT * INTO v_event FROM public.webhook_events WHERE id = p_webhook_event_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'webhook_event_not_found'; END IF;
  IF v_event.status <> 'in_progress'
     OR v_event.lease_token IS DISTINCT FROM p_lease_token
     OR v_event.lease_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'stale_webhook_lease';
  END IF;
  IF p_razorpay_refund_id IS NULL OR pg_catalog.btrim(p_razorpay_refund_id) = ''
     OR p_razorpay_payment_id IS NULL OR p_razorpay_payment_id !~ '\S' THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'validation_failed',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_validation_failed'; RETURN NEXT; RETURN;
  END IF;
  SELECT * INTO v_order FROM public.orders
  WHERE razorpay_payment_id = p_razorpay_payment_id FOR UPDATE;
  IF NOT FOUND THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'unknown_order',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_unknown_order'; RETURN NEXT; RETURN;
  END IF;
  v_total := v_order.total_amount::bigint * 100;
  IF (v_event.razorpay_payment_id IS NOT NULL AND v_event.razorpay_payment_id <> p_razorpay_payment_id)
     OR (v_event.razorpay_order_id IS NOT NULL AND v_event.razorpay_order_id IS DISTINCT FROM v_order.razorpay_order_id)
     OR p_amount_paise IS NULL OR p_amount_paise <= 0
     OR p_currency IS DISTINCT FROM 'INR'
     OR p_refund_status IS NULL OR p_refund_status NOT IN ('pending', 'succeeded', 'failed') THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'validation_failed',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_validation_failed'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.payment_status NOT IN ('paid', 'refunded') THEN
    UPDATE public.webhook_events
    SET status = 'dead_letter', quarantine_reason = 'order_not_paid',
        lease_token = NULL, lease_expires_at = NULL
    WHERE id = p_webhook_event_id;
    outcome := 'quarantined_order_not_paid'; RETURN NEXT; RETURN;
  END IF;

  SELECT COALESCE(SUM(amount_paise), 0)::bigint INTO v_sum
  FROM public.razorpay_refunds WHERE order_id = v_order.id AND status = 'succeeded';

  SELECT * INTO v_existing FROM public.razorpay_refunds
  WHERE entry_kind = 'refund' AND razorpay_refund_id = p_razorpay_refund_id FOR UPDATE;

  IF FOUND THEN
    IF v_existing.order_id <> v_order.id
       OR v_existing.razorpay_payment_id <> p_razorpay_payment_id
       OR v_existing.amount_paise <> p_amount_paise
       OR v_existing.currency <> p_currency THEN
      UPDATE public.webhook_events
      SET status = 'dead_letter', quarantine_reason = 'refund_id_conflict',
          lease_token = NULL, lease_expires_at = NULL
      WHERE id = p_webhook_event_id;
      outcome := 'quarantined_refund_id_conflict'; RETURN NEXT; RETURN;
    END IF;
    IF v_existing.status = 'succeeded' THEN
      IF p_refund_status <> 'succeeded' THEN
        UPDATE public.webhook_events
        SET status = 'dead_letter', quarantine_reason = 'status_contradiction',
            lease_token = NULL, lease_expires_at = NULL
        WHERE id = p_webhook_event_id;
        outcome := 'quarantined_status_contradiction'; RETURN NEXT; RETURN;
      END IF;
      v_final := 'duplicate';
    ELSIF v_existing.status = 'failed' THEN
      IF p_refund_status = 'succeeded' THEN
        -- B2: original failed row preserved; linked correction restores it.
        -- Idempotency: a repeated provider success first revalidates any
        -- existing correction (before any projected-amount calculation), so
        -- a replay can never be misclassified as over_refund, create a
        -- second correction, or alter the original failed row.
        SELECT * INTO v_correction FROM public.razorpay_refunds
        WHERE entry_kind = 'correction' AND corrects_refund_id = v_existing.id
        FOR UPDATE;
        IF FOUND THEN
          IF v_correction.order_id <> v_order.id
             OR v_correction.razorpay_payment_id IS DISTINCT FROM p_razorpay_payment_id
             OR v_correction.amount_paise <> v_existing.amount_paise
             OR v_correction.status <> 'succeeded'
             OR v_correction.provenance <> 'provider_reconciliation' THEN
            UPDATE public.webhook_events
            SET status = 'dead_letter', quarantine_reason = 'correction_conflict',
                lease_token = NULL, lease_expires_at = NULL
            WHERE id = p_webhook_event_id;
            outcome := 'quarantined_correction_conflict'; RETURN NEXT; RETURN;
          END IF;
          v_final := 'duplicate';
        ELSIF v_sum + v_existing.amount_paise > v_total THEN
          UPDATE public.webhook_events
          SET status = 'dead_letter', quarantine_reason = 'over_refund',
              lease_token = NULL, lease_expires_at = NULL
          WHERE id = p_webhook_event_id;
          outcome := 'quarantined_over_refund'; RETURN NEXT; RETURN;
        ELSE
          BEGIN
            INSERT INTO public.razorpay_refunds
              (entry_kind, razorpay_refund_id, corrects_refund_id, order_id,
               razorpay_payment_id, amount_paise, currency, status, provider_status,
               provider_created_at, provenance, resulting_cumulative_paise, webhook_event_id)
            VALUES ('correction', NULL, v_existing.id, v_order.id,
                    v_existing.razorpay_payment_id, v_existing.amount_paise,
                    v_existing.currency, 'succeeded', p_provider_status,
                    p_provider_created_at, 'provider_reconciliation',
                    v_sum + v_existing.amount_paise, p_webhook_event_id);
            v_final := 'completed_reconciled';
          EXCEPTION WHEN unique_violation THEN
            -- Concurrent correction committed first: re-read and revalidate
            -- identically instead of blindly swallowing the error.
            SELECT * INTO v_correction FROM public.razorpay_refunds
            WHERE entry_kind = 'correction' AND corrects_refund_id = v_existing.id
            FOR UPDATE;
            IF FOUND
               AND v_correction.order_id = v_order.id
               AND v_correction.razorpay_payment_id IS NOT DISTINCT FROM p_razorpay_payment_id
               AND v_correction.amount_paise = v_existing.amount_paise
               AND v_correction.status = 'succeeded'
               AND v_correction.provenance = 'provider_reconciliation' THEN
              v_final := 'duplicate';
            ELSE
              UPDATE public.webhook_events
              SET status = 'dead_letter', quarantine_reason = 'correction_conflict',
                  lease_token = NULL, lease_expires_at = NULL
              WHERE id = p_webhook_event_id;
              outcome := 'quarantined_correction_conflict'; RETURN NEXT; RETURN;
            END IF;
          END;
        END IF;
      ELSIF p_refund_status = 'failed' THEN
        v_final := 'duplicate';
      ELSE
        UPDATE public.webhook_events
        SET status = 'dead_letter', quarantine_reason = 'status_contradiction',
            lease_token = NULL, lease_expires_at = NULL
        WHERE id = p_webhook_event_id;
        outcome := 'quarantined_status_contradiction'; RETURN NEXT; RETURN;
      END IF;
    ELSE
      -- pending row: duplicate pending, or one-way transition to terminal.
      IF p_refund_status = 'pending' THEN
        UPDATE public.razorpay_refunds
        SET provider_status = COALESCE(p_provider_status, provider_status),
            provider_created_at = COALESCE(p_provider_created_at, provider_created_at)
        WHERE id = v_existing.id;
        v_final := 'duplicate';
      ELSE
        IF p_refund_status = 'succeeded' AND v_sum + p_amount_paise > v_total THEN
          UPDATE public.webhook_events
          SET status = 'dead_letter', quarantine_reason = 'over_refund',
              lease_token = NULL, lease_expires_at = NULL
          WHERE id = p_webhook_event_id;
          outcome := 'quarantined_over_refund'; RETURN NEXT; RETURN;
        END IF;
        UPDATE public.razorpay_refunds
        SET status = p_refund_status,
            provider_status = p_provider_status,
            provider_created_at = COALESCE(p_provider_created_at, provider_created_at)
        WHERE id = v_existing.id AND status = 'pending';
        v_final := 'completed';
      END IF;
    END IF;
  ELSE
    IF p_refund_status = 'succeeded' AND v_sum + p_amount_paise > v_total THEN
      UPDATE public.webhook_events
      SET status = 'dead_letter', quarantine_reason = 'over_refund',
          lease_token = NULL, lease_expires_at = NULL
      WHERE id = p_webhook_event_id;
      outcome := 'quarantined_over_refund'; RETURN NEXT; RETURN;
    END IF;
    BEGIN
      INSERT INTO public.razorpay_refunds
        (entry_kind, razorpay_refund_id, corrects_refund_id, order_id,
         razorpay_payment_id, amount_paise, currency, status, provider_status,
         provider_created_at, provenance, webhook_event_id)
      VALUES ('refund', p_razorpay_refund_id, NULL, v_order.id,
              p_razorpay_payment_id, p_amount_paise, p_currency, p_refund_status,
              p_provider_status, p_provider_created_at, 'provider_event',
              p_webhook_event_id);
      v_final := 'completed';
    EXCEPTION WHEN unique_violation THEN
      -- B4 race: another transaction committed this refund ID first
      -- (same-order writers are serialized by the order lock above, so this
      -- is a cross-order reuse). Re-read and classify identically.
      SELECT * INTO v_existing FROM public.razorpay_refunds
      WHERE entry_kind = 'refund' AND razorpay_refund_id = p_razorpay_refund_id FOR UPDATE;
      IF v_existing.order_id = v_order.id
         AND v_existing.razorpay_payment_id = p_razorpay_payment_id
         AND v_existing.amount_paise = p_amount_paise
         AND v_existing.currency = p_currency THEN
        v_final := 'duplicate';
      ELSE
        UPDATE public.webhook_events
        SET status = 'dead_letter', quarantine_reason = 'refund_id_conflict',
            lease_token = NULL, lease_expires_at = NULL
        WHERE id = p_webhook_event_id;
        outcome := 'quarantined_refund_id_conflict'; RETURN NEXT; RETURN;
      END IF;
    END;
  END IF;

  SELECT COALESCE(SUM(amount_paise), 0)::bigint INTO v_sum
  FROM public.razorpay_refunds WHERE order_id = v_order.id AND status = 'succeeded';
  IF v_sum < 0 OR v_sum > v_total THEN
    RAISE EXCEPTION 'refund_cumulative_out_of_bounds';
  END IF;
  PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
  UPDATE public.orders
  SET refunded_amount_paise = v_sum,
      payment_status = CASE WHEN v_sum = v_total THEN 'refunded' ELSE 'paid' END
  WHERE id = v_order.id;
  UPDATE public.webhook_events
  SET status = 'completed', processed_at = pg_catalog.now(),
      completed_order_id = v_order.id,
      lease_token = NULL, lease_expires_at = NULL
  WHERE id = p_webhook_event_id;
  outcome := v_final; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #13 record_refund (standalone reconciliation; no webhook parameter)
-- Lock order: orders -> ledger. Mirrors #10 without any inbox access (B6).
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.record_refund(
  p_order_id uuid, p_razorpay_payment_id text, p_razorpay_refund_id text,
  p_amount_paise bigint, p_currency text, p_refund_status text,
  p_provider_status text, p_provider_created_at timestamptz
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_existing public.razorpay_refunds%ROWTYPE;
  v_correction public.razorpay_refunds%ROWTYPE;
  v_sum bigint;
  v_total bigint;
  v_final text;
BEGIN
  IF p_amount_paise IS NULL OR p_amount_paise <= 0 OR p_currency IS DISTINCT FROM 'INR'
     OR p_razorpay_payment_id IS NULL OR p_razorpay_payment_id !~ '\S'
     OR p_razorpay_refund_id IS NULL OR pg_catalog.btrim(p_razorpay_refund_id) = ''
     OR p_refund_status IS NULL OR p_refund_status NOT IN ('pending', 'succeeded', 'failed') THEN
    outcome := 'validation_failed'; RETURN NEXT; RETURN;
  END IF;
  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found'; END IF;
  IF v_order.razorpay_payment_id IS DISTINCT FROM p_razorpay_payment_id THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.payment_status NOT IN ('paid', 'refunded') THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  v_total := v_order.total_amount::bigint * 100;
  SELECT COALESCE(SUM(amount_paise), 0)::bigint INTO v_sum
  FROM public.razorpay_refunds WHERE order_id = v_order.id AND status = 'succeeded';
  SELECT * INTO v_existing FROM public.razorpay_refunds
  WHERE entry_kind = 'refund' AND razorpay_refund_id = p_razorpay_refund_id FOR UPDATE;

  IF FOUND THEN
    IF v_existing.order_id <> v_order.id
       OR v_existing.razorpay_payment_id <> p_razorpay_payment_id
       OR v_existing.amount_paise <> p_amount_paise
       OR v_existing.currency <> p_currency THEN
      outcome := 'conflict'; RETURN NEXT; RETURN;
    END IF;
    IF v_existing.status = 'succeeded' THEN
      IF p_refund_status <> 'succeeded' THEN
        outcome := 'conflict'; RETURN NEXT; RETURN;
      END IF;
      v_final := 'duplicate';
    ELSIF v_existing.status = 'failed' THEN
      IF p_refund_status = 'succeeded' THEN
        -- Idempotency: revalidate any existing correction before projecting
        -- amounts, so a repeated provider success is a duplicate, never an
        -- over_refund, a second correction, or a mutation of the failed row.
        SELECT * INTO v_correction FROM public.razorpay_refunds
        WHERE entry_kind = 'correction' AND corrects_refund_id = v_existing.id
        FOR UPDATE;
        IF FOUND THEN
          IF v_correction.order_id <> v_order.id
             OR v_correction.razorpay_payment_id IS DISTINCT FROM p_razorpay_payment_id
             OR v_correction.amount_paise <> v_existing.amount_paise
             OR v_correction.status <> 'succeeded'
             OR v_correction.provenance <> 'provider_reconciliation' THEN
            outcome := 'conflict'; RETURN NEXT; RETURN;
          END IF;
          v_final := 'duplicate';
        ELSIF v_sum + v_existing.amount_paise > v_total THEN
          outcome := 'conflict'; RETURN NEXT; RETURN;
        ELSE
          BEGIN
            INSERT INTO public.razorpay_refunds
              (entry_kind, razorpay_refund_id, corrects_refund_id, order_id,
               razorpay_payment_id, amount_paise, currency, status, provider_status,
               provider_created_at, provenance, resulting_cumulative_paise)
            VALUES ('correction', NULL, v_existing.id, v_order.id,
                    v_existing.razorpay_payment_id, v_existing.amount_paise,
                    v_existing.currency, 'succeeded', p_provider_status,
                    p_provider_created_at, 'provider_reconciliation',
                    v_sum + v_existing.amount_paise);
            v_final := 'completed_reconciled';
          EXCEPTION WHEN unique_violation THEN
            -- Concurrent correction committed first: re-read and revalidate
            -- identically instead of blindly swallowing the error.
            SELECT * INTO v_correction FROM public.razorpay_refunds
            WHERE entry_kind = 'correction' AND corrects_refund_id = v_existing.id
            FOR UPDATE;
            IF FOUND
               AND v_correction.order_id = v_order.id
               AND v_correction.razorpay_payment_id IS NOT DISTINCT FROM p_razorpay_payment_id
               AND v_correction.amount_paise = v_existing.amount_paise
               AND v_correction.status = 'succeeded'
               AND v_correction.provenance = 'provider_reconciliation' THEN
              v_final := 'duplicate';
            ELSE
              outcome := 'conflict'; RETURN NEXT; RETURN;
            END IF;
          END;
        END IF;
      ELSIF p_refund_status = 'failed' THEN
        v_final := 'duplicate';
      ELSE
        outcome := 'conflict'; RETURN NEXT; RETURN;
      END IF;
    ELSE
      IF p_refund_status = 'pending' THEN
        UPDATE public.razorpay_refunds
        SET provider_status = COALESCE(p_provider_status, provider_status),
            provider_created_at = COALESCE(p_provider_created_at, provider_created_at)
        WHERE id = v_existing.id;
        v_final := 'duplicate';
      ELSE
        IF p_refund_status = 'succeeded' AND v_sum + p_amount_paise > v_total THEN
          outcome := 'conflict'; RETURN NEXT; RETURN;
        END IF;
        UPDATE public.razorpay_refunds
        SET status = p_refund_status,
            provider_status = p_provider_status,
            provider_created_at = COALESCE(p_provider_created_at, provider_created_at)
        WHERE id = v_existing.id AND status = 'pending';
        v_final := 'completed';
      END IF;
    END IF;
  ELSE
    IF p_refund_status = 'succeeded' AND v_sum + p_amount_paise > v_total THEN
      outcome := 'conflict'; RETURN NEXT; RETURN;
    END IF;
    BEGIN
      INSERT INTO public.razorpay_refunds
        (entry_kind, razorpay_refund_id, corrects_refund_id, order_id,
         razorpay_payment_id, amount_paise, currency, status, provider_status,
         provider_created_at, provenance)
      VALUES ('refund', p_razorpay_refund_id, NULL, v_order.id,
              p_razorpay_payment_id, p_amount_paise, p_currency, p_refund_status,
              p_provider_status, p_provider_created_at, 'provider_fetch');
      v_final := 'completed';
    EXCEPTION WHEN unique_violation THEN
      SELECT * INTO v_existing FROM public.razorpay_refunds
      WHERE entry_kind = 'refund' AND razorpay_refund_id = p_razorpay_refund_id FOR UPDATE;
      IF v_existing.order_id = v_order.id
         AND v_existing.razorpay_payment_id = p_razorpay_payment_id
         AND v_existing.amount_paise = p_amount_paise
         AND v_existing.currency = p_currency THEN
        v_final := 'duplicate';
      ELSE
        outcome := 'conflict'; RETURN NEXT; RETURN;
      END IF;
    END;
  END IF;

  SELECT COALESCE(SUM(amount_paise), 0)::bigint INTO v_sum
  FROM public.razorpay_refunds WHERE order_id = v_order.id AND status = 'succeeded';
  IF v_sum < 0 OR v_sum > v_total THEN
    RAISE EXCEPTION 'refund_cumulative_out_of_bounds';
  END IF;
  PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
  UPDATE public.orders
  SET refunded_amount_paise = v_sum,
      payment_status = CASE WHEN v_sum = v_total THEN 'refunded' ELSE 'paid' END
  WHERE id = p_order_id;
  outcome := v_final; RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #12 record_failed_payment (standalone reconciliation)
-- Server-fetch evidence only; no webhook signature exists or is required.
-- Lock order: orders only.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.record_failed_payment(
  p_razorpay_order_id text, p_razorpay_payment_id text, p_amount_paise bigint,
  p_currency text, p_provider_payment_status text, p_payment_method text,
  p_failure_detail text
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_was_failed boolean;
BEGIN
  SELECT * INTO v_order FROM public.orders
  WHERE razorpay_order_id = p_razorpay_order_id FOR UPDATE;
  IF NOT FOUND THEN
    outcome := 'unknown_order'; RETURN NEXT; RETURN;
  END IF;
  IF p_amount_paise IS NULL OR p_currency IS DISTINCT FROM 'INR'
     OR p_provider_payment_status IS DISTINCT FROM 'failed'
     OR v_order.total_amount::bigint * 100 <> p_amount_paise THEN
    outcome := 'validation_failed'; RETURN NEXT; RETURN;
  END IF;
  IF v_order.payment_status IN ('paid', 'refunded') THEN
    outcome := 'conflict'; RETURN NEXT; RETURN;
  END IF;
  v_was_failed := (v_order.payment_status = 'failed');
  PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
  UPDATE public.orders
  SET payment_status = 'failed', payment_method = p_payment_method
  WHERE id = v_order.id;
  outcome := CASE WHEN v_was_failed THEN 'already_failed' ELSE 'recorded_failed' END;
  RETURN NEXT;
END;
$fn$;

-- ===========================================================================
-- RPC #14 record_refund_correction (OPERATOR ONLY, B2 boundary)
-- Targets succeeded entries only; failed entries are handled exclusively by
-- the provider-reconciliation branches of #10/#13. Authorization: EXECUTE is
-- granted solely to dailo_refund_operator, and the login (session) role is
-- asserted here -- inside a SECURITY DEFINER function current_user is the
-- owner, session_user remains the login role that opened the connection.
-- Lock order: orders -> ledger.
--
-- SUPPORTED CONNECTION MECHANISM (exact): RPC #14 may only be invoked over a
-- DIRECT PostgreSQL connection authenticated as the dailo_refund_operator
-- LOGIN role (password authentication over TLS; credential held solely as an
-- Edge Function server-side secret, never in source). A normal Supabase
-- PostgREST RPC call does NOT satisfy this: PostgREST always connects as its
-- authenticator login role and SETs ROLE to the caller's JWT role
-- (service_role/anon/authenticated), so session_user can never be
-- dailo_refund_operator through PostgREST and the assertion correctly fails.
-- The operator Edge Function must therefore open a direct pgwire connection
-- as dailo_refund_operator (session-mode pooling only, so the login role is
-- preserved for the connection's lifetime), after verifying the admin JWT
-- itself and deriving p_actor_reference from the verified token subject --
-- never from client-supplied input. Direct-connection support by the managed
-- pooler/endpoint is an UNVERIFIED staging prerequisite: if the project
-- cannot provide a login-role-preserving direct connection, RPC #14 must
-- remain unused (operator corrections stay unavailable) rather than weakening
-- this assertion. No workaround is invented here.
-- ===========================================================================
CREATE OR REPLACE FUNCTION public.record_refund_correction(
  p_order_id uuid, p_corrects_refund_id uuid, p_adjustment_paise bigint,
  p_correction_reason text, p_actor_reference text
)
RETURNS TABLE (outcome text, resulting_cumulative_paise bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $fn$
DECLARE
  v_order public.orders%ROWTYPE;
  v_target public.razorpay_refunds%ROWTYPE;
  v_sum bigint;
  v_projected bigint;
BEGIN
  IF session_user::text <> 'dailo_refund_operator' THEN
    RAISE EXCEPTION 'operator_role_required' USING ERRCODE = '42501';
  END IF;
  IF p_adjustment_paise IS NULL OR p_adjustment_paise = 0
     OR p_correction_reason IS NULL OR pg_catalog.btrim(p_correction_reason) = ''
     OR p_actor_reference IS NULL OR pg_catalog.btrim(p_actor_reference) = '' THEN
    RAISE EXCEPTION 'invalid_correction_input';
  END IF;
  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found'; END IF;
  SELECT COALESCE(SUM(amount_paise), 0)::bigint INTO v_sum
  FROM public.razorpay_refunds WHERE order_id = p_order_id AND status = 'succeeded';
  resulting_cumulative_paise := v_sum;

  SELECT * INTO v_target FROM public.razorpay_refunds
  WHERE id = p_corrects_refund_id FOR UPDATE;
  IF NOT FOUND THEN
    outcome := 'target_not_found'; RETURN NEXT; RETURN;
  END IF;
  IF v_target.order_id <> p_order_id THEN
    outcome := 'target_order_mismatch'; RETURN NEXT; RETURN;
  END IF;
  IF v_target.status <> 'succeeded' THEN
    outcome := 'target_not_eligible'; RETURN NEXT; RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM public.razorpay_refunds
             WHERE entry_kind = 'correction' AND corrects_refund_id = p_corrects_refund_id) THEN
    outcome := 'duplicate_correction'; RETURN NEXT; RETURN;
  END IF;
  v_projected := v_sum + p_adjustment_paise;
  IF v_projected < 0 OR v_projected > v_order.total_amount::bigint * 100 THEN
    outcome := 'bounds_violation'; RETURN NEXT; RETURN;
  END IF;

  BEGIN
    INSERT INTO public.razorpay_refunds
      (entry_kind, razorpay_refund_id, corrects_refund_id, order_id,
       razorpay_payment_id, amount_paise, currency, status, provider_status,
       provider_created_at, provenance, correction_reason, corrected_by,
       resulting_cumulative_paise)
    VALUES ('correction', NULL, p_corrects_refund_id, p_order_id,
            v_target.razorpay_payment_id, p_adjustment_paise, v_target.currency,
            'succeeded', NULL, NULL, 'correction', p_correction_reason,
            p_actor_reference, v_projected);
  EXCEPTION WHEN unique_violation THEN
    outcome := 'duplicate_correction'; RETURN NEXT; RETURN;
  END;

  PERFORM pg_catalog.set_config('dailo.financial_write', 'on', true);
  UPDATE public.orders
  SET refunded_amount_paise = v_projected,
      payment_status = CASE WHEN v_projected = v_order.total_amount::bigint * 100
                            THEN 'refunded' ELSE 'paid' END
  WHERE id = p_order_id;
  resulting_cumulative_paise := v_projected;
  outcome := 'completed'; RETURN NEXT;
END;
$fn$;

-- ---------------------------------------------------------------------------
-- Function privileges: service_role EXECUTE for #1-13 and #15; the operator
-- role alone may execute #14. SECURITY DEFINER functions run as the migration
-- owner; the fixed empty search_path above prevents namespace hijacking.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION public.claim_razorpay_order_creation(uuid, uuid, integer, integer) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.claim_razorpay_order_creation(uuid, uuid, integer, integer) TO service_role;
REVOKE ALL ON FUNCTION public.record_creation_search(uuid, uuid, uuid, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.record_creation_search(uuid, uuid, uuid, text, text) TO service_role;
REVOKE ALL ON FUNCTION public.authorize_razorpay_creation_post(uuid, uuid, uuid) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.authorize_razorpay_creation_post(uuid, uuid, uuid) TO service_role;
REVOKE ALL ON FUNCTION public.record_razorpay_creation_outcome(uuid, uuid, uuid, text, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.record_razorpay_creation_outcome(uuid, uuid, uuid, text, text, text) TO service_role;
REVOKE ALL ON FUNCTION public.mark_order_paid(uuid, text, text, bigint, text, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.mark_order_paid(uuid, text, text, bigint, text, text, text) TO service_role;
REVOKE ALL ON FUNCTION public.mark_paid_via_recovery(uuid, uuid, uuid, text, text, bigint, text, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.mark_paid_via_recovery(uuid, uuid, uuid, text, text, bigint, text, text, text) TO service_role;
REVOKE ALL ON FUNCTION public.claim_webhook_events(uuid, integer, integer, integer) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.claim_webhook_events(uuid, integer, integer, integer) TO service_role;
REVOKE ALL ON FUNCTION public.register_webhook_event(text, text, text, bytea, jsonb, text, text, text, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.register_webhook_event(text, text, text, bytea, jsonb, text, text, text, text, text) TO service_role;
REVOKE ALL ON FUNCTION public.mark_paid_and_complete_webhook(uuid, uuid, uuid, text, text, bigint, text, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.mark_paid_and_complete_webhook(uuid, uuid, uuid, text, text, bigint, text, text, text) TO service_role;
REVOKE ALL ON FUNCTION public.record_failed_payment_and_complete_webhook(uuid, uuid, text, text, bigint, text, text, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.record_failed_payment_and_complete_webhook(uuid, uuid, text, text, bigint, text, text, text, text) TO service_role;
REVOKE ALL ON FUNCTION public.record_refund_and_complete_webhook(uuid, uuid, text, text, bigint, text, text, text, timestamptz) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.record_refund_and_complete_webhook(uuid, uuid, text, text, bigint, text, text, text, timestamptz) TO service_role;
REVOKE ALL ON FUNCTION public.complete_webhook_event(uuid, uuid, text, text, integer, integer) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.complete_webhook_event(uuid, uuid, text, text, integer, integer) TO service_role;
REVOKE ALL ON FUNCTION public.record_failed_payment(text, text, bigint, text, text, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.record_failed_payment(text, text, bigint, text, text, text, text) TO service_role;
REVOKE ALL ON FUNCTION public.record_refund(uuid, text, text, bigint, text, text, text, timestamptz) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.record_refund(uuid, text, text, bigint, text, text, text, timestamptz) TO service_role;
REVOKE ALL ON FUNCTION public.record_refund_correction(uuid, uuid, bigint, text, text) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.record_refund_correction(uuid, uuid, bigint, text, text) TO dailo_refund_operator;

COMMIT;
