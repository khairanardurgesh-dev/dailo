-- Migration 0007: Razorpay payment integrity validation (tightening phase)
-- Fail-closed gate. Apply ONLY after Migration 0006 has committed and the
-- operator reconciliation window has completed (legacy refunds represented
-- in public.razorpay_refunds through RPC #13/#14 with provider evidence).
-- Any failed check aborts this transaction; Migration 0006 and all
-- reconciled data remain intact and this file may be retried after repair.

BEGIN;

DO $gate$
BEGIN
  -- Every refunded order must be a fully represented, exactly-total refund:
  -- both provider IDs present, cache at the full total, and the succeeded
  -- ledger sum equal to that total. Legacy rows that cannot prove this
  -- (missing/malformed provider identifiers cannot exist here because the
  -- ledger backfill requires them; unverifiable amounts) block the gate.
  IF EXISTS (
    SELECT 1
    FROM public.orders o
    WHERE o.payment_status = 'refunded'
      AND (
        o.razorpay_order_id IS NULL
        OR pg_catalog.btrim(o.razorpay_order_id) = ''
        OR o.razorpay_payment_id IS NULL
        OR o.razorpay_payment_id !~ '\S'
        OR o.paid_at IS NULL
        OR o.refunded_amount_paise <> o.total_amount::bigint * 100
        OR COALESCE((
          SELECT SUM(r.amount_paise)::bigint
          FROM public.razorpay_refunds r
          WHERE r.order_id = o.id AND r.status = 'succeeded'
        ), 0) <> o.total_amount::bigint * 100
      )
  ) THEN
    RAISE EXCEPTION 'migration_0007_failed: refunded orders are not fully represented in the refund ledger';
  END IF;

  -- Every paid/refunded order's cache must equal its succeeded ledger sum.
  IF EXISTS (
    SELECT 1
    FROM public.orders o
    WHERE o.payment_status IN ('paid', 'refunded')
      AND o.refunded_amount_paise <> COALESCE((
        SELECT SUM(r.amount_paise)::bigint
        FROM public.razorpay_refunds r
        WHERE r.order_id = o.id AND r.status = 'succeeded'
      ), 0)
  ) THEN
    RAISE EXCEPTION 'migration_0007_failed: refund cache does not match refund ledger';
  END IF;

  -- A paid (not refunded) order must not be fully refunded on the ledger:
  -- succeeded sum equal to the full total requires payment_status='refunded'.
  IF EXISTS (
    SELECT 1
    FROM public.orders o
    WHERE o.payment_status = 'paid'
      AND o.total_amount::bigint * 100 > 0
      AND COALESCE((
        SELECT SUM(r.amount_paise)::bigint
        FROM public.razorpay_refunds r
        WHERE r.order_id = o.id AND r.status = 'succeeded'
      ), 0) = o.total_amount::bigint * 100
  ) THEN
    RAISE EXCEPTION 'migration_0007_failed: paid order is fully refunded in ledger';
  END IF;

  -- No succeeded ledger entries (and no refund cache) may exist against
  -- pending or failed orders; every order must be ledger/cache consistent.
  IF EXISTS (
    SELECT 1
    FROM public.orders o
    WHERE o.payment_status IN ('pending', 'failed')
      AND (
        o.refunded_amount_paise <> 0
        OR EXISTS (
          SELECT 1 FROM public.razorpay_refunds r
          WHERE r.order_id = o.id AND r.status = 'succeeded'
        )
      )
  ) THEN
    RAISE EXCEPTION 'migration_0007_failed: succeeded refunds exist against pending/failed orders';
  END IF;

  -- No order's succeeded ledger sum may be negative or exceed its total.
  IF EXISTS (
    SELECT 1
    FROM public.orders o
    WHERE COALESCE((
        SELECT SUM(r.amount_paise)::bigint
        FROM public.razorpay_refunds r
        WHERE r.order_id = o.id AND r.status = 'succeeded'
      ), 0) < 0
      OR COALESCE((
        SELECT SUM(r.amount_paise)::bigint
        FROM public.razorpay_refunds r
        WHERE r.order_id = o.id AND r.status = 'succeeded'
      ), 0) > o.total_amount::bigint * 100
  ) THEN
    RAISE EXCEPTION 'migration_0007_failed: cumulative refunds out of bounds';
  END IF;

  -- Paid/refunded orders must carry complete attributable payment metadata.
  IF EXISTS (
    SELECT 1
    FROM public.orders o
    WHERE o.payment_status IN ('paid', 'refunded')
      AND (
        o.razorpay_order_id IS NULL
        OR pg_catalog.btrim(o.razorpay_order_id) = ''
        OR o.razorpay_payment_id IS NULL
        OR o.razorpay_payment_id !~ '\S'
        OR o.paid_at IS NULL
      )
  ) THEN
    RAISE EXCEPTION 'migration_0007_failed: paid orders have incomplete payment metadata';
  END IF;

  -- Partial-refund consistency: a paid order below the full total must not
  -- be marked refunded (also covered above), and no refunded row may exist
  -- without at least one succeeded ledger entry.
  IF EXISTS (
    SELECT 1
    FROM public.orders o
    WHERE o.payment_status = 'refunded'
      AND NOT EXISTS (
        SELECT 1 FROM public.razorpay_refunds r
        WHERE r.order_id = o.id AND r.status = 'succeeded'
      )
  ) THEN
    RAISE EXCEPTION 'migration_0007_failed: refunded order has no succeeded ledger entries';
  END IF;
END;
$gate$;

COMMIT;
