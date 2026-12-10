-- Stage 2A.1 hardening

-- Idempotency support
ALTER TABLE public.orders
ADD COLUMN IF NOT EXISTS idempotency_key text;

CREATE UNIQUE INDEX IF NOT EXISTS orders_idempotency_key_idx
ON public.orders (idempotency_key)
WHERE idempotency_key IS NOT NULL;

-- Rate limit storage (service role only)
CREATE TABLE IF NOT EXISTS public.rate_limits (
  key text PRIMARY KEY,
  count integer NOT NULL DEFAULT 0,
  window_start timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS rate_limits_expires_at_idx
ON public.rate_limits (expires_at);

ALTER TABLE public.rate_limits ENABLE ROW LEVEL SECURITY;

-- No policies: deny access to anon/authenticated.
-- service_role bypasses RLS.

-- Atomic rate limit check
CREATE OR REPLACE FUNCTION public.check_rate_limit(
  p_key text,
  p_limit integer,
  p_window_seconds integer
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  rec record;
BEGIN
  DELETE FROM public.rate_limits
  WHERE expires_at < now();

  SELECT *
  INTO rec
  FROM public.rate_limits
  WHERE key = p_key
  FOR UPDATE;

  IF NOT FOUND THEN
    INSERT INTO public.rate_limits
      (key, count, window_start, expires_at)
    VALUES
      (p_key, 1, now(), now() + (p_window_seconds || ' seconds')::interval);

    RETURN true;
  END IF;

  IF rec.expires_at <= now() THEN
    UPDATE public.rate_limits
    SET
      count = 1,
      window_start = now(),
      expires_at = now() + (p_window_seconds || ' seconds')::interval
    WHERE key = p_key;

    RETURN true;
  END IF;

  IF rec.count >= p_limit THEN
    RETURN false;
  END IF;

  UPDATE public.rate_limits
  SET count = count + 1
  WHERE key = p_key;

  RETURN true;
END;
$$;
