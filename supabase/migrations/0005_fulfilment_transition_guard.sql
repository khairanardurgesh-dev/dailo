-- Migration 0005: Fulfilment status transition guard
-- Protects fulfilment_status changes with server-side validation

CREATE OR REPLACE FUNCTION public.validate_fulfilment_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF old.fulfilment_status = new.fulfilment_status THEN
    RETURN new;
  END IF;

  IF new.payment_status IS DISTINCT FROM 'paid' THEN
    RAISE EXCEPTION 'Fulfilment transition requires payment_status = paid';
  END IF;

  IF old.fulfilment_status = 'awaiting_bhunel_order' THEN
    IF new.fulfilment_status != 'ordered_from_bhunel' THEN
      RAISE EXCEPTION 'Invalid fulfilment transition: awaiting_bhunel_order can only move to ordered_from_bhunel';
    END IF;

  ELSIF old.fulfilment_status = 'ordered_from_bhunel' THEN
    IF new.fulfilment_status != 'shipped' THEN
      RAISE EXCEPTION 'Invalid fulfilment transition: ordered_from_bhunel can only move to shipped';
    END IF;

    ELSIF old.fulfilment_status = 'shipped' THEN
    IF new.fulfilment_status != 'delivered' THEN
      RAISE EXCEPTION 'Invalid fulfilment transition: shipped can only move to delivered';
    END IF;

    ELSIF old.fulfilment_status = 'delivered' THEN
    RAISE EXCEPTION 'Cannot change fulfilment status from delivered';

    ELSE
    RAISE EXCEPTION 'Unknown fulfilment status';
  END IF;

  RETURN new;
END;
$$;

-- Drop existing trigger if present
DROP TRIGGER IF EXISTS enforce_fulfilment_transition ON public.orders;

-- Attach trigger before update
CREATE TRIGGER enforce_fulfilment_transition
BEFORE UPDATE ON public.orders
FOR EACH ROW
WHEN (old.fulfilment_status IS DISTINCT FROM new.fulfilment_status)
EXECUTE FUNCTION public.validate_fulfilment_transition();
