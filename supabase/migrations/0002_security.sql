-- Stage 2A security corrections

-- Fix unit_price constraint (no zero-priced orders)
alter table public.orders drop constraint if exists orders_unit_price_check;
alter table public.orders add constraint orders_unit_price_check check (unit_price > 0);

-- updated_at trigger
create or replace function public.set_updated_at()
returns trigger as $$
begin
  new.updated_at = now();
  return new;
end;
$$ language plpgsql;

drop trigger if exists orders_set_updated_at on public.orders;
create trigger orders_set_updated_at
before update on public.orders
for each row execute function public.set_updated_at();

-- Admin-only RLS: use app_metadata role claim (not user_metadata)
drop policy if exists "orders_admin_select" on public.orders;
drop policy if exists "orders_admin_insert" on public.orders;
drop policy if exists "orders_admin_update" on public.orders;

create policy "orders_admin_select" on public.orders
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

create policy "orders_admin_update" on public.orders
  for update to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
  with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

-- No direct customer insert policy; order creation happens via Edge Function (service role).
-- Anonymous/public users have no policies -> denied by default.

-- Helpful indexes
create index if not exists orders_payment_status_idx on public.orders (payment_status);
create index if not exists orders_fulfilment_status_idx on public.orders (fulfilment_status);
