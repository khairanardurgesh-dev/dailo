-- Orders table for DAILO
create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  order_number text not null unique,
  customer_name text not null,
  customer_phone text not null,
  customer_email text not null,
  house_building text not null,
  street_locality text not null,
  landmark text,
  city text not null,
  state text not null,
  pincode text not null,
  product_name text not null,
  quantity integer not null check (quantity > 0),
  unit_price integer not null check (unit_price >= 0),
  total_amount integer not null check (total_amount >= 0),
  payment_status text not null default 'pending' check (payment_status in ('pending','paid','failed','refunded')),
  razorpay_order_id text,
  razorpay_payment_id text,
  fulfilment_status text not null default 'awaiting_bhunel_order' check (fulfilment_status in ('awaiting_bhunel_order','ordered_from_bhunel','shipped','delivered')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists orders_created_at_idx on public.orders (created_at desc);
create index if not exists orders_customer_name_idx on public.orders (customer_name);
create index if not exists orders_customer_phone_idx on public.orders (customer_phone);
create index if not exists orders_order_number_idx on public.orders (order_number);

alter table public.orders enable row level security;

-- Deny anonymous access; only authenticated admin (manually created) can access.
create policy "orders_admin_select" on public.orders
  for select to authenticated using (true);

create policy "orders_admin_insert" on public.orders
  for insert to authenticated with check (true);

create policy "orders_admin_update" on public.orders
  for update to authenticated using (true) with check (true);

-- No delete policy (soft handling via status); service role can delete if needed.
