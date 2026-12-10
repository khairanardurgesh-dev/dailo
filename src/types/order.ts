export type PaymentStatus = "pending" | "paid" | "failed" | "refunded";
export type FulfilmentStatus =
  | "awaiting_bhunel_order"
  | "ordered_from_bhunel"
  | "shipped"
  | "delivered";

export interface Order {
  id: string;
  order_number: string;
  customer_name: string;
  customer_phone: string;
  customer_email: string;
  house_building: string;
  street_locality: string;
  landmark: string | null;
  city: string;
  state: string;
  pincode: string;
  product_name: string;
  quantity: number;
  unit_price: number;
  total_amount: number;
  payment_status: PaymentStatus;
  razorpay_order_id: string | null;
  razorpay_payment_id: string | null;
  fulfilment_status: FulfilmentStatus;
  created_at: string;
  updated_at: string;
}
