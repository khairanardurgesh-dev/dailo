// Editable product pricing settings.
// sellingPrice is shown to customers. referencePrice is internal/unverified and never displayed.
export const pricing = {
  sellingPrice: 229,
  referencePrice: 999,
  currency: "INR",
  launchLabel: "Special Launch Price",
};

export function formatPrice(value: number) {
  return new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: pricing.currency,
    maximumFractionDigits: 0,
  }).format(value);
}
