import express from "express";
import { getSupabase } from "../config/supabase.js";
import { protectUser, optionalUser } from "../middleware/authMiddleware.js";
import { rateLimit } from "../middleware/rateLimit.js";
import { asString } from "../utils/validate.js";

// Orders placed on the website go into the shared Supabase public.orders as
// order_type 'website' (WO-), online prices, is_order_approved = false.
// See client/db/migrations/070_website_orders.sql. The warehouse, assembly and
// logistics apps fill in the pipeline columns this file turns into tracking.
//
// Tracking: a customer can track their OWN website (WO-) orders, and anyone
// can track a customer care order by its number (CS-; CO- on orders placed
// before Admin/119, which keep their numbers). Dealer orders (DS-,
// DR-) are never shown. CS- / CO- tracking leaves out everything personal (name,
// phone, address, courier note, parcel photos): those numbers are sequential,
// so anyone can guess one.

const router = express.Router();

const errorPayload = (error) =>
  process.env.NODE_ENV === "production" ? "Internal Server Error" : error.message;

const ORDER_COLUMNS = `id, tracking_id, order_type, created_at, total_amount, is_order_approved, delivery_status,
  cancelled_at, closed_at, is_refunded, special_note,
  warehouse_dispatched_at, counting_completed_by_warehouse,
  sent_to_assembly, assembly_received_at, assembly_dispatched_at, counting_completed_by_assembly,
  logistics_received_at, delivered_at, delivery_instructions, delivery_confirmed_at,
  delivery_proof_url, delivery_extra_proof_urls, website_delivery,
  items:order_items(product_id, quantity, refund_quantity, unit_price, customer_note, product:products(name, image_path))`;

const MAX_ORDER_NOTE = 500;
const PROOF_BUCKET = "order-proofs"; // private; written by the logistics app
const PROOF_LINK_SECONDS = 60 * 60;

const WEBSITE_TRACKING_ID = /^WO-\d{6,}$/;
const CUSTOMER_TRACKING_ID = /^(CS|CO)-\d{6,}$/;

// Slows down anyone walking through CS- / CO- numbers.
const trackLimiter = rateLimit({
  name: "order-track",
  windowMs: 15 * 60 * 1000,
  max: 60,
  message: "Too many lookups. Please try again in a few minutes."
});

const placeOrderLimiter = rateLimit({
  name: "website-order-place",
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: "Too many orders placed. Please try again in a few minutes."
});

/** Customer care takes CS- / CO- orders over the phone, so they are confirmed from the start. */
const isVerified = (o) => o.order_type === "customer" || Boolean(o.is_order_approved);

/** Received = logistics confirmed it arrived, or customer care closed it. */
const isReceived = (o) => Boolean(o.delivery_confirmed_at || o.closed_at || o.delivery_status === "closed");

/** Where the order stands, latest stage first. */
const statusOf = (o) => {
  if (o.cancelled_at || o.delivery_status === "cancelled") return { key: "cancelled", label: "Cancelled" };
  if (o.is_refunded) return { key: "refunded", label: "Refunded" };
  if (isReceived(o)) return { key: "delivered", label: "Delivered" };
  if (o.delivered_at) return { key: "sent", label: "On the way" };
  if (o.logistics_received_at) return { key: "logistics", label: "With delivery team" };
  if (o.assembly_dispatched_at) return { key: "assembled", label: "Assembled" };
  if (o.assembly_received_at) return { key: "assembly", label: "Being assembled" };
  if (o.warehouse_dispatched_at) return { key: "dispatched", label: "Dispatched from warehouse" };
  if (isVerified(o)) return { key: "verified", label: "Verified" };
  return { key: "pending", label: "Awaiting confirmation" };
};

const FINISHED = new Set(["cancelled", "refunded", "delivered"]);

/** One row per stage, shown once the warehouse has dispatched the order. */
const stepsOf = (o, { personal = false } = {}) => {
  const steps = [
    { key: "placed", label: "Order placed", at: o.created_at, done: true },
    { key: "verified", label: "Verified", at: null, done: true, detail: "Your order was confirmed by PAK EV" },
    {
      key: "warehouse",
      label: "Dispatched from warehouse",
      at: o.warehouse_dispatched_at,
      done: true,
      detail: o.counting_completed_by_warehouse ? "All items counted and checked" : null
    }
  ];

  if (o.sent_to_assembly || o.assembly_received_at) {
    steps.push(
      { key: "assembly_in", label: "Received for assembly", at: o.assembly_received_at, done: Boolean(o.assembly_received_at) },
      {
        key: "assembly_out",
        label: "Assembly completed",
        at: o.assembly_dispatched_at,
        done: Boolean(o.assembly_dispatched_at),
        detail: o.counting_completed_by_assembly ? "Checked again after assembly" : null
      }
    );
  }

  steps.push(
    { key: "logistics", label: "Received by delivery team", at: o.logistics_received_at, done: Boolean(o.logistics_received_at) },
    {
      key: "sent",
      label: "Sent out for delivery",
      at: o.delivered_at,
      done: Boolean(o.delivered_at),
      detail: personal && o.delivered_at ? asString(o.delivery_instructions) || null : null
    },
    {
      key: "delivered",
      label: "Delivered",
      at: o.delivery_confirmed_at || o.closed_at,
      done: isReceived(o)
    }
  );
  return steps;
};

// Notes are only shown to the customer who wrote them (their own WO- order);
// on CS- / CO- orders they are customer care's own notes.
// quantity is what the customer still has (warehouse/094): a line that came
// back whole is left out, unless the whole order did - then show what it was.
const keptItems = (o) => (o.items || [])
  .map((item) => (o.is_refunded ? { ...item, quantity: item.quantity || item.refund_quantity } : item))
  .filter((item) => item.quantity > 0);

const itemsOf = (o, { personal = false } = {}) => keptItems(o).map((item) => ({
  productId: item.product_id,
  name: item.product?.name || "Product",
  imagePath: item.product?.image_path || null,
  quantity: item.quantity,
  unitPrice: Number(item.unit_price) || 0,
  note: personal ? item.customer_note || "" : ""
}));

/** What the order list shows. */
const toSummary = (o, { personal = false } = {}) => {
  const status = statusOf(o);
  return {
    id: o.id,
    trackingId: o.tracking_id,
    createdAt: o.created_at,
    total: Number(o.total_amount) || 0,
    status,
    active: !FINISHED.has(status.key),
    items: itemsOf(o, { personal }),
    note: personal ? o.special_note || "" : ""
  };
};

/** Short-lived links to the parcel photos logistics took when sending it. */
const signProofs = async (o) => {
  const paths = [o.delivery_proof_url, ...(o.delivery_extra_proof_urls || [])].filter(Boolean);
  if (!o.delivered_at || paths.length === 0) return [];
  const { data, error } = await getSupabase().storage.from(PROOF_BUCKET).createSignedUrls(paths, PROOF_LINK_SECONDS);
  if (error) {
    console.error("Signing delivery proofs failed:", error.message);
    return [];
  }
  return data.filter((d) => d.signedUrl).map((d) => d.signedUrl);
};

// The battery department's notes (track_battery_department, battery/055):
// what they wrote when they started making a battery and when they handed it
// over. "stock_ok" steps are internal and left out.
const BATTERY_STEPS = {
  making: "Battery being made",
  delivered: "Battery made and handed over"
};

const batteryNotesOf = async (o) => {
  const { data, error } = await getSupabase()
    .from("track_battery_department")
    .select("id, status, action, date, item:order_items(product:products(name))")
    .eq("order_id", o.id)
    .in("status", Object.keys(BATTERY_STEPS))
    .order("date", { ascending: true });
  if (error) {
    console.error("Loading battery notes failed:", error.message);
    return [];
  }
  return data.map((row) => ({
    id: row.id,
    status: row.status,
    label: BATTERY_STEPS[row.status],
    product: row.item?.product?.name || "Battery",
    note: asString(row.action),
    at: row.date
  }));
};

/**
 * Full tracking view of one order. `personal` (the customer's own WO- order)
 * adds delivery details, the courier note and parcel photos.
 */
const toTracking = async (o, { personal }) => {
  const summary = toSummary(o, { personal });
  const dispatched = Boolean(o.warehouse_dispatched_at) && !["cancelled", "refunded"].includes(summary.status.key);
  return {
    ...summary,
    kind: o.order_type === "website" ? "website" : "customer",
    verified: isVerified(o),
    dispatched,
    steps: dispatched ? stepsOf(o, { personal }) : [],
    proofPhotos: personal && dispatched ? await signProofs(o) : [],
    batteryNotes: ["cancelled", "refunded"].includes(summary.status.key) ? [] : await batteryNotesOf(o),
    delivery: personal ? o.website_delivery || {} : {},
    // Products the customer can now review (website orders they received).
    canReview: personal && summary.status.key === "delivered"
  };
};

const myOrders = (req) => getSupabase()
  .from("orders")
  .select(ORDER_COLUMNS)
  .eq("order_type", "website")
  .eq("website_customer_id", req.customer.id);

// GET /api/website-orders/track/:trackingId
//   WO- : the signed-in customer's own order only
//   CS-, CO- : any customer care order, without personal details
//   anything else (dealer orders included): not found
router.get("/track/:trackingId", trackLimiter, optionalUser, async (req, res) => {
  try {
    const trackingId = asString(req.params.trackingId).toUpperCase();
    const notFound = () => res.status(404).json({ message: "No order with that number was found" });

    if (WEBSITE_TRACKING_ID.test(trackingId)) {
      if (!req.customer) {
        return res.status(401).json({ message: "Log in to track your website order" });
      }
      const { data, error } = await myOrders(req).eq("tracking_id", trackingId).maybeSingle();
      if (error) throw new Error(error.message);
      if (!data) return notFound();
      return res.json(await toTracking(data, { personal: true }));
    }

    if (CUSTOMER_TRACKING_ID.test(trackingId)) {
      const { data, error } = await getSupabase()
        .from("orders")
        .select(ORDER_COLUMNS)
        .eq("order_type", "customer")
        .eq("tracking_id", trackingId)
        .maybeSingle();
      if (error) throw new Error(error.message);
      if (!data) return notFound();
      return res.json(await toTracking(data, { personal: false }));
    }

    return notFound();
  } catch (error) {
    res.status(500).json({ message: "Failed to load this order", error: errorPayload(error) });
  }
});

router.use(protectUser);

// GET /api/website-orders  -> the signed-in customer's orders, newest first
router.get("/", async (req, res) => {
  try {
    const { data, error } = await myOrders(req).order("created_at", { ascending: false }).limit(100);
    if (error) throw new Error(error.message);
    res.json(data.map((o) => toSummary(o, { personal: true })));
  } catch (error) {
    res.status(500).json({ message: "Failed to load your orders", error: errorPayload(error) });
  }
});

// POST /api/website-orders  -> turns the cart into an order
router.post("/", placeOrderLimiter, async (req, res) => {
  try {
    const supabase = getSupabase();
    const note = asString(req.body?.note);
    if (note.length > MAX_ORDER_NOTE) {
      return res.status(400).json({ message: `Keep the order note under ${MAX_ORDER_NOTE} characters` });
    }
    const { data: order, error } = await supabase.rpc("website_place_order", {
      p_customer_id: req.customer.id,
      p_note: note || null
    });

    if (error) {
      // website_place_order raises P0001 with a message written for the customer
      // (empty cart, missing details, unavailable product).
      if (error.code === "P0001") return res.status(400).json({ message: error.message });
      throw new Error(error.message);
    }

    const { data: placed, error: readError } = await myOrders(req).eq("id", order.id).single();
    if (readError) throw new Error(readError.message);

    res.status(201).json(toSummary(placed, { personal: true }));
  } catch (error) {
    res.status(500).json({ message: "Failed to place your order", error: errorPayload(error) });
  }
});

// Exported for tests.
export { statusOf, stepsOf };

export default router;
