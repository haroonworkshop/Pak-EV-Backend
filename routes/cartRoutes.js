import express from "express";
import { getSupabase } from "../config/supabase.js";
import { protectUser } from "../middleware/authMiddleware.js";
import { isUuid } from "../services/customers.js";
import { toFiniteNumber, asString } from "../utils/validate.js";

// The signed-in customer's cart, stored in Supabase (website_cart_items,
// client/db/migrations/069). Every route answers with the whole cart.

const router = express.Router();

const MAX_QUANTITY = 9999; // sanity cap only; stock is not limited on the website
const MAX_LINES = 50;

const PRODUCT_COLUMNS = "id, name, category, online_price, extra_price, image_path, extra_image_paths, is_available_on_website";
const MAX_NOTE = 300;

const errorPayload = (error) =>
  process.env.NODE_ENV === "production" ? "Internal Server Error" : error.message;

const cartTable = () => getSupabase().from("website_cart_items");

const check = ({ data, error }) => {
  if (error) throw new Error(error.message);
  return data;
};

const readCart = async (customerId) => {
  const select = (columns) => cartTable()
    .select(`${columns}, product:products(${PRODUCT_COLUMNS})`)
    .eq("customer_id", customerId)
    .order("created_at", { ascending: true });
  let result = await select("product_id, quantity, note, created_at");
  // 42703: the note column (client/072) is not there yet; show the cart without notes.
  if (result.error?.code === "42703") result = await select("product_id, quantity, created_at");
  const rows = check(result);
  // A product deleted from the catalogue cascades away; one hidden from the
  // website stays, flagged, so the customer sees why it cannot be ordered.
  return rows
    .filter((row) => row.product)
    .map((row) => ({ productId: row.product_id, quantity: row.quantity, note: row.note || "", product: row.product }));
};

const sendCart = async (req, res) => res.json({ items: await readCart(req.customer.id) });

const parseQuantity = (value) => {
  const quantity = toFiniteNumber(value);
  return Number.isInteger(quantity) && quantity >= 1 && quantity <= MAX_QUANTITY ? quantity : null;
};

/** The product must exist and be on the website to be added. */
const findOrderableProduct = async (productId) => {
  if (!isUuid(productId)) return null;
  return check(await getSupabase().from("products")
    .select("id, is_available_on_website")
    .eq("id", productId)
    .eq("is_available_on_website", true)
    .maybeSingle());
};

router.use(protectUser);

// GET /api/cart
router.get("/", async (req, res) => {
  try {
    await sendCart(req, res);
  } catch (error) {
    res.status(500).json({ message: "Failed to load cart", error: errorPayload(error) });
  }
});

// POST /api/cart/items  { productId, quantity = 1 }  -> adds to what is there
router.post("/items", async (req, res) => {
  try {
    const { productId } = req.body || {};
    const quantity = req.body?.quantity === undefined ? 1 : parseQuantity(req.body.quantity);
    if (!quantity) return res.status(400).json({ message: `Quantity must be 1 to ${MAX_QUANTITY}` });

    if (!(await findOrderableProduct(productId))) {
      return res.status(404).json({ message: "This product is not available" });
    }

    const customerId = req.customer.id;
    const existing = check(await cartTable().select("quantity").eq("customer_id", customerId).eq("product_id", productId).maybeSingle());

    if (existing) {
      check(await cartTable()
        .update({ quantity: Math.min(existing.quantity + quantity, MAX_QUANTITY) })
        .eq("customer_id", customerId).eq("product_id", productId));
    } else {
      const { count } = await cartTable().select("id", { count: "exact", head: true }).eq("customer_id", customerId);
      if ((count || 0) >= MAX_LINES) {
        return res.status(400).json({ message: `Your cart can hold up to ${MAX_LINES} different products` });
      }
      check(await cartTable().insert({ customer_id: customerId, product_id: productId, quantity }));
    }

    await sendCart(req, res);
  } catch (error) {
    res.status(500).json({ message: "Failed to add to cart", error: errorPayload(error) });
  }
});

// PUT /api/cart/items/:productId  { quantity?, note? }  -> sets either or both
router.put("/items/:productId", async (req, res) => {
  try {
    const { productId } = req.params;
    if (!isUuid(productId)) return res.status(400).json({ message: "Invalid product" });

    const changes = {};
    if (req.body?.quantity !== undefined) {
      const quantity = parseQuantity(req.body.quantity);
      if (!quantity) return res.status(400).json({ message: `Quantity must be 1 to ${MAX_QUANTITY}` });
      changes.quantity = quantity;
    }
    if (req.body?.note !== undefined) {
      const note = asString(req.body.note);
      if (note.length > MAX_NOTE) return res.status(400).json({ message: `Keep the note under ${MAX_NOTE} characters` });
      changes.note = note || null;
    }
    if (Object.keys(changes).length === 0) return res.status(400).json({ message: "Nothing to update" });

    check(await cartTable().update(changes).eq("customer_id", req.customer.id).eq("product_id", productId));
    await sendCart(req, res);
  } catch (error) {
    res.status(500).json({ message: "Failed to update cart", error: errorPayload(error) });
  }
});

// DELETE /api/cart/items/:productId
router.delete("/items/:productId", async (req, res) => {
  try {
    const { productId } = req.params;
    if (!isUuid(productId)) return res.status(400).json({ message: "Invalid product" });

    check(await cartTable().delete().eq("customer_id", req.customer.id).eq("product_id", productId));
    await sendCart(req, res);
  } catch (error) {
    res.status(500).json({ message: "Failed to update cart", error: errorPayload(error) });
  }
});

// DELETE /api/cart
router.delete("/", async (req, res) => {
  try {
    check(await cartTable().delete().eq("customer_id", req.customer.id));
    res.json({ items: [] });
  } catch (error) {
    res.status(500).json({ message: "Failed to clear cart", error: errorPayload(error) });
  }
});

export default router;
