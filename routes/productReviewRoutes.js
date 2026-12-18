import express from "express";
import { getSupabase } from "../config/supabase.js";
import { protectUser } from "../middleware/authMiddleware.js";
import { rateLimit } from "../middleware/rateLimit.js";
import { isUuid } from "../services/customers.js";
import { asString, toFiniteNumber } from "../utils/validate.js";

// Product reviews on the website (client/db/migrations/071). Anyone can read
// them; a signed-in customer can write one for a product they have received.

const router = express.Router();

const MAX_COMMENT = 1000;
const MAX_SHOWN = 100;

const errorPayload = (error) =>
  process.env.NODE_ENV === "production" ? "Internal Server Error" : error.message;

const reviewsTable = () => getSupabase().from("website_product_reviews");

const check = ({ data, error }) => {
  if (error) throw new Error(error.message);
  return data;
};

/** "Ayesha Khan" -> "Ayesha K." - never the full name or anything else about them. */
const displayName = (name) => {
  const parts = asString(name).split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "Customer";
  return parts.length > 1 ? `${parts[0]} ${parts[parts.length - 1][0].toUpperCase()}.` : parts[0];
};

const toPublicReview = (row) => ({
  id: row.id,
  rating: row.rating,
  comment: row.comment,
  name: displayName(row.customer?.name),
  createdAt: row.created_at,
  edited: row.updated_at && row.created_at && new Date(row.updated_at) - new Date(row.created_at) > 60 * 1000
});

const toOwnReview = (row) => (row ? { rating: row.rating, comment: row.comment, updatedAt: row.updated_at } : null);

const saveLimiter = rateLimit({
  name: "review-save",
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: "Too many review updates. Please try again in a few minutes."
});

const validProduct = (req, res, next) =>
  (isUuid(req.params.productId) ? next() : res.status(404).json({ message: "Product not found" }));

// GET /api/product-reviews/:productId  -> { average, count, reviews }
router.get("/:productId", validProduct, async (req, res) => {
  try {
    const rows = check(await reviewsTable()
      .select("id, rating, comment, created_at, updated_at, customer:website_customers(name)")
      .eq("product_id", req.params.productId)
      .eq("is_hidden", false)
      .order("created_at", { ascending: false }));

    const count = rows.length;
    const average = count ? Math.round((rows.reduce((sum, r) => sum + r.rating, 0) / count) * 10) / 10 : 0;
    res.json({ average, count, reviews: rows.slice(0, MAX_SHOWN).map(toPublicReview) });
  } catch (error) {
    res.status(500).json({ message: "Failed to load reviews", error: errorPayload(error) });
  }
});

// GET /api/product-reviews/:productId/mine  -> { canReview, review }
router.get("/:productId/mine", validProduct, protectUser, async (req, res) => {
  try {
    const supabase = getSupabase();
    const [order, review] = await Promise.all([
      supabase.rpc("website_reviewable_order", { p_customer_id: req.customer.id, p_product_id: req.params.productId }),
      reviewsTable().select("rating, comment, updated_at")
        .eq("customer_id", req.customer.id).eq("product_id", req.params.productId).maybeSingle()
    ]);
    res.json({ canReview: Boolean(check(order)), review: toOwnReview(check(review)) });
  } catch (error) {
    res.status(500).json({ message: "Failed to load your review", error: errorPayload(error) });
  }
});

// PUT /api/product-reviews/:productId/mine  { rating, comment }
router.put("/:productId/mine", validProduct, protectUser, saveLimiter, async (req, res) => {
  try {
    const rating = toFiniteNumber(req.body?.rating);
    const comment = asString(req.body?.comment);
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({ message: "Choose a rating from 1 to 5 stars." });
    }
    if (comment.length > MAX_COMMENT) {
      return res.status(400).json({ message: `Keep your review under ${MAX_COMMENT} characters.` });
    }

    const { data, error } = await getSupabase().rpc("website_save_review", {
      p_customer_id: req.customer.id,
      p_product_id: req.params.productId,
      p_rating: rating,
      p_comment: comment
    });
    if (error) {
      // P0001: not received yet / bad rating, with a message for the customer.
      if (error.code === "P0001") return res.status(403).json({ message: error.message });
      throw new Error(error.message);
    }
    res.json({ canReview: true, review: toOwnReview(data) });
  } catch (error) {
    res.status(500).json({ message: "Failed to save your review", error: errorPayload(error) });
  }
});

export default router;
