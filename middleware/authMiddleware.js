import jwt from "jsonwebtoken";
import { findCustomerById } from "../services/customers.js";
import { getJwtSecret, TOKEN_TYPES } from "../utils/generateToken.js";

const extractToken = (req) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) return null;
  const token = header.slice(7).trim();
  return token.length > 0 ? token : null;
};

const verifyToken = (token) => {
  try {
    return jwt.verify(token, getJwtSecret(), { algorithms: ["HS256"] });
  } catch {
    return null;
  }
};

/** Only customer tokens with a customer id; anything else (old admin tokens included) is refused. */
const isCustomerToken = (decoded) =>
  Boolean(decoded && decoded.id && decoded.type === TOKEN_TYPES.USER);

/** Customers live in Supabase (website_customers); tokens carry their uuid. */
const loadCustomer = async (req, id) => {
  const customer = await findCustomerById(id);
  if (!customer || !customer.is_verified) return false;
  req.customer = customer;
  return true;
};

export const protectUser = async (req, res, next) => {
  const token = extractToken(req);
  if (!token) return res.status(401).json({ message: "Not authorized, no token" });

  const decoded = verifyToken(token);
  if (!isCustomerToken(decoded)) {
    return res.status(401).json({ message: "Not authorized, token failed" });
  }

  try {
    if (!(await loadCustomer(req, decoded.id))) {
      return res.status(401).json({ message: "Not authorized, user not found" });
    }
    return next();
  } catch (error) {
    console.error("Customer lookup failed:", error.message);
    return res.status(503).json({ message: "Accounts are temporarily unavailable" });
  }
};

/**
 * Signs the customer in when a valid customer token is sent, and otherwise
 * carries on anonymously (req.customer stays undefined). For pages that work
 * for everyone but show more to the signed-in customer.
 */
export const optionalUser = async (req, res, next) => {
  const token = extractToken(req);
  const decoded = token ? verifyToken(token) : null;
  if (!isCustomerToken(decoded)) return next();

  try {
    await loadCustomer(req, decoded.id);
  } catch (error) {
    console.error("Customer lookup failed:", error.message);
  }
  return next();
};
