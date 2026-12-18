import { getSupabase, publicStorageUrl, AVATAR_BUCKET } from "../config/supabase.js";

// Data access for public.website_customers (client/db/migrations/069, 070).

const TABLE = "website_customers";

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const isUuid = (value) => typeof value === "string" && UUID_REGEX.test(value);

const unwrap = ({ data, error }) => {
  if (error) throw new Error(`Supabase ${TABLE}: ${error.message}`);
  return data;
};

const findOneBy = async (column, value) =>
  unwrap(await getSupabase().from(TABLE).select("*").eq(column, value).maybeSingle());

export const findCustomerByEmail = (email) => findOneBy("email", email);

export const findCustomerById = async (id) => (isUuid(id) ? findOneBy("id", id) : null);

export const createCustomer = async (fields) =>
  unwrap(await getSupabase().from(TABLE).insert(fields).select("*").single());

export const updateCustomer = async (id, fields) =>
  unwrap(await getSupabase().from(TABLE).update(fields).eq("id", id).select("*").single());

/** What the website is allowed to see about the signed-in customer. */
export const toPublicCustomer = (customer) => ({
  id: customer.id,
  name: customer.name,
  email: customer.email,
  phone: customer.phone || "",
  address: customer.address || "",
  city: customer.city || "",
  avatarUrl: publicStorageUrl(AVATAR_BUCKET, customer.avatar_path),
  authProvider: customer.auth_provider,
  profileComplete: Boolean(customer.profile_complete)
});
