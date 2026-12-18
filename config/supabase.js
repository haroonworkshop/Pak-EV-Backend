import { createClient } from "@supabase/supabase-js";

// Same Supabase project as the website frontend and the Mega Project apps.
// The backend uses the SERVICE ROLE key: website_customers and
// website_cart_items are closed to anon/authenticated by RLS, so only this
// server can read password hashes and carts. Never ship this key to a browser.
let client = null;

export const getSupabaseConfigError = () => {
  if (!process.env.SUPABASE_URL) return "SUPABASE_URL is not set.";
  if (!process.env.SUPABASE_SERVICE_ROLE_KEY) return "SUPABASE_SERVICE_ROLE_KEY is not set.";
  return null;
};

export const getSupabase = () => {
  if (!client) {
    const error = getSupabaseConfigError();
    if (error) throw new Error(error);
    client = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false }
    });
  }
  return client;
};

export const AVATAR_BUCKET = "website-customer-avatars";

export const publicStorageUrl = (bucket, path) =>
  path ? `${process.env.SUPABASE_URL}/storage/v1/object/public/${bucket}/${path}` : null;
