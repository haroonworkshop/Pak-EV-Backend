import express from "express";
import nodemailer from "nodemailer";
import axios from "axios";
import crypto from "crypto";
import bcrypt from "bcryptjs";
import multer from "multer";
import {
  findCustomerByEmail,
  createCustomer,
  updateCustomer,
  toPublicCustomer
} from "../services/customers.js";
import { getSupabase, AVATAR_BUCKET } from "../config/supabase.js";
import generateToken, { TOKEN_TYPES } from "../utils/generateToken.js";
import { protectUser } from "../middleware/authMiddleware.js";
import { rateLimit } from "../middleware/rateLimit.js";
import {
  isNonEmptyString,
  isValidEmail,
  normalizeEmail,
  isAcceptablePassword,
  isValidOtpFormat,
  safeCompare,
  generateNumericOtp,
  isPkMobile,
  asString,
  MIN_PASSWORD_LENGTH
} from "../utils/validate.js";

// Customer accounts live in Supabase (public.website_customers, see
// client/db/migrations/069). This server still issues its own JWTs.

const router = express.Router();

const OTP_TTL_MS = 10 * 60 * 1000; // codes are valid for 10 minutes
const MAX_OTP_ATTEMPTS = 5;
const BCRYPT_ROUNDS = 10;

const hashOtp = (otp) => crypto.createHash("sha256").update(String(otp)).digest("hex");
const hashPassword = (password) => bcrypt.hash(password, BCRYPT_ROUNDS);

// Compared against when the email is unknown, so "no such account" takes as
// long as "wrong password" and the timing does not reveal registered emails.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString("hex"), BCRYPT_ROUNDS);

/** Accounts created through Google never sign in with a password; make it unguessable. */
const randomPasswordHash = () => hashPassword(crypto.randomBytes(32).toString("hex"));

const newOtpFields = () => {
  const otp = generateNumericOtp();
  return {
    otp,
    fields: {
      otp_hash: hashOtp(otp),
      otp_expires_at: new Date(Date.now() + OTP_TTL_MS).toISOString(),
      otp_attempts: 0
    }
  };
};

const CLEARED_OTP = { otp_hash: null, otp_expires_at: null, otp_attempts: 0 };

/**
 * Validates a submitted OTP. A stored value of null (freshly created account,
 * already-consumed code) must never match, otherwise sending `"otp": null`
 * verifies or resets somebody else's account.
 */
const verifyOtp = async (customer, submittedOtp) => {
  const fail = (message = "Invalid or expired code") => ({ ok: false, message });

  if (!isValidOtpFormat(submittedOtp)) return fail();
  if (!isNonEmptyString(customer.otp_hash) || !customer.otp_expires_at) return fail();

  if (new Date(customer.otp_expires_at).getTime() < Date.now()) {
    await updateCustomer(customer.id, CLEARED_OTP);
    return fail();
  }
  if ((customer.otp_attempts || 0) >= MAX_OTP_ATTEMPTS) {
    await updateCustomer(customer.id, CLEARED_OTP);
    return fail("Too many attempts. Request a new code.");
  }
  if (!safeCompare(hashOtp(submittedOtp), customer.otp_hash)) {
    await updateCustomer(customer.id, { otp_attempts: (customer.otp_attempts || 0) + 1 });
    return fail();
  }
  return { ok: true };
};

// Fetch the Google profile AND confirm the access token was minted for *our*
// OAuth client. Without the audience check any site could take an access token
// issued to itself and use it to sign in as that user here.
const getGoogleUser = async (accessToken) => {
  const clientId = process.env.GOOGLE_CLIENT_ID;
  if (!clientId) {
    throw new Error("GOOGLE_CLIENT_ID is not configured");
  }

  const { data: tokenInfo } = await axios.get("https://oauth2.googleapis.com/tokeninfo", {
    params: { access_token: accessToken },
    timeout: 8000
  });

  if (tokenInfo.aud !== clientId) {
    throw new Error("Access token was not issued for this application");
  }

  const { data: profile } = await axios.get("https://www.googleapis.com/oauth2/v3/userinfo", {
    headers: { Authorization: `Bearer ${accessToken}` },
    timeout: 8000
  });

  if (!profile.email || profile.email_verified === false) {
    throw new Error("Google account has no verified email address");
  }

  return profile;
};

const sendEmailOTP = async (email, otp) => {
  const emailUser = process.env.EMAIL_USER;
  const emailPass = process.env.EMAIL_PASS;

  if (!emailUser || !emailPass) {
    console.error("❌ Email Error: Missing .env credentials (EMAIL_USER or EMAIL_PASS).");
    // Never print the code outside development: server logs are frequently
    // readable by more people than the mailbox owner.
    if (process.env.NODE_ENV !== "production") {
      console.log(`>>> ⚠️ FALLBACK (Console OTP): ${otp} <<<`);
    }
    return false;
  }

  const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: { user: emailUser, pass: emailPass }
  });

  const mailOptions = {
    from: emailUser,
    to: email,
    subject: "Pak EV - Verification Code",
    text: `Your verification code is: ${otp}. It expires in 10 minutes. Do not share this code with anyone.`
  };

  try {
    await transporter.sendMail(mailOptions);
    console.log(`✅ Email sent to ${email}`);
    return true;
  } catch (error) {
    console.error("❌ Email Send Failed:", error.message);
    if (error.code === "EAUTH") {
      console.error("   -> Hint: Check your Gmail App Password and ensure EMAIL_USER is correct.");
    }
    if (process.env.NODE_ENV !== "production") {
      console.log(`>>> ⚠️ FALLBACK (Console OTP): ${otp} <<<`);
    }
    return false;
  }
};

const errorPayload = (error) =>
  process.env.NODE_ENV === "production" ? "Internal Server Error" : error.message;

/** Session payload returned by every sign-in route. */
const sessionPayload = (customer) => ({
  ...toPublicCustomer(customer),
  token: generateToken(customer.id, TOKEN_TYPES.USER)
});

const markSignedIn = (customer, extra = {}) =>
  updateCustomer(customer.id, { last_login_at: new Date().toISOString(), ...extra });

// Brute force / mail bomb protection. Each endpoint is limited twice: a roomy
// per-IP budget (so a shared office/NAT address is not locked out by one user)
// and a tight per-account budget (so a single account cannot be hammered).
const TOO_MANY = "Too many attempts. Please try again in a few minutes.";
const byEmail = (req) => normalizeEmail(req.body?.email) || "unknown";

const authLimiter = [
  rateLimit({ name: "auth-login-ip", windowMs: 15 * 60 * 1000, max: 40, message: TOO_MANY }),
  rateLimit({ name: "auth-login-account", windowMs: 15 * 60 * 1000, max: 10, message: TOO_MANY, keyGenerator: byEmail })
];
const otpRequestLimiter = [
  rateLimit({ name: "auth-otp-request-ip", windowMs: 15 * 60 * 1000, max: 20, message: "Too many verification codes requested. Please try again later." }),
  rateLimit({ name: "auth-otp-request-account", windowMs: 15 * 60 * 1000, max: 5, message: "Too many verification codes requested. Please try again later.", keyGenerator: byEmail })
];
const otpVerifyLimiter = [
  rateLimit({ name: "auth-otp-verify-ip", windowMs: 15 * 60 * 1000, max: 40, message: TOO_MANY }),
  rateLimit({ name: "auth-otp-verify-account", windowMs: 15 * 60 * 1000, max: 10, message: TOO_MANY, keyGenerator: byEmail })
];
const profileLimiter = rateLimit({ name: "auth-profile", windowMs: 15 * 60 * 1000, max: 60, message: TOO_MANY });

// POST /api/auth/register
router.post("/register", otpRequestLimiter, async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!isNonEmptyString(name) || !isValidEmail(email) || typeof password !== "string") {
      return res.status(400).json({ message: "All fields are required" });
    }
    if (name.trim().length > 80) {
      return res.status(400).json({ message: "Name is too long" });
    }
    if (!isAcceptablePassword(password)) {
      return res.status(400).json({ message: `Password must be at least ${MIN_PASSWORD_LENGTH} characters` });
    }

    const normalizedEmail = normalizeEmail(email);
    const existing = await findCustomerByEmail(normalizedEmail);

    if (existing && existing.is_verified) {
      return res.status(400).json({ message: "User already exists" });
    }

    const { otp, fields: otpFields } = newOtpFields();
    const accountFields = {
      name: name.trim(),
      password_hash: await hashPassword(password),
      ...otpFields
    };

    if (existing) {
      await updateCustomer(existing.id, accountFields);
    } else {
      await createCustomer({ ...accountFields, email: normalizedEmail, auth_provider: "email", is_verified: false });
    }

    await sendEmailOTP(normalizedEmail, otp);
    res.status(201).json({ message: "OTP sent to your email" });
  } catch (error) {
    res.status(500).json({ message: "Registration failed", error: errorPayload(error) });
  }
});

// POST /api/auth/verify-otp
router.post("/verify-otp", otpVerifyLimiter, async (req, res) => {
  try {
    const { email, otp } = req.body;

    if (!isValidEmail(email) || !isValidOtpFormat(otp)) {
      return res.status(400).json({ message: "Invalid or expired code" });
    }

    const customer = await findCustomerByEmail(normalizeEmail(email));
    if (!customer) return res.status(400).json({ message: "Invalid or expired code" });

    const result = await verifyOtp(customer, otp);
    if (!result.ok) return res.status(400).json({ message: result.message });

    const verified = await markSignedIn(customer, { is_verified: true, ...CLEARED_OTP });
    res.json(sessionPayload(verified));
  } catch (error) {
    res.status(500).json({ message: "Verification failed", error: errorPayload(error) });
  }
});

// POST /api/auth/login
router.post("/login", authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!isValidEmail(email) || typeof password !== "string" || password.length === 0) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const customer = await findCustomerByEmail(normalizeEmail(email));
    // Same response for "no such user" and "wrong password" so the endpoint
    // cannot be used to enumerate registered accounts.
    const isMatch = await bcrypt.compare(password, customer?.password_hash || DUMMY_HASH);
    if (!customer || !isMatch) {
      return res.status(401).json({ message: "Invalid email or password" });
    }
    if (!customer.is_verified) return res.status(400).json({ message: "Account not verified" });

    res.json(sessionPayload(await markSignedIn(customer)));
  } catch (error) {
    res.status(500).json({ message: "Login failed", error: errorPayload(error) });
  }
});

// POST: Forgot Password
router.post("/forgot-password", otpRequestLimiter, async (req, res) => {
  try {
    const { email } = req.body;
    if (!isValidEmail(email)) {
      return res.status(400).json({ message: "A valid email address is required" });
    }

    const customer = await findCustomerByEmail(normalizeEmail(email));

    // Always answer the same way, so this endpoint does not disclose which
    // addresses are registered.
    if (customer) {
      const { otp, fields } = newOtpFields();
      await updateCustomer(customer.id, fields);
      await sendEmailOTP(customer.email, otp);
    }

    res.json({ message: "If that email is registered, a verification code has been sent." });
  } catch (error) {
    res.status(500).json({ message: "Failed to process request", error: errorPayload(error) });
  }
});

// POST: Reset Password
router.post("/reset-password", otpVerifyLimiter, async (req, res) => {
  try {
    const { email, otp, newPassword } = req.body;

    if (!isValidEmail(email) || !isValidOtpFormat(otp)) {
      return res.status(400).json({ message: "Invalid or expired code" });
    }
    if (!isAcceptablePassword(newPassword)) {
      return res.status(400).json({ message: `Password must be at least ${MIN_PASSWORD_LENGTH} characters` });
    }

    const customer = await findCustomerByEmail(normalizeEmail(email));
    if (!customer) return res.status(400).json({ message: "Invalid or expired code" });

    const result = await verifyOtp(customer, otp);
    if (!result.ok) return res.status(400).json({ message: result.message });

    await updateCustomer(customer.id, {
      password_hash: await hashPassword(newPassword),
      is_verified: true,
      ...CLEARED_OTP
    });

    res.json({ message: "Password reset successfully" });
  } catch (error) {
    res.status(500).json({ message: "Failed to reset password", error: errorPayload(error) });
  }
});

// POST: Google Login (signs up on first use)
router.post("/google", authLimiter, async (req, res) => {
  try {
    const { access_token } = req.body;
    if (!isNonEmptyString(access_token)) {
      return res.status(400).json({ message: "Access token is required" });
    }

    const { name, email, sub } = await getGoogleUser(access_token);
    const normalizedEmail = normalizeEmail(email);
    let customer = await findCustomerByEmail(normalizedEmail);

    if (!customer) {
      customer = await createCustomer({
        name: isNonEmptyString(name) ? name.trim().slice(0, 80) : "Google User",
        email: normalizedEmail,
        password_hash: await randomPasswordHash(),
        auth_provider: "google",
        google_sub: String(sub),
        is_verified: true
      });
    } else {
      const link = {};
      if (!customer.google_sub) link.google_sub = String(sub);
      if (!customer.is_verified) {
        // Somebody started an email sign-up with this address but never proved
        // they own it. Google just proved the real owner is here, so throw away
        // that unverified password; otherwise its author could sign in later.
        Object.assign(link, { is_verified: true, password_hash: await randomPasswordHash(), ...CLEARED_OTP });
      }
      customer = await markSignedIn(customer, link);
    }

    res.json(sessionPayload(customer));
  } catch (error) {
    console.error("Google Auth Error:", error.response?.data || error.message);
    res.status(401).json({ message: "Google auth failed" });
  }
});

// --- Signed-in customer's own profile ---------------------------------------

// GET /api/auth/me
router.get("/me", protectUser, (req, res) => {
  res.json(toPublicCustomer(req.customer));
});

// PUT /api/auth/me  { name?, phone?, address?, city? }
router.put("/me", protectUser, profileLimiter, async (req, res) => {
  try {
    const changes = {};
    const body = req.body || {};

    if (body.name !== undefined) {
      const name = asString(body.name);
      if (!name || name.length > 80) return res.status(400).json({ message: "Name must be 1 to 80 characters" });
      changes.name = name;
    }
    if (body.phone !== undefined) {
      const phone = asString(body.phone);
      if (!isPkMobile(phone)) {
        return res.status(400).json({ message: "Phone number must be exactly 11 digits and start with 03" });
      }
      changes.phone = phone;
    }
    if (body.address !== undefined) {
      const address = asString(body.address);
      if (address.length < 5 || address.length > 300) {
        return res.status(400).json({ message: "Address must be 5 to 300 characters" });
      }
      changes.address = address;
    }
    if (body.city !== undefined) {
      const city = asString(body.city);
      if (city.length < 2 || city.length > 60) return res.status(400).json({ message: "City must be 2 to 60 characters" });
      changes.city = city;
    }

    if (Object.keys(changes).length === 0) {
      return res.status(400).json({ message: "Nothing to update" });
    }

    const updated = await updateCustomer(req.customer.id, changes);
    res.json(toPublicCustomer(updated));
  } catch (error) {
    res.status(500).json({ message: "Failed to update profile", error: errorPayload(error) });
  }
});

// Profile pictures go straight to Supabase Storage, so keep them in memory.
const AVATAR_TYPES = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };
const avatarUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024, files: 1, fields: 5 },
  fileFilter: (req, file, cb) =>
    AVATAR_TYPES[file.mimetype] ? cb(null, true) : cb(new Error("Only images are allowed"))
});

// The declared MIME type comes from the browser; check the bytes agree.
const looksLikeImage = (buffer, mimetype) => {
  if (!buffer || buffer.length < 12) return false;
  if (mimetype === "image/jpeg") return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  if (mimetype === "image/png") return buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  if (mimetype === "image/webp") return buffer.toString("ascii", 0, 4) === "RIFF" && buffer.toString("ascii", 8, 12) === "WEBP";
  return false;
};

const removeAvatarObject = async (path) => {
  if (!path) return;
  const { error } = await getSupabase().storage.from(AVATAR_BUCKET).remove([path]);
  if (error) console.error("Failed to remove old avatar:", error.message);
};

// POST /api/auth/me/avatar  (multipart, field "avatar")
router.post("/me/avatar", protectUser, profileLimiter, avatarUpload.single("avatar"), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ message: "Choose an image to upload" });
    if (!looksLikeImage(req.file.buffer, req.file.mimetype)) {
      return res.status(400).json({ message: "Only images are allowed" });
    }

    const customer = req.customer;
    const path = `${customer.id}/${Date.now()}-${crypto.randomBytes(6).toString("hex")}.${AVATAR_TYPES[req.file.mimetype]}`;

    const { error } = await getSupabase().storage.from(AVATAR_BUCKET).upload(path, req.file.buffer, {
      contentType: req.file.mimetype,
      cacheControl: "31536000",
      upsert: false
    });
    if (error) throw new Error(`Avatar upload failed: ${error.message}`);

    const updated = await updateCustomer(customer.id, { avatar_path: path });
    await removeAvatarObject(customer.avatar_path);
    res.json(toPublicCustomer(updated));
  } catch (error) {
    res.status(500).json({ message: "Failed to upload profile picture", error: errorPayload(error) });
  }
});

// DELETE /api/auth/me/avatar
router.delete("/me/avatar", protectUser, profileLimiter, async (req, res) => {
  try {
    const updated = await updateCustomer(req.customer.id, { avatar_path: null });
    await removeAvatarObject(req.customer.avatar_path);
    res.json(toPublicCustomer(updated));
  } catch (error) {
    res.status(500).json({ message: "Failed to remove profile picture", error: errorPayload(error) });
  }
});

export default router;
