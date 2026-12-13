const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const { MongoClient } = require('mongodb');
const functions = require('firebase-functions');
const { onSchedule } = require('firebase-functions/v2/scheduler');

const app = express();

// ─── PROXY TRUST ─────────────────────────────────────────────
// Every request reaches this app through at least one reverse proxy
// (Cloudflare / Vercel / Firebase's load balancer / nginx). Without
// `trust proxy`, Express reports the *proxy's* address as req.ip, so every
// visitor in the entire system looks like one single client and every
// per-IP rate limit silently collapses into one global bucket that locks
// everybody out at once.
//
// TRUST_PROXY_HOPS must equal the number of proxies that really sit in
// front of this app:
//   1 → Firebase Cloud Functions as-is
//   1 → Cloudflare in front of the origin, origin not directly reachable
//   2 → Cloudflare → Vercel/nginx → this app (an extra edge in front)
//   3 → Cloudflare → Vercel → nginx → this app
// Set it too LOW and per-IP buckets merge together again (the original bug);
// set it too HIGH and a client can spoof its own address. Express resolves
// req.ip as the right-most address that is NOT covered by a trusted hop, so
// with the correct count a client-supplied X-Forwarded-For prefix is ignored.
// Override per deployment with e.g. TRUST_PROXY_HOPS=2.
const TRUST_PROXY_HOPS = (() => {
  const raw = parseInt(process.env.TRUST_PROXY_HOPS, 10);
  return Number.isInteger(raw) && raw >= 0 && raw <= 10 ? raw : 1;
})();
app.set('trust proxy', TRUST_PROXY_HOPS);

// Don't advertise the framework in every response (fingerprinting).
app.disable('x-powered-by');

// ─── SECURITY HEADERS ────────────────────────────────────────
// Applied to every response this service produces.
//
// HSTS intentionally does not include `preload`: submitting to the browser
// preload list is effectively a one-way door (removal takes months and a
// subdomain that must ever speak plain HTTP would become unreachable), and
// this service is HTTPS-only anyway once it is on the deployed domain.
app.use((req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  next();
});

// ─── CORS CONFIGURATION ──────────────────────────────────────
// This API now answers only browsers on an allow-list we control, plus any
// request that is already same-origin (the one-file frontend uses a relative
// API_BASE, so its calls are same-origin by construction and must never be
// blocked by a missing allow-list entry).
//
// Requests with no Origin header at all (curl, server-to-server, the
// scheduled cleanup job) are allowed through: CORS only exists to constrain
// browsers, and a non-browser client still has to present a valid Bearer
// token to reach any data.
//
// Add or reorder origins with the CORS_ALLOWED_ORIGINS env var (comma
// separated) instead of editing this file, e.g.:
//   CORS_ALLOWED_ORIGINS="https://zetlify.com,https://staging.zetlify.com"
const ALLOWED_ORIGINS = (process.env.CORS_ALLOWED_ORIGINS
  ? String(process.env.CORS_ALLOWED_ORIGINS).split(',')
  : [
      'https://zetlify.com',
      'https://www.zetlify.com',
      'https://zetlify.web.app',
      'https://zetlify.firebaseapp.com',
      'https://zetlify-app.web.app',
      'https://zetlify-app.firebaseapp.com',
    ]
).map(origin => origin.trim().replace(/\/$/, '')).filter(Boolean);

// Localhost variants keep the emulator / local dev server working. They can
// only be reached by a browser already running on the developer's machine.
const isLocalhostOrigin = (origin) => /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i.test(origin || '');

// Same-origin check: compare the Origin's host to the Host this request was
// actually addressed to. This is what keeps the single-file frontend working
// no matter which domain/proxy/hostname is in front of the app today.
const isSameOriginRequest = (req, origin) => {
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const requestHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase();
    return !!requestHost && originHost === requestHost;
  } catch (e) {
    return false;
  }
};

// Options are resolved per-request (the delegate form takes `req`, which the
// plain `origin: fn(origin, cb)` form cannot see — we need the request's own
// Host header to recognise same-origin calls).
app.use(cors((req, callback) => {
  const origin = req.headers.origin;
  const options = {
    origin: false,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'Cache-Control', 'If-None-Match'],
    // Auth is a Bearer token in the Authorization header — never a cookie — so
    // credentials:true would only force an origin echo-back and imply cookie
    // semantics that do not exist here. Keep it false.
    credentials: false,
    maxAge: 600,
  };
  if (!origin) return callback(null, { ...options, origin: true });                    // non-browser client
  if (isSameOriginRequest(req, origin)) return callback(null, { ...options, origin: true }); // same-site frontend
  if (ALLOWED_ORIGINS.includes(origin.replace(/\/$/, ''))) return callback(null, { ...options, origin: true });
  if (isLocalhostOrigin(origin)) return callback(null, { ...options, origin: true });  // local dev
  // Unknown origin: answer without any Access-Control-* headers, so the
  // browser refuses to hand the response to that page. The request itself is
  // still processed (CORS is not an authentication mechanism).
  return callback(null, { ...options, origin: false });
}));

// ─── BODY SIZE LIMITS ────────────────────────────────────────
// 1 MB is far more than any real request needs here. The largest legitimate
// payload is a promo image data-URL, which the admin panel already keeps
// under ~800 KB. 50 MB was a free memory-exhaustion lever for an attacker.
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ limit: '1mb', extended: false }));

// ─── GLOBAL API THROTTLE ─────────────────────────────────────
// A broad top-level limit: no single client gets more than 300 API requests
// per minute. That is far above any real user's needs (the dashboard polls a
// couple of endpoints every 10s), but it stops a scripted hammer of any
// endpoint that has no specific limit of its own — e.g. GET
// /api/subscriptions or /api/deals. Scoped to /api so static assets and the
// SPA shell are never throttled.
app.use('/api', rateLimit({ id: 'global', limit: 300, windowMs: 60 * 1000 }));

// Per-instance sliding-window limits. Cloud Functions may cold-start or
// scale out, so strict cross-instance guarantees require Redis/Firestore.
const rateLimitBuckets = new Map();
function clientIp(req) {
  // `trust proxy` is configured above, so req.ip is already the real visitor
  // address as resolved by Express (the right-most address not covered by a
  // trusted proxy hop). The X-Forwarded-For fallback exists only for
  // environments where Express's own resolution comes up empty.
  if (req.ip) return req.ip;
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.length) return xff.split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}
function rateLimit({ id, limit, windowMs, key }) {
  return (req, res, next) => {
    const now = Date.now();
    const keys = (typeof key === 'function' ? key(req) : [`ip:${clientIp(req)}`])
      .filter(Boolean).map(bucketKey => `${id}:${bucketKey}`);
    const buckets = keys.map(bucketKey => {
      const recent = (rateLimitBuckets.get(bucketKey) || []).filter(time => now - time < windowMs);
      return { bucketKey, recent };
    });
    const blocked = buckets.find(bucket => bucket.recent.length >= limit);
    if (blocked) {
      const retryAfter = Math.max(1, Math.ceil((blocked.recent[0] + windowMs - now) / 1000));
      res.set('Retry-After', String(retryAfter));
      return res.status(429).json({ error: 'Too many requests — please wait and try again.' });
    }
    for (const bucket of buckets) {
      bucket.recent.push(now);
      rateLimitBuckets.set(bucket.bucketKey, bucket.recent);
    }
    sweepRateLimitBuckets(now, windowMs);
    next();
  };
}
// Bounded cleanup. Expired keys are dropped on every call once the map
// crosses a soft ceiling; if that alone is not enough (e.g. an attacker
// generating unique keys faster than they expire), the whole map is cleared.
// Clearing only forgets rate-limit history for at most one window, which is a
// safe failure mode — unbounded growth is a memory-exhaustion vector.
const RATE_LIMIT_SOFT_MAX = 5000;
const RATE_LIMIT_HARD_MAX = 20000;
function sweepRateLimitBuckets(now, windowMs) {
  if (rateLimitBuckets.size <= RATE_LIMIT_SOFT_MAX) return;
  for (const [bucketKey, timestamps] of rateLimitBuckets) {
    if (!timestamps.some(time => now - time < windowMs)) rateLimitBuckets.delete(bucketKey);
  }
  if (rateLimitBuckets.size > RATE_LIMIT_HARD_MAX) rateLimitBuckets.clear();
}
const ipAndIdentifier = (identifier) => req => {
  const value = String(identifier(req) || 'unknown').trim().toLowerCase();
  const ip = clientIp(req);
  return [`ip:${ip}`, `ip-identifier:${ip}:${value}`];
};
const ipIdentifierOnly = (identifier) => req => {
  const value = String(identifier(req) || 'unknown').trim().toLowerCase();
  return [`ip-identifier:${clientIp(req)}:${value}`];
};
const adminAuthBackoffs = new Map();
function adminBackoffGuard(req, res, next) {
  const state = adminAuthBackoffs.get(`${clientIp(req)}:admin`);
  if (state && state.lockedUntil > Date.now()) {
    const retryAfter = Math.ceil((state.lockedUntil - Date.now()) / 1000);
    res.set('Retry-After', String(retryAfter));
    return res.status(429).json({ error: 'Too many requests — please wait and try again.' });
  }
  next();
}
function recordAdminAuthResult(req, succeeded) {
  const key = `${clientIp(req)}:admin`;
  if (succeeded) {
    adminAuthBackoffs.delete(key);
    return;
  }
  const state = adminAuthBackoffs.get(key) || { failures: 0, lockouts: 0, lockedUntil: 0 };
  state.failures += 1;
  if (state.failures >= 5) {
    state.failures = 0;
    state.lockouts += 1;
    const delay = Math.min(15 * 60 * 1000 * (2 ** (state.lockouts - 1)), 24 * 60 * 60 * 1000);
    state.lockedUntil = Date.now() + delay;
  }
  adminAuthBackoffs.set(key, state);
}

// ─── STRICT CACHE CONTROL ──────────────────────────────────────
app.use((req, res, next) => {
  res.header('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.header('Pragma', 'no-cache');
  res.header('Expires', '0');
  // NOTE: `res.header('Access-Control-Allow-Origin', '*')` used to be set
  // here as well. It is removed on purpose: it applied to every response
  // including 401s, contradicted the origin allow-list configured above, and
  // let any website on the internet read this API's JSON via a visitor's
  // browser. CORS is decided in exactly one place now.
  next();
});

// ─── LAZY DB CONNECTION (Cloud Functions) ──────────────────────
// A traditional server connects once at boot before app.listen(). A Cloud
// Function has no equivalent boot step — each cold start needs its own
// connection, and a warm instance should reuse the one it already made.
// This caches the connect+seed promise so every request during a cold
// start awaits the SAME in-flight attempt instead of racing to open
// several connections at once. connectDB/seedData/cleanupExpiredCustomers
// are declared further down as function declarations, which are hoisted,
// so they're safely callable from here.
//
// IMPORTANT: cleanupExpiredCustomers() deliberately does NOT run here.
// The admin portal's "screen blinks until you regenerate the PIN"
// reminder only works if an expired customer stays in the database for a
// while after expiring — see screenNeedsReset() in index.html. Running
// cleanup on every cold start (as this used to) deletes that customer
// almost immediately, so the blink never has a chance to show. Cleanup
// instead runs on a real hourly clock via the scheduled function near the
// bottom of this file, independent of request traffic.
let readyPromise = null;
function ensureReady() {
  if (!readyPromise) {
    readyPromise = connectDB()
      .then(() => seedData())
      .then(() => purgeLegacyDefaultCredentials())
      .catch(err => {
        readyPromise = null; // let the next request retry instead of staying broken forever
        throw err;
      });
  }
  return readyPromise;
}
app.use(async (req, res, next) => {
  try {
    await ensureReady();
    next();
  } catch (err) {
    console.error('❌ Failed to connect to MongoDB:', err);
    res.status(500).json({ error: 'Database connection failed' });
  }
});

// ─── MongoDB connection ──────────────────────────────────────
// functions.config() was removed in firebase-functions v7 — the connection
// string is read from an environment variable instead, loaded from
// functions/.env at deploy time and by the emulator.
const MONGODB_URI = process.env.MONGODB_URI;
const DB_NAME = 'subscription_hub';

let db;
let subscriptionsCollection;
let otpsCollection;
let usersCollection;
let usernameChangeRequestsCollection;
let dealsCollection;
let promotionsCollection;
let waitingCollection;
let customGrantsCollection;
let faqsCollection;
let processedPurchasesCollection;
let creditHistoryCollection;
let adminSettingsCollection;
let noticesCollection;
let socialServicesCollection;
let socialOrdersCollection;
let cartCollection;
let subscriptionCartCollection;
let managersCollection;
let reviewsCollection;
let resetTokensCollection;

// ─── SUBSCRIPTION COSTS (Monthly) ──────────────────────────
const SUBSCRIPTION_COSTS = {
  netflix: 1250,
  amazon: 250,
  youtube: 150,
  spotify: 0,
  chatgpt: 1000,
  canva: 250,
  capcut: 200,
  hbomax: 300,
  crunchyroll: 200,
  chaupal: 150,
  custom: 0
};

async function connectDB() {
  const client = new MongoClient(MONGODB_URI, {
    serverSelectionTimeoutMS: 5000,
  });
  await client.connect();
  db = client.db(DB_NAME);
  subscriptionsCollection = db.collection('subscriptions');
  otpsCollection = db.collection('otps');
  usersCollection = db.collection('users');
  usernameChangeRequestsCollection = db.collection('usernameChangeRequests');
  dealsCollection = db.collection('deals');
  promotionsCollection = db.collection('promotions');
  waitingCollection = db.collection('waitingCustomers');
  customGrantsCollection = db.collection('customGrants');
  faqsCollection = db.collection('faqs');
  processedPurchasesCollection = db.collection('processedPurchases');
  creditHistoryCollection = db.collection('creditHistory');
  adminSettingsCollection = db.collection('adminSettings');
  noticesCollection = db.collection('notices');
  socialServicesCollection = db.collection('socialServices');
  socialOrdersCollection = db.collection('socialOrders');
  cartCollection = db.collection('cart');
  subscriptionCartCollection = db.collection('subscriptionCart');
  // Each cart is scoped by username; this index keeps the per-user
  // lookups instant regardless of how large the collection grows.
  try {
    await subscriptionCartCollection.createIndex({ username: 1, createdAt: 1 });
  } catch (e) { console.error('⚠️ subscriptionCart index failed:', e.message); }
  managersCollection = db.collection('managers');
  reviewsCollection = db.collection('reviews');
  resetTokensCollection = db.collection('resetTokens');
  // TTL index: MongoDB deletes each document shortly after its expiresAt
  // passes, so consumed or abandoned reset tokens never accumulate.
  try {
    await resetTokensCollection.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  } catch (e) { console.error('⚠️ resetTokens TTL index failed:', e.message); }

  await ensureAuthSecret(); // load or create the server-only token-signing secret
  await ensureCredKey(); // load or create the server-only customer-password encryption key
  // One review per customer — resubmitting updates their existing review
  // instead of creating a duplicate.
  // Reviews used to be limited to one per customer (enforced by a unique
  // index on username) — that's no longer the rule, so drop the old
  // index if it's still there from before, and use a plain (non-unique)
  // one just to keep username lookups fast.
  try { await reviewsCollection.dropIndex('username_1'); } catch (e) { /* fine if it never existed */ }
  try { await reviewsCollection.createIndex({ username: 1 }); } catch (e) { console.error('⚠️ reviews index failed:', e.message); }
  // Reviews are always fetched sorted newest-first — index it so that
  // sort doesn't have to be done in memory as the list grows.
  try { await reviewsCollection.createIndex({ createdAt: -1 }); } catch (e) { console.error('⚠️ reviews createdAt index failed:', e.message); }
  // Login/signup were checking username and WhatsApp number with a full
  // collection scan (Mongo reading every single user document one by one)
  // since neither field had an index — fine with a few users, but it gets
  // slower with every signup. These make those lookups near-instant no
  // matter how large the user list grows. Same idea for subscriptions,
  // which are looked up by `id` on almost every admin action.
  try { await usersCollection.createIndex({ username: 1 }, { unique: true }); } catch (e) { console.error('⚠️ users username index failed:', e.message); }
  try { await usersCollection.createIndex({ whatsapp: 1 }); } catch (e) { console.error('⚠️ users whatsapp index failed:', e.message); }
  try { await usernameChangeRequestsCollection.createIndex({ status: 1, requestedAt: -1 }); } catch (e) { console.error('⚠️ username-change requests index failed:', e.message); }
  try { await subscriptionsCollection.createIndex({ id: 1 }, { unique: true }); } catch (e) { console.error('⚠️ subscriptions id index failed:', e.message); }
  try { await managersCollection.createIndex({ username: 1 }); } catch (e) { console.error('⚠️ managers username index failed:', e.message); }
  console.log('✅ Connected to MongoDB');
}

// ─── Idempotency guard ──────────────────────────────────────
// Prevents the exact same purchase step (e.g. "deduct credits for purchase
// X" or "save allocation for purchase X, account Y, screen Z") from ever
// being applied twice, no matter what causes a duplicate request to reach
// the server — a double-click that slipped past the frontend guard, a
// stale cached page re-submitting, a flaky network retry, two open tabs,
// etc. It works by trying to insert a document whose _id IS the dedup key;
// MongoDB's built-in _id uniqueness makes the "has this already happened?"
// check and the "claim it" step a single atomic operation — there's no
// window for two concurrent requests to both think they're first.
async function claimIdempotencyKey(key) {
  if (!key) return true; // no key supplied (older client) — behave as before, always allow
  try {
    await processedPurchasesCollection.insertOne({ _id: key, createdAt: new Date() });
    return true; // first time we've seen this key — go ahead
  } catch (err) {
    if (err.code === 11000) return false; // already claimed — this is a duplicate, skip the side effect
    throw err;
  }
}

// ─── Admin settings (password + recovery number) ────────────
// Stored server-side (a single shared document) instead of only in each
// browser's localStorage, so changing the admin password from one device
// takes effect for every device, not just the one that made the change.
const ADMIN_SETTINGS_ID = 'main';

// Remove sensitive fields before sending a user document to the browser.
// The password must never leave the server in a response — the client has
// no legitimate reason to ever see it, and anything sent to the browser is
// visible in the Network tab.
function sanitizeUser(user) {
  if (!user) return user;
  const { password, ...safe } = user;
  return safe;
}

// Load the admin settings document, seeding sensible defaults the first
// time the app ever runs.
// A single document holding the admin panel's own password and recovery
// number. On a brand-new database it starts with NEITHER: /api/admin/login
// refuses every password until the one-time setup route (POST
// /api/admin/setup) or the offline helper scripts/bootstrap-admin.js has set
// one. The HTTP setup route only works while no password exists, so it locks
// itself the moment it is used and can never reset a live admin password.
const DEFAULT_PROMO_SHOWCASE = {
  image: null,
  fitMode: 'fill',
  zoom: 100,
  offsetX: 0,
  offsetY: 0,
  title: {
    show: false,
    text: '',
    x: 50,
    y: 20,
    size: 'md',
    align: 'center',
    color: 'white',
    shadow: true,
  },
  mobile: {
    enabled: false,
    fitMode: null,
    zoom: null,
    offsetX: null,
    offsetY: null,
    title: {
      x: null,
      y: null,
      size: null,
      align: null,
    },
  },
};

function sanitizePromoShowcase(raw, fallbackImage = null, strict = false) {
  if (raw === null) return { value: null, error: null };
  const src = (raw && typeof raw === 'object' && !Array.isArray(raw)) ? raw : {};
  let img = src.image !== undefined ? src.image : fallbackImage;
  if (img === '') img = null;
  if (img !== null) {
    if (typeof img !== 'string' || !/^data:image\/(png|jpeg|jpg|webp|gif|avif);base64,/i.test(img)) {
      if (strict) return { value: null, error: 'Invalid promo image format' };
      img = null;
    } else if (img.length >= 900000) {
      if (strict) return { value: null, error: 'Image is too large' };
      img = null;
    }
  }
  const clampNum = (v, min, max, def) => {
    const n = Number(v);
    if (!Number.isFinite(n)) return def;
    return Math.min(max, Math.max(min, Math.round(n * 10) / 10));
  };
  const clampNullable = (v, min, max) => {
    if (v === null || v === undefined || v === '') return null;
    const n = Number(v);
    if (!Number.isFinite(n)) return null;
    return Math.min(max, Math.max(min, Math.round(n * 10) / 10));
  };
  const tSrc = (src.title && typeof src.title === 'object') ? src.title : {};
  const mSrc = (src.mobile && typeof src.mobile === 'object') ? src.mobile : {};
  const mtSrc = (mSrc.title && typeof mSrc.title === 'object') ? mSrc.title : {};
  const VALID_SIZES = ['sm', 'md', 'lg', 'xl'];
  const VALID_ALIGNS = ['left', 'center', 'right'];
  const VALID_COLORS = ['white', 'accent'];
  const VALID_FIT_MODES = ['fit', 'fill'];

  if (strict) {
    if (src.fitMode !== undefined && !VALID_FIT_MODES.includes(src.fitMode)) return { value: null, error: 'Invalid fitMode' };
    if (mSrc.fitMode !== undefined && mSrc.fitMode !== null && !VALID_FIT_MODES.includes(mSrc.fitMode)) return { value: null, error: 'Invalid mobile fitMode' };
    if (tSrc.size !== undefined && !VALID_SIZES.includes(tSrc.size)) return { value: null, error: 'Invalid title size' };
    if (tSrc.align !== undefined && !VALID_ALIGNS.includes(tSrc.align)) return { value: null, error: 'Invalid title alignment' };
    if (tSrc.color !== undefined && !VALID_COLORS.includes(tSrc.color)) return { value: null, error: 'Invalid title color' };
    if (mtSrc.size !== undefined && mtSrc.size !== null && !VALID_SIZES.includes(mtSrc.size)) return { value: null, error: 'Invalid mobile title size' };
    if (mtSrc.align !== undefined && mtSrc.align !== null && !VALID_ALIGNS.includes(mtSrc.align)) return { value: null, error: 'Invalid mobile title alignment' };
  }

  return {
    error: null,
    value: {
      image: img,
      fitMode: VALID_FIT_MODES.includes(src.fitMode) ? src.fitMode : 'fill',
      zoom: clampNum(src.zoom, 60, 250, 100),
      offsetX: clampNum(src.offsetX, -100, 100, 0),
      offsetY: clampNum(src.offsetY, -100, 100, 0),
      title: {
        show: Boolean(tSrc.show),
        text: typeof tSrc.text === 'string' ? tSrc.text.slice(0, 80) : '',
        x: clampNum(tSrc.x, 0, 100, 50),
        y: clampNum(tSrc.y, 0, 100, 20),
        size: VALID_SIZES.includes(tSrc.size) ? tSrc.size : 'md',
        align: VALID_ALIGNS.includes(tSrc.align) ? tSrc.align : 'center',
        color: VALID_COLORS.includes(tSrc.color) ? tSrc.color : 'white',
        shadow: tSrc.shadow === undefined ? true : Boolean(tSrc.shadow),
      },
      mobile: {
        enabled: Boolean(mSrc.enabled),
        fitMode: (mSrc.fitMode && VALID_FIT_MODES.includes(mSrc.fitMode)) ? mSrc.fitMode : null,
        zoom: clampNullable(mSrc.zoom, 60, 250),
        offsetX: clampNullable(mSrc.offsetX, -100, 100),
        offsetY: clampNullable(mSrc.offsetY, -100, 100),
        title: {
          x: clampNullable(mtSrc.x, 0, 100),
          y: clampNullable(mtSrc.y, 0, 100),
          size: (mtSrc.size && VALID_SIZES.includes(mtSrc.size)) ? mtSrc.size : null,
          align: (mtSrc.align && VALID_ALIGNS.includes(mtSrc.align)) ? mtSrc.align : null,
        },
      },
    },
  };
}

async function getAdminSettings() {
  let settings = await adminSettingsCollection.findOne({ _id: ADMIN_SETTINGS_ID });
  if (!settings) {
    settings = {
      _id: ADMIN_SETTINGS_ID,
      password: null,        // setup pending — no default password exists
      recoveryNumber: null,  // setup pending — no default recovery number exists
      theme: 'classic',
      promoImage: null,
      promoShowcase: DEFAULT_PROMO_SHOWCASE,
    };
    await adminSettingsCollection.insertOne(settings);
  }
  return settings;
}


// ─── Password hashing (scrypt, built-in — no extra dependency) ──────
// Passwords are stored as `scrypt$<salt>$<hash>` instead of plain text, so
// even if the database is ever leaked the real passwords can't be read out.
// verifyPassword also still accepts old plain-text values so nobody who
// signed up before this change is locked out — those get upgraded to a hash
// automatically the next time they log in (see the login routes).
// One definition of what a strong-enough admin password is, shared by the
// setup route, the recovery route and the settings route so the rule can
// never drift between them. 12+ characters mixing case, digits and symbols:
// long enough that guessing against the stored scrypt hash is uneconomical,
// varied enough to survive dictionary pressure. Returns an error string, or
// null when the password is acceptable.
function adminPasswordPolicyError(password) {
  if (typeof password !== 'string' || password.length < 12) {
    return 'Password must be at least 12 characters';
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
    return 'Password must mix upper/lowercase, digits and symbols';
  }
  return null;
}

function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(plain), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}
function isHashed(stored) {
  return typeof stored === 'string' && stored.startsWith('scrypt$');
}
function verifyPassword(plain, stored) {
  if (stored == null) return false;
  if (isHashed(stored)) {
    const [, salt, hash] = stored.split('$');
    let derived;
    try { derived = crypto.scryptSync(String(plain), salt, 64).toString('hex'); } catch { return false; }
    const a = Buffer.from(hash, 'hex');
    const b = Buffer.from(derived, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  return String(plain) === String(stored); // legacy plain-text (pre-hashing)
}

// ─── Reversible encryption for CUSTOMER passwords ───────────────────
// The admin password above uses a one-way hash on purpose — nobody, not
// even the admin, should ever be able to recover it, only reset it.
// Customer passwords are different: admin has a legitimate day-to-day need
// to actually look one up (e.g. reminding a customer what they signed up
// with), which a one-way hash can never allow no matter how it's called.
// AES-256-GCM keeps them encrypted at rest — safe if the database is ever
// exposed — while still letting the server decrypt the real value back out
// for an authorized viewer. The key lives only in the database, never in
// the code, and is generated once the first time the server ever runs.
let CRED_KEY = null;
async function ensureCredKey() {
  const doc = await adminSettingsCollection.findOne({ _id: 'credKey' });
  if (doc && doc.key) { CRED_KEY = Buffer.from(doc.key, 'hex'); return; }
  CRED_KEY = crypto.randomBytes(32);
  await adminSettingsCollection.updateOne({ _id: 'credKey' }, { $set: { key: CRED_KEY.toString('hex') } }, { upsert: true });
}
function encryptCustomerPassword(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', CRED_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc$${iv.toString('hex')}$${tag.toString('hex')}$${encrypted.toString('hex')}`;
}
// ─── Netflix tiered pricing — server-side mirror ────────────────────
// Must stay mathematically identical to getNetflixPrice() in index.html
// (same default tables, same admin-override precedence, same blend
// formula) — this is what actually determines what gets charged, since
// deductCredits and the renewal route never trust a price sent by the
// browser. If the frontend's pricing logic ever changes, this needs the
// same change made here, or a customer buying more screens (or more
// months) could show one price on screen and be charged a different one.
const DEFAULT_NETFLIX_SCREEN_PRICING = { 1: 350, 2: 650, 3: 800, 4: 900, 5: 1000 };
const DEFAULT_NETFLIX_MONTH_PRICING = { 1: 350, 2: 700, 3: 850, 4: 1000, 5: 1250, 6: 1500, 7: 1750, 8: 2000, 9: 2250, 10: 2500, 11: 2750, 12: 3000 };

function getNetflixPriceServer(subscription, screens, months) {
  const basePrice = Number(subscription?.sellingPrice) || 0;
  const screenCount = Number(screens) || 1;
  const totalMonths = Number(months) || 1;
  const adminScreenTable = (subscription?.netflixPricing && subscription.netflixPricing.screens) || {};
  const adminMonthTable = (subscription?.netflixPricing && subscription.netflixPricing.months) || {};
  const screenTable = { ...DEFAULT_NETFLIX_SCREEN_PRICING, ...adminScreenTable };
  const monthTable = { ...DEFAULT_NETFLIX_MONTH_PRICING, ...adminMonthTable };

  const screenPrice = screenTable[screenCount] != null
    ? Number(screenTable[screenCount])
    : basePrice * screenCount;

  let monthPrice;
  if (monthTable[totalMonths] != null) {
    monthPrice = Number(monthTable[totalMonths]);
  } else if (totalMonths > 12 && Object.keys(monthTable).length) {
    const enteredMonths = Object.keys(monthTable).map(Number).sort((a, b) => a - b);
    const last = enteredMonths[enteredMonths.length - 1];
    const prev = enteredMonths[enteredMonths.length - 2];
    const step = prev != null ? (Number(monthTable[last]) - Number(monthTable[prev])) / (last - prev) : basePrice;
    monthPrice = Number(monthTable[last]) + step * (totalMonths - last);
  } else {
    monthPrice = basePrice * totalMonths;
  }

  const blendBase = screenTable[1] != null ? Number(screenTable[1])
    : (monthTable[1] != null ? Number(monthTable[1]) : basePrice);

  if (!blendBase) return Math.round(screenPrice + monthPrice);
  return Math.round((screenPrice * monthPrice) / blendBase);
}

async function getSocialServicePrice(platformId, serviceId, variationId, quantity) {
  const count = Number(quantity);
  if (!platformId || !serviceId || !Number.isSafeInteger(count) || count <= 0) {
    throw new Error('A valid social service and quantity are required');
  }
  const platform = await socialServicesCollection.findOne({ id: platformId });
  const service = platform && (platform.services || []).find(item => item.id === serviceId && item.active !== false);
  if (!service) throw new Error('This social media service is no longer available');
  let pricePerThousand = Number(service.sellingPrice) || 0;
  if (variationId) {
    const variation = (service.variations || []).find(item => item.id === variationId && item.active !== false);
    if (!variation) throw new Error('This service option is no longer available');
    pricePerThousand = Number(variation.sellingPrice) || 0;
  }
  const price = Math.round((pricePerThousand / 1000) * count);
  if (!Number.isSafeInteger(price) || price <= 0) throw new Error('This service does not have a valid price');
  return { price, platform, service, pricePerThousand };
}

function isEncrypted(stored) {
  return typeof stored === 'string' && stored.startsWith('enc$');
}
// Returns the real plaintext password, or null if it can't be decrypted
// (wrong format, tampered, or key mismatch).
function decryptCustomerPassword(stored) {
  if (!isEncrypted(stored)) return null;
  const parts = stored.split('$');
  if (parts.length !== 4) return null;
  const [, ivHex, tagHex, dataHex] = parts;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', CRED_KEY, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    const decrypted = Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]);
    return decrypted.toString('utf8');
  } catch {
    return null;
  }
}
// Verifies a login attempt against whatever format the stored value
// happens to be in — encrypted (current), scrypt-hashed (briefly used),
// or legacy plain-text (original) — so nobody who signed up under an
// older version of this code is ever locked out.
function verifyCustomerPassword(plain, stored) {
  if (stored == null) return false;
  if (isEncrypted(stored)) {
    const decrypted = decryptCustomerPassword(stored);
    return decrypted !== null && decrypted === String(plain);
  }
  if (isHashed(stored)) {
    const [, salt, hash] = stored.split('$');
    let derived;
    try { derived = crypto.scryptSync(String(plain), salt, 64).toString('hex'); } catch { return false; }
    const a = Buffer.from(hash, 'hex');
    const b = Buffer.from(derived, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  return String(plain) === String(stored);
}

// ─── Auth tokens (stateless, HMAC-signed) ───────────────────────────
// On login the server hands the browser a signed token. The token proves
// "this request is from user X" (or the admin) without the password ever
// being re-sent. It is signed with a server-only secret, so the browser
// can't forge or tamper with it. This is what lets the server safely show
// a customer their own account credentials while hiding everyone else's.
let AUTH_SECRET = null;
const TOKEN_MAX_AGE_MS = 1000 * 60 * 60 * 24 * 30; // 30 days

async function ensureAuthSecret() {
  const doc = await adminSettingsCollection.findOne({ _id: 'authSecret' });
  if (doc && doc.secret) { AUTH_SECRET = doc.secret; return; }
  AUTH_SECRET = crypto.randomBytes(48).toString('hex');
  await adminSettingsCollection.updateOne(
    { _id: 'authSecret' },
    { $set: { secret: AUTH_SECRET } },
    { upsert: true }
  );
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, iat: Date.now() })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function verifyToken(token) {
  if (!token || typeof token !== 'string' || token.indexOf('.') === -1) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let payload;
  try { payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  if (!payload || !payload.iat || (Date.now() - payload.iat) > TOKEN_MAX_AGE_MS) return null;
  return payload; // { u: username, r: 'user' | 'admin', iat }
}
// Returns { u, r } for a valid request, or null. `r` is 'admin' or 'user'.
function getAuth(req) {
  const header = req.headers['authorization'] || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  return verifyToken(token);
}
// Hard gate for admin-only routes — several management endpoints (users
// list, OTP log, income, FAQs/deals/promotions/waiting writes, etc.) only
// checked auth loosely or not at all, meaning anyone who knew the URL
// could call them without ever logging in as admin. This closes that gap.
function requireAdmin(req, res, next) {
  const auth = getAuth(req);
  if (!auth || auth.r !== 'admin') {
    return res.status(401).json({ error: 'Admin login required' });
  }
  next();
}
// Gate for customer-only actions (e.g. posting a review) — must be a
// logged-in customer account specifically, not an admin/manager token.
function requireUser(req, res, next) {
  const auth = getAuth(req);
  if (!auth || auth.r !== 'user') {
    return res.status(401).json({ error: 'Please log in to do that' });
  }
  req.authUsername = auth.u;
  next();
}

// ─── Manager accounts (limited-access admin helpers) ─────────────────
// The admin panel has 15 sections (tabs). Only the real admin can create a
// manager account, and only the admin decides — per manager — which of
// those 15 sections that manager can even see, and within a section,
// which specific actions (add / edit / delete / etc, where that section
// has more than one) they're allowed to perform. Anything not explicitly
// granted stays completely hidden and is also rejected server-side if
// someone tried to call the API directly, so hiding a button in the UI is
// never the only thing standing between a manager and an action they
// weren't given.
//
// A manager's permissions look like:
//   { subscriptions: { enabled: true, options: { add: true, edit: false, delete: false } },
//     income:        { enabled: false, options: {} },
//     ... }
// `enabled: true` with no options granted still lets a manager view that
// section (e.g. just look at Income) without being able to change anything
// in it, for sections that have optional sub-actions.
const MANAGER_SECTIONS = {
  overview:     { label: 'Overview',        options: {} },
  search:       { label: 'Search',          options: {} },
  subscriptions:{ label: 'Subscriptions',   options: { add: 'Add subscription', edit: 'Edit subscription', delete: 'Delete subscription' } },
  grid:         { label: 'Account Grid',    options: {} },
  customers:    { label: 'Customers',       options: { edit: 'Edit customer', delete: 'Delete customer' } },
  waiting:      { label: 'Waiting Customers', options: { delete: 'Remove from waiting list', grant: 'Fulfill custom grant' } },
  income:       { label: 'Income',          options: {} },
  users:        { label: 'Users',           options: { addCredits: 'Add credits', delete: 'Delete user', manageUsername: 'Approve username changes' } },
  deals:        { label: 'Deals',           options: { add: 'Add deal', edit: 'Edit deal', delete: 'Delete deal' } },
  promotions:   { label: 'Promotions',      options: { add: 'Add promotion', edit: 'Edit promotion', delete: 'Delete promotion' } },
  faqs:         { label: 'Help & FAQs',     options: { add: 'Add FAQ', delete: 'Delete FAQ' } },
  otp:          { label: 'OTP Logs',        options: {} },
  broadcast:    { label: 'Broadcast',       options: { send: 'Send notice', delete: 'Delete notice' } },
  social:       { label: 'Social Media',    options: { manageServices: 'Manage services', manageOrders: 'Manage orders' } },
  theme:        { label: 'Theme',           options: {} },
};

// Fills in a full, well-formed permissions object from whatever partial
// object the admin sent (or nothing at all) — every known section present,
// unknown sections/options dropped, so a manager document is never missing
// a key the frontend expects or holding onto a stale one from a section
// that no longer exists.
function normalizeManagerPermissions(input) {
  const src = (input && typeof input === 'object') ? input : {};
  const out = {};
  for (const key of Object.keys(MANAGER_SECTIONS)) {
    const s = src[key] || {};
    const options = {};
    for (const optKey of Object.keys(MANAGER_SECTIONS[key].options)) {
      options[optKey] = !!(s.options && s.options[optKey]);
    }
    out[key] = { enabled: !!s.enabled, options };
  }
  return out;
}

// True if this request is allowed to act on `section` (and, if given, the
// specific `option` within it). Admin is always allowed. A manager must
// have that exact grant on file — looked up fresh from the database every
// time (not trusted from the token) so revoking access takes effect on the
// manager's very next request, not just their next login.
async function managerHasAccess(username, section, option) {
  const mgr = await managersCollection.findOne({ _id: username });
  if (!mgr || !mgr.active) return false;
  const perm = mgr.permissions && mgr.permissions[section];
  if (!perm || !perm.enabled) return false;
  if (option && !(perm.options && perm.options[option])) return false;
  return true;
}

// Route guard: use in place of `requireAdmin` for an endpoint that belongs
// to one of the 15 manager-visible sections. Pass the option name too when
// the section has more than one distinct action (add/edit/delete/etc) so a
// manager granted "view only" (or just one of those actions) can't reach
// the others through the raw API even though the button is hidden for them.
function requireAccess(section, option) {
  return async (req, res, next) => {
    try {
      const auth = getAuth(req);
      if (!auth) return res.status(401).json({ error: 'Login required' });
      if (auth.r === 'admin') return next();
      if (auth.r === 'manager') {
        const ok = await managerHasAccess(auth.u, section, option);
        if (ok) return next();
        return res.status(403).json({ error: 'You do not have permission for this action' });
      }
      return res.status(401).json({ error: 'Admin login required' });
    } catch (err) {
      console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
      res.status(500).json({ error: 'Something went wrong' });
    }
  };
}

// Customer access to account-specific data is always scoped to the signed-in
// username; admin access is permitted only where a route explicitly opts in.
function requireSelfUserParam(paramName = 'username') {
  return (req, res, next) => {
    const auth = getAuth(req);
    if (!auth || auth.r !== 'user') return res.status(401).json({ error: 'Please log in to do that' });
    if (auth.u !== req.params[paramName]) return res.status(403).json({ error: 'You can only access your own account' });
    req.authUsername = auth.u;
    next();
  };
}
function requireSelfOrAdminParam(paramName = 'username') {
  return (req, res, next) => {
    const auth = getAuth(req);
    if (!auth) return res.status(401).json({ error: 'Login required' });
    if (auth.r === 'admin') return next();
    if (auth.r === 'user' && auth.u === req.params[paramName]) {
      req.authUsername = auth.u;
      return next();
    }
    return res.status(403).json({ error: 'You can only access your own account' });
  };
}
function requireSelfOrAccess(section, option, paramName = 'username') {
  return async (req, res, next) => {
    try {
      const auth = getAuth(req);
      if (!auth) return res.status(401).json({ error: 'Login required' });
      if (auth.r === 'user' && auth.u === req.params[paramName]) {
        req.authUsername = auth.u;
        return next();
      }
      if (auth.r === 'admin') return next();
      if (auth.r === 'manager' && await managerHasAccess(auth.u, section, option)) return next();
      return res.status(403).json({ error: 'You can only access your own account or use an authorized admin account' });
    } catch (err) {
      console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
      return res.status(500).json({ error: 'Something went wrong' });
    }
  };
}
function requireSelfUserBody(field = 'username') {
  return (req, res, next) => {
    const auth = getAuth(req);
    if (!auth || auth.r !== 'user') return res.status(401).json({ error: 'Please log in to do that' });
    if (!req.body || auth.u !== req.body[field]) return res.status(403).json({ error: 'You can only access your own account' });
    req.authUsername = auth.u;
    next();
  };
}
function requireSelfOrAdminBody(field = 'username') {
  return async (req, res, next) => {
    try {
      const auth = getAuth(req);
      if (!auth) return res.status(401).json({ error: 'Login required' });
      if (auth.r === 'admin') return next();
      const target = req.body && req.body.customer && req.body.customer[field];
      if (auth.r === 'user' && target && auth.u === target) {
        req.authUsername = auth.u;
        return next();
      }
      if (auth.r === 'manager' && target && (
        await managerHasAccess(auth.u, 'customers', 'edit') ||
        await managerHasAccess(auth.u, 'subscriptions', 'edit') ||
        await managerHasAccess(auth.u, 'waiting', 'grant')
      )) return next();
      return res.status(403).json({ error: 'You can only allocate a subscription to yourself or use an authorized admin account' });
    } catch (err) {
      console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
      return res.status(500).json({ error: 'Something went wrong' });
    }
  };
}

// Short-lived, single-purpose token proving "this caller just verified
// their WhatsApp number matches this username" — issued by
// /api/users/verify-whatsapp and required by PUT /api/users/:username
// before a password reset. Without this, anyone who knew a username could
// change its password with no verification at all. Deliberately separate
// from the normal login token (which lasts 30 days): this one expires in
// minutes and is only ever accepted for the one username it was issued
// for. It's not single-use (no server-side storage, to keep this route
// stateless like the rest of the auth here) but the short window keeps
// the exposure small.
const RESET_TOKEN_MAX_AGE_MS = 1000 * 60 * 10; // 10 minutes

// Reset tokens are single-use. Every issued token carries a random nonce that
// is recorded in a TTL collection, and that nonce is deleted the moment the
// password change it authorized is actually applied. A leaked or intercepted
// token is therefore worth exactly one use, and only inside its 10-minute
// window — the old design was stateless and could be replayed for the whole
// window.
function decodeResetToken(token) {
  if (!token || typeof token !== 'string' || token.indexOf('.') === -1) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let payload;
  try { payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  if (!payload || payload.t !== 'reset' || !payload.n || !payload.iat) return null;
  if ((Date.now() - payload.iat) > RESET_TOKEN_MAX_AGE_MS) return null;
  return payload;
}

async function signResetToken(username) {
  const nonce = crypto.randomUUID();
  const body = Buffer.from(JSON.stringify({ u: username, t: 'reset', n: nonce, iat: Date.now() })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  await resetTokensCollection.insertOne({
    _id: nonce,
    username,
    createdAt: new Date(),
    expiresAt: new Date(Date.now() + RESET_TOKEN_MAX_AGE_MS),
  });
  return `${body}.${sig}`;
}

// Checks signature, expiry, subject AND that the nonce has not been consumed
// yet. Deliberately does not consume it: the token is burned only after the
// password change succeeds, so a request that fails validation later on does
// not force the customer to re-verify their WhatsApp number from scratch.
async function verifyResetTokenAsync(token, username) {
  const payload = decodeResetToken(token);
  if (!payload || payload.u !== username) return false;
  const record = await resetTokensCollection.findOne({ _id: payload.n, username });
  return !!record;
}

// Called after a successful change to burn the token for good.
async function consumeResetTokenAsync(token) {
  const payload = decodeResetToken(token);
  if (!payload || !payload.u) return;
  try {
    await resetTokensCollection.deleteOne({ _id: payload.n, username: payload.u });
  } catch (err) {
    console.error('⚠️ Could not consume reset token:', err.message);
  }
}


// ─── Subscription credential masking ────────────────────────────────
// Account email/password and screen PIN are the actual "keys" being sold.
// They must only reach the admin, and each customer's own account. For
// everyone else these values are blanked out before the subscription list
// leaves the server — so they can never be read from the browser Network
// tab. The shape of the data is left exactly the same (same accounts,
// screens, customers) so the app keeps working; only the secret VALUES are
// removed for people who aren't entitled to see them.
// Reduce the subscription tree down to exactly what the current viewer is
// entitled to see. Three levels of trust:
//   1. admin    — full document, unchanged.
//   2. manager  — customer records according to their grants, but the
//                 streaming account's own identity (email) and password are
//                 removed: those are the credentials that unlock the service
//                 being resold, and they are not part of any manager role.
//                 Set MANAGER_MAY_SEE_ACCOUNT_EMAIL to true if your staff
//                 genuinely need the account e-mail to do their job — the
//                 password stays hidden either way.
//   3. customer — only their own slot is visible in full; every other slot
//                 collapses to an anonymous "occupied" marker, so the shop
//                 can still count availability without revealing who else is
//                 on that screen.
// In every non-admin case these never leave the server:
//   acc.email and acc.password of any account the viewer does NOT hold a
//   slot on, every other customer's identity/contact/expiry,
//   scr.pin (except the owner's own PIN), and the private
//   `notes` / `sourceWaitingId` bookkeeping.
//
// What is deliberately KEPT for a customer: the e-mail, password and PIN of
// the exact account+screen they actually hold a slot on. Those are the
// credentials the shop sold them and the ones the customer portal's
// "My Subscriptions" folder prints (it reads them straight out of this
// masked list); hiding them would delete the customer's own purchase from
// their own portal. The same values also arrive once, scoped, through
// claimedCredentials when the slot is allocated.
// Each account keeps its `id` because the purchase flows reference it; an id
// on its own is meaningless without the server-side store.
const MANAGER_MAY_SEE_ACCOUNT_EMAIL = false;
function maskSubscriptionForViewer(sub, auth, mayManageSubscriptions = false, maySeeCustomerList = false) {
  if (auth && auth.r === 'admin') return sub;
  const isManager = !!(auth && auth.r === 'manager');
  const username = auth && auth.r === 'user' ? auth.u : null;

  const accounts = (sub.accounts || []).map(acc => {
    const screens = (acc.screens || []).map(scr => {
      const screenOwned = !!username && (scr.customers || []).some(c => c.username === username);
      const customers = (scr.customers || []).map(c => {
        // Manager views: full or partial customer records per grant. The
        // customer's own subscription password field is nothing the dashboard
        // ever renders, so it is blanked in both cases; `notes` are private
        // bookkeeping and only reach a manager who may manage subscriptions.
        if (isManager && mayManageSubscriptions) return { ...c, password: '' };
        if (isManager && maySeeCustomerList) return { ...c, password: '', notes: '' };
        // The owner sees their own record, minus private bookkeeping fields
        // no client needs.
        if (screenOwned && c.username === username) {
          const { password, notes, sourceWaitingId, ...rest } = c;
          return { ...rest, password: '' };
        }
        // Every other slot becomes an opaque placeholder — the availability
        // calculation only ever counts these.
        return { username: '__occupied__', name: '', whatsapp: '', expiryDate: '', password: '' };
      });
      return {
        ...scr,
        pin: screenOwned ? (scr.pin || '') : '',
        customers
      };
    });
    const accountOwned = !!username && (acc.screens || []).some(scr =>
      (scr.customers || []).some(c => c.username === username));
    const { email, password, ...safeAcc } = acc;
    return {
      ...safeAcc,
      email: (accountOwned || (isManager && MANAGER_MAY_SEE_ACCOUNT_EMAIL)) ? (email || '') : '',
      // Only a customer who holds a slot on THIS account gets its password
      // back; everybody else gets an empty string in the same field so the
      // response shape never changes.
      password: accountOwned ? (password || '') : '',
      screens
    };
  });
  return { ...sub, accounts };
}

// ─── Server-side slot allocation ────────────────────────────────
// Cart checkout never trusts a client-supplied accountId/screenId.
// Instead, the server re-derives the assignment using the same rules the
// single-purchase flows already follow. These helpers are used only by
// the cart checkout route; the single-purchase flows continue to compute
// allocation client-side and pass it to /allocate, which re-verifies.
//
// Rules:
//   • Netflix  — max 3 customers per screen. Optional "sameAccount" and
//                "specificScreenId" preferences. Falls back across
//                accounts when those can't be honored.
//   • Amazon   — unlimited per screen, but the same username + whatsapp
//                can never appear twice on the same screen.
//   • Simple   — one slot per account, walked in account/screen order.
function computeAllocationPlan(sub, config, username, whatsapp) {
  const accounts = Array.isArray(sub.accounts) ? sub.accounts : [];
  if (accounts.length === 0) return { allocations: [], waiting: true, reason: 'no_accounts' };

  const customerOn = (screen) => (screen.customers || []);
  const containsUser = (screen) => customerOn(screen).some(c => c.username === username || c.whatsapp === whatsapp);

  if (sub.type === 'netflix') {
    const screensRequested = Math.max(1, Number(config.screens) || 1);
    const sameAccount = !!config.sameAccount;
    const specificScreenId = config.specificScreenId || null;

    const slots = [];
    accounts.forEach(acc => (acc.screens || []).forEach(screen => {
      const count = customerOn(screen).length;
      if (count >= 3) return;
      if (containsUser(screen)) return;
      slots.push({ account: acc, screen, count });
    }));

    if (slots.length < screensRequested) {
      return { allocations: [], waiting: true, reason: 'not_enough_slots' };
    }

    // Specific-screen preference takes priority when it's usable.
    let chosen = [];
    if (specificScreenId) {
      const target = slots.find(s => s.screen.id === specificScreenId);
      if (target) chosen.push(target);
    }

    // Same-account mode: cluster all requested screens under one account.
    if (sameAccount && chosen.length < screensRequested) {
      const byAccount = {};
      slots.forEach(s => {
        if (chosen.some(c => c.screen.id === s.screen.id)) return;
        (byAccount[s.account.id] = byAccount[s.account.id] || []).push(s);
      });
      const qualifying = Object.values(byAccount).filter(group => group.length >= (screensRequested - chosen.length));
      if (qualifying.length > 0) {
        // Prefer the group with the fewest customers across it (most room).
        const best = qualifying.sort((a, b) => a.reduce((n, s) => n + s.count, 0) - b.reduce((n, s) => n + s.count, 0))[0];
        chosen = chosen.concat(best.slice(0, screensRequested - chosen.length));
      }
    }

    // Fill the remainder from the global pool, most-room-first.
    if (chosen.length < screensRequested) {
      const remaining = slots
        .filter(s => !chosen.some(c => c.screen.id === s.screen.id))
        .sort((a, b) => a.count - b.count);
      chosen = chosen.concat(remaining.slice(0, screensRequested - chosen.length));
    }

    if (chosen.length < screensRequested) {
      return { allocations: [], waiting: true, reason: 'not_enough_slots' };
    }

    return {
      allocations: chosen.map(s => ({ accountId: s.account.id, screenId: s.screen.id, screenName: s.screen.name })),
      waiting: false,
    };
  }

  if (sub.type === 'amazon') {
    const slots = [];
    accounts.forEach(acc => (acc.screens || []).forEach(screen => {
      if (containsUser(screen)) return;
      slots.push({ account: acc, screen, count: customerOn(screen).length });
    }));
    if (slots.length === 0) return { allocations: [], waiting: true, reason: 'no_slots' };
    slots.sort((a, b) => a.count - b.count);
    const chosen = slots[0];
    return {
      allocations: [{ accountId: chosen.account.id, screenId: chosen.screen.id, screenName: chosen.screen.name }],
      waiting: false,
    };
  }

  // Simple subscription: one screen from the first account that has room.
  for (const acc of accounts) {
    for (const screen of (acc.screens || [])) {
      if (containsUser(screen)) {
        // Returning customer — send to their existing screen.
        return { allocations: [{ accountId: acc.id, screenId: screen.id, screenName: screen.name }], waiting: false };
      }
      if (customerOn(screen).length === 0) {
        return { allocations: [{ accountId: acc.id, screenId: screen.id, screenName: screen.name }], waiting: false };
      }
    }
  }
  // Fall back to the first screen of the first account (mirrors existing
  // single-purchase behavior).
  const firstAcc = accounts[0];
  const firstScreen = firstAcc && (firstAcc.screens || [])[0];
  if (!firstScreen) return { allocations: [], waiting: true, reason: 'no_slots' };
  return { allocations: [{ accountId: firstAcc.id, screenId: firstScreen.id, screenName: firstScreen.name }], waiting: false };
}

// The real account credentials for one specific slot — used only to hand a
// customer the details for the exact slot they just purchased.
function slotCredentials(sub, accountId, screenId) {
  const acc = (sub && sub.accounts || []).find(a => a.id === accountId);
  const scr = acc && (acc.screens || []).find(s => s.id === screenId);
  return {
    email: acc ? (acc.email || '') : '',
    password: acc ? (acc.password || '') : '',
    pin: scr ? (scr.pin || '') : ''
  };
}
const BLANK_CREDENTIALS = { email: '', password: '', pin: '' };

// Never send the actual admin password or recovery number to the browser —
// only whether they have been set. The password is verified server-side by
// POST /api/admin/login below.
app.get('/api/admin/settings', async (req, res) => {
  try {
    const settings = await getAdminSettings();
    const normalizedPromo = sanitizePromoShowcase(settings.promoShowcase || {}, settings.promoImage || null, false).value;
    res.json({
      hasPassword: !!settings.password,
      hasRecoveryNumber: !!settings.recoveryNumber,
      theme: settings.theme || 'classic',
      promoImage: (normalizedPromo && normalizedPromo.image) || settings.promoImage || null,
      promoShowcase: normalizedPromo
    });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Admin login: the entered password is checked here on the server and only
// a yes/no result is returned. The real password never reaches the browser.
// ─── ONE-TIME ADMIN SETUP ────────────────────────────────────
// Replaces the old "seed a working admin password" behaviour. This route
// only ever succeeds while NO admin password exists, so on a fresh deploy it
// is the single, explicit step that creates the admin credential, and on a
// live deployment it can never fire — it is self-locking.
//
// ADMIN_SETUP_KEY is read from the environment and must be a long random
// string set by whoever deploys. If it is missing, setup is disabled
// entirely (fail-closed) rather than falling open. The offline equivalent is
// scripts/bootstrap-admin.js, which talks to MongoDB directly.
app.post('/api/admin/setup',
  adminBackoffGuard,
  rateLimit({ id: 'admin-setup', limit: 3, windowMs: 15 * 60 * 1000, key: ipAndIdentifier(() => 'admin-setup') }),
  async (req, res) => {
    try {
      const { password, recoveryNumber, setupKey } = req.body || {};

      const expectedKey = process.env.ADMIN_SETUP_KEY;
      if (!expectedKey) {
        return res.status(503).json({ error: 'Admin setup is disabled on this deployment (ADMIN_SETUP_KEY is not set)' });
      }
      // Constant-time compare so the key cannot be guessed byte-by-byte.
      const provided = Buffer.from(String(setupKey || ''));
      const expected = Buffer.from(String(expectedKey));
      const keyOk = provided.length === expected.length && crypto.timingSafeEqual(provided, expected);
      if (!keyOk) {
        recordAdminAuthResult(req, false);
        return res.status(401).json({ error: 'Invalid setup key' });
      }

      const policyError = adminPasswordPolicyError(password);
      if (policyError) return res.status(400).json({ error: policyError });
      if (!/^\d{6,12}$/.test(String(recoveryNumber || '').trim())) {
        return res.status(400).json({ error: 'Recovery number must be 6-12 digits' });
      }

      const existing = await getAdminSettings();
      if (existing.password) {
        return res.status(409).json({ error: 'Admin is already configured. Use /api/admin/login instead.' });
      }

      await adminSettingsCollection.updateOne(
        { _id: ADMIN_SETTINGS_ID },
        { $set: { password: hashPassword(password), recoveryNumber: String(recoveryNumber).trim() } },
        { upsert: true }
      );
      recordAdminAuthResult(req, true);
      res.json({ success: true });
    } catch (err) {
      console.error('POST /api/admin/setup failed:', err);
      res.status(500).json({ error: 'Something went wrong' });
    }
  });


app.post('/api/admin/login', adminBackoffGuard, rateLimit({ id: 'admin-login', limit: 5, windowMs: 15 * 60 * 1000, key: ipAndIdentifier(() => 'admin') }), async (req, res) => {
  try {
    const { password } = req.body;
    if (typeof password !== 'string' || !password) {
      return res.status(400).json({ success: false, error: 'Password is required' });
    }
    const settings = await getAdminSettings();
    // No stored password = this database has never been set up. Never accept
    // anything in that state (that was how the old default password worked),
    // and never hint that a setup step exists to an unauthenticated caller.
    if (!settings.password) {
      recordAdminAuthResult(req, false);
      return res.status(401).json({ success: false, error: 'Invalid password' });
    }
    if (!verifyPassword(password, settings.password)) {
      recordAdminAuthResult(req, false);
      return res.status(401).json({ success: false, error: 'Invalid password' });
    }
    // Upgrade a legacy plain-text admin password to a hash on first login.
    if (!isHashed(settings.password)) {
      await adminSettingsCollection.updateOne({ _id: ADMIN_SETTINGS_ID }, { $set: { password: hashPassword(password) } });
    }
    recordAdminAuthResult(req, true);
    res.json({ success: true, token: signToken({ u: 'admin', r: 'admin' }) });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/admin/settings', async (req, res) => {
  try {
    const { password, recoveryNumber, theme, promoImage, promoShowcase } = req.body;
    const auth = getAuth(req);
    const changingSecret = (password !== undefined && password !== '') || recoveryNumber !== undefined || promoImage !== undefined || promoShowcase !== undefined;
    // Password and recovery number are true admin secrets — a manager must
    // never be able to change either, no matter what sections they were
    // granted, since the recovery number alone can be used to reset the
    // admin password from the login screen. Theme is purely cosmetic and
    // site-wide, so any authenticated admin OR manager may still change it
    // (whether a manager actually reaches this depends on whether the
    // admin granted them the Theme section in the first place).
    if (changingSecret) {
      if (!auth || auth.r !== 'admin') {
        return res.status(401).json({ error: 'Admin login required' });
      }
    } else if (!auth || (auth.r !== 'admin' && auth.r !== 'manager')) {
      return res.status(401).json({ error: 'Login required' });
    }
    const update = {};
    if (password !== undefined && password !== '') {
      const policyError = adminPasswordPolicyError(password);
      if (policyError) return res.status(400).json({ error: policyError });
      update.password = hashPassword(password);
    }
    if (recoveryNumber !== undefined) {
      // Storing an unvalidated value here would let a typo turn a recovery
      // number into something that can never be entered again.
      if (!/^\d{8,12}$/.test(String(recoveryNumber).trim())) {
        return res.status(400).json({ error: 'Recovery number must be 8-12 digits' });
      }
      update.recoveryNumber = String(recoveryNumber).trim();
    }
    // Only ever store a theme id we actually ship — an unrecognized value
    // here would otherwise silently break every visitor's page.
    const VALID_THEMES = ['classic', 'spiderman', 'pakistan', 'ben10', 'cod', 'hellokitty'];
    if (theme !== undefined) {
      if (!VALID_THEMES.includes(theme)) {
        return res.status(400).json({ error: 'Unknown theme' });
      }
      update.theme = theme;
    }
    if (promoShowcase !== undefined) {
      if (promoShowcase === null) {
        update.promoShowcase = { ...DEFAULT_PROMO_SHOWCASE, image: null };
        update.promoImage = null;
      } else if (typeof promoShowcase !== 'object' || Array.isArray(promoShowcase)) {
        return res.status(400).json({ error: 'Invalid promoShowcase payload' });
      } else {
        const { value, error } = sanitizePromoShowcase(promoShowcase, null, true);
        if (error) return res.status(400).json({ error });
        update.promoShowcase = value;
        update.promoImage = value.image || null;
      }
    } else if (promoImage !== undefined) {
      if (promoImage === null || promoImage === '') {
        update.promoImage = null;
        update.promoShowcase = { ...DEFAULT_PROMO_SHOWCASE, image: null };
      } else if (typeof promoImage !== 'string' || !promoImage.startsWith('data:image/') || promoImage.length >= 900000) {
        return res.status(400).json({ error: 'Image is too large' });
      } else {
        update.promoImage = promoImage;
        update.promoShowcase = sanitizePromoShowcase({ image: promoImage }, promoImage, false).value;
      }
    }
    if (Object.keys(update).length === 0) {
      return res.status(400).json({ error: 'Nothing to update' });
    }
    await adminSettingsCollection.updateOne({ _id: ADMIN_SETTINGS_ID }, { $set: update }, { upsert: true });
    const settings = await adminSettingsCollection.findOne({ _id: ADMIN_SETTINGS_ID });
    const normalizedPromo = sanitizePromoShowcase(settings.promoShowcase || {}, settings.promoImage || null, false).value;
    res.json({
      success: true,
      hasPassword: !!settings.password,
      hasRecoveryNumber: !!settings.recoveryNumber,
      theme: settings.theme || 'classic',
      promoImage: (normalizedPromo && normalizedPromo.image) || settings.promoImage || null,
      promoShowcase: normalizedPromo
    });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Forgot-password recovery: verified entirely server-side against the
// stored recovery number, so the correct number is never sent to (or
// checked in) the browser — only whether it matched.
app.post('/api/admin/recover', adminBackoffGuard, rateLimit({ id: 'admin-recover', limit: 5, windowMs: 15 * 60 * 1000, key: ipAndIdentifier(() => 'admin') }), async (req, res) => {
  try {
    const { recoveryNumber, newPassword } = req.body;
    if (!recoveryNumber || !newPassword) {
      return res.status(400).json({ error: 'Recovery number and new password are required' });
    }
    const policyError = adminPasswordPolicyError(newPassword);
    if (policyError) {
      return res.status(400).json({ error: policyError });
    }
    const settings = await adminSettingsCollection.findOne({ _id: ADMIN_SETTINGS_ID });
    if (!settings || !settings.recoveryNumber) {
      return res.status(400).json({ error: 'No recovery number has been set up for this admin account' });
    }
    if (String(settings.recoveryNumber).trim() !== String(recoveryNumber).trim()) {
      recordAdminAuthResult(req, false);
      return res.status(400).json({ error: 'Incorrect recovery number' });
    }
    await adminSettingsCollection.updateOne({ _id: ADMIN_SETTINGS_ID }, { $set: { password: hashPassword(newPassword) } });
    recordAdminAuthResult(req, true);
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});


async function seedData() {
  try {
    // Only seed the very first time the app ever runs (i.e. the
    // subscriptions collection is completely empty). If it already
    // has documents in it, it means this app has been initialized
    // before, so we skip seeding entirely. This prevents any
    // subscription you intentionally delete (e.g. Chaupal) from
    // being silently re-inserted the next time the server restarts
    // or you redeploy.
    const existingCount = await subscriptionsCollection.countDocuments();
    if (existingCount > 0) {
      console.log('ℹ️ Subscriptions already initialized, skipping seed.');
      return;
    }

    const subscriptionDefs = [
      {
        id: '1',
        name: 'Netflix',
        type: 'netflix',
        costPerMonth: 1250,
        sellingPrice: 0,
        description: 'Watch unlimited movies & TV shows',
        importantNote: 'Shared account – 5 screens available',
        logo: '',
        slots: 10,
        askFor: ['name', 'number'],
        accounts: [
          {
            id: 'a1',
            email: 'netflix1@example.com',
            password: 'Mvpcm$263@986',
            screens: [
              { id: 's1', name: 'Screen 1', pin: '3273', customers: [] },
              { id: 's2', name: 'Screen 2', pin: '2222', customers: [] },
              { id: 's3', name: 'Screen 3', pin: '3333', customers: [] },
              { id: 's4', name: 'Screen 4', pin: '4444', customers: [] },
              { id: 's5', name: 'Screen 5', pin: '5555', customers: [] }
            ]
          },
          {
            id: 'a2',
            email: 'netflix2@example.com',
            password: 'pass2',
            screens: [
              { id: 's6', name: 'Screen 1', pin: '6666', customers: [] },
              { id: 's7', name: 'Screen 2', pin: '7777', customers: [] },
              { id: 's8', name: 'Screen 3', pin: '8888', customers: [] },
              { id: 's9', name: 'Screen 4', pin: '9999', customers: [] },
              { id: 's10', name: 'Screen 5', pin: '1010', customers: [] }
            ]
          }
        ]
      },
      {
        id: '2',
        name: 'Amazon Prime',
        type: 'amazon',
        costPerMonth: 250,
        sellingPrice: 0,
        description: 'Prime Video, Music & Free Delivery',
        importantNote: '6 slots available',
        logo: '',
        slots: 6,
        askFor: ['name', 'number'],
        accounts: [
          {
            id: 'a3',
            email: 'amazon1@example.com',
            password: 'pass3',
            screens: Array.from({ length: 6 }, (_, i) => ({
              id: `s_${i+1}`,
              name: `Slot ${i+1}`,
              pin: '',
              customers: []
            }))
          }
        ]
      },
      {
        id: '3',
        name: 'YouTube Premium',
        type: 'youtube',
        costPerMonth: 150,
        sellingPrice: 0,
        description: 'Ad-free & offline',
        importantNote: '',
        logo: '',
        slots: 5,
        askFor: ['name', 'number'],
        accounts: []
      },
      {
        id: '4',
        name: 'Spotify Premium',
        type: 'spotify',
        costPerMonth: 0,
        sellingPrice: 0,
        description: 'Music & podcasts',
        importantNote: '',
        logo: '',
        slots: 1,
        askFor: ['name', 'number'],
        accounts: [
          {
            id: 'a4',
            email: 'spotify1@example.com',
            password: 'pass4',
            screens: [
              { id: 's1', name: 'Premium 1', pin: '', customers: [] }
            ]
          }
        ]
      },
      {
        id: '5',
        name: 'ChatGPT Plus',
        type: 'chatgpt',
        costPerMonth: 1000,
        sellingPrice: 0,
        description: 'GPT-4 access',
        importantNote: '',
        logo: '',
        slots: 1,
        askFor: ['name', 'number', 'email'],
        accounts: [
          {
            id: 'a5',
            email: 'chatgpt1@example.com',
            password: 'pass5',
            screens: [
              { id: 's1', name: 'Pro 1', pin: '', customers: [] }
            ]
          }
        ]
      },
      {
        id: '6',
        name: 'Canva Pro',
        type: 'canva',
        costPerMonth: 20.83,
        sellingPrice: 0,
        description: 'Design & creative',
        importantNote: 'Yearly plan only',
        logo: '',
        slots: 1,
        askFor: ['name', 'number', 'email'],
        accounts: [
          {
            id: 'a6',
            email: 'canva1@example.com',
            password: 'pass6',
            screens: [
              { id: 's1', name: 'Canva Pro 1', pin: '', customers: [] }
            ]
          }
        ]
      },
      {
        id: '7',
        name: 'Capcut Pro',
        type: 'capcut',
        costPerMonth: 200,
        sellingPrice: 0,
        description: 'Video editing',
        importantNote: '',
        logo: '',
        slots: 1,
        askFor: ['name', 'number'],
        accounts: []
      },
      {
        id: '8',
        name: 'HBO Max',
        type: 'hbomax',
        costPerMonth: 300,
        sellingPrice: 0,
        description: 'Movies & series',
        importantNote: '',
        logo: '',
        slots: 5,
        askFor: ['name', 'number'],
        accounts: []
      },
      {
        id: '9',
        name: 'Crunchyroll',
        type: 'crunchyroll',
        costPerMonth: 200,
        sellingPrice: 0,
        description: 'Anime & manga',
        importantNote: '',
        logo: '',
        slots: 4,
        askFor: ['name', 'number'],
        accounts: []
      },
      {
        id: '10',
        name: 'Chaupal',
        type: 'chaupal',
        costPerMonth: 150,
        sellingPrice: 0,
        description: 'Regional entertainment',
        importantNote: '',
        logo: '',
        slots: 3,
        askFor: ['name', 'number'],
        accounts: []
      }
    ];

    for (const def of subscriptionDefs) {
      const existing = await subscriptionsCollection.findOne({ id: def.id });
      if (!existing) {
        await subscriptionsCollection.insertOne(def);
        console.log(`✅ Inserted subscription: ${def.name}`);
      }
      // If it already exists, leave it completely alone. This runs on every
      // server restart (i.e. every deploy), so previously this block was
      // silently overwriting whatever cost/sellingPrice/logo/etc. had been
      // set manually in the admin panel back to these hardcoded defaults.
      // Seeding should only ever create missing subscriptions, never touch
      // ones that already exist — manual edits now persist across deploys
      // until you change them again yourself.
    }

    const dealCount = await dealsCollection.countDocuments();
    if (dealCount === 0) {
      const defaultDeals = [
        {
          id: 'd1',
          subscriptionIds: ['1'],
          title: 'Netflix Premium',
          description: 'Watch unlimited movies & TV shows',
          actualPrice: 500,
          discountPrice: 350,
          active: true,
          createdAt: new Date()
        },
        {
          id: 'd2',
          subscriptionIds: ['2'],
          title: 'Amazon Prime',
          description: 'Prime Video, Music & Free Delivery',
          actualPrice: 200,
          discountPrice: 150,
          active: true,
          createdAt: new Date()
        },
        {
          id: 'd3',
          subscriptionIds: ['1', '2'],
          title: 'Netflix + Amazon Combo',
          description: 'Get both Netflix and Amazon Prime together',
          actualPrice: 700,
          discountPrice: 450,
          active: true,
          createdAt: new Date()
        }
      ];
      await dealsCollection.insertMany(defaultDeals);
      console.log('✅ Default deals seeded');
    }

    // No user account is seeded here on purpose. A seeded login with a
    // predictable password is a permanent backdoor — every fresh deployment
    // of this code would silently ship a well-known account that anyone who
    // has read the source can sign into. The first real customer signup
    // creates the first user; admin rights live in adminSettings, which start
    // unconfigured until the one-time setup step runs.
    const userCount = await usersCollection.countDocuments();
    if (userCount === 0) {
      console.log('ℹ️ No customer accounts yet — the first signup creates one.');
    }

  } catch (err) {
    console.error('Error seeding data:', err);
  }
}

// ─── DE-BACKDOORING EXISTING DATABASES ───────────────────────
// Earlier builds of this file shipped with a working default admin password
// ('admin123'), a default recovery number ('359609') and a seeded customer
// account literally named `admin` protected by the same password. Those
// values are public knowledge (they are in this file's history and in every
// copy of it), so any deployment still carrying them is open to anybody who
// has ever read the source. Removing the defaults from the seeding code only
// fixes *new* databases — this pass fixes ones that are already live.
//
// It is deliberately narrow: only credentials that still verify against the
// exact shipped defaults are touched, so a real (if short) password chosen by
// the owner is never silently destroyed by an upgrade.
const LEGACY_DEFAULT_ADMIN_PASSWORD = 'admin123';
const LEGACY_DEFAULT_RECOVERY = '359609';
const LEGACY_SEEDED_USERNAME = 'admin';

async function purgeLegacyDefaultCredentials() {
  try {
    const settings = await adminSettingsCollection.findOne({ _id: ADMIN_SETTINGS_ID });
    if (settings) {
      const clear = {};
      if (settings.password && verifyPassword(LEGACY_DEFAULT_ADMIN_PASSWORD, settings.password)) {
        clear.password = null;
      }
      if (String(settings.recoveryNumber || '').trim() === LEGACY_DEFAULT_RECOVERY) {
        clear.recoveryNumber = null;
      }
      if (Object.keys(clear).length) {
        await adminSettingsCollection.updateOne({ _id: ADMIN_SETTINGS_ID }, { $set: clear });
        console.warn('🔒 Shipped default admin credentials detected and removed. The admin panel now requires one-time setup: POST /api/admin/setup with ADMIN_SETUP_KEY, or run scripts/bootstrap-admin.js.');
      }
    }

    const legacyUser = await usersCollection.findOne({ username: LEGACY_SEEDED_USERNAME });
    if (legacyUser && verifyCustomerPassword(LEGACY_DEFAULT_ADMIN_PASSWORD, legacyUser.password)) {
      // Not deleted: the record may carry credits or subscription history.
      // Instead it is given a random password nobody knows, which removes the
      // backdoor immediately and is reversible through the normal admin flow.
      await usersCollection.updateOne(
        { username: LEGACY_SEEDED_USERNAME },
        {
          $set: {
            password: encryptCustomerPassword(crypto.randomBytes(24).toString('base64url')),
            legacyBackdoorDisabledAt: new Date(),
          },
        }
      );
      console.warn('🔒 The seeded "admin" customer account still used the shipped default password. It has been given a random password. Delete that account from the Users tab if it is not needed.');
    }
  } catch (err) {
    // Never let this stop the service from booting — worst case the operator
    // sees the warning above on the next start instead.
    console.error('⚠️ Legacy default-credential purge failed:', err.message);
  }
}

// ─── Routes ──────────────────────────────────────────────────

app.get('/api/subscriptions', async (req, res) => {
  try {
    const auth = getAuth(req);
    const [managerMayManage, managerMaySeeCustomers] = auth && auth.r === 'manager' ? await Promise.all([
      managerHasAccess(auth.u, 'subscriptions', 'edit'),
      managerHasAccess(auth.u, 'customers', 'edit'),
      managerHasAccess(auth.u, 'customers')
    ]).then(([subscriptionsEdit, customersEdit, customersView]) => [subscriptionsEdit || customersEdit, customersView]) : [false, false];
    const subs = await subscriptionsCollection.find({}).toArray();
    // Account passwords / PINs are blanked for anyone who isn't the admin or
    // the customer that owns the slot — see maskSubscriptionForViewer.
    const payload = subs.map(s => maskSubscriptionForViewer(s, auth, managerMayManage, managerMaySeeCustomers));
    const body = JSON.stringify(payload);

    // ETag = a fingerprint of this exact response body. Every client that
    // polls this endpoint (every visitor, every 45s) sends back the ETag it
    // last received via If-None-Match. If nothing has changed since then,
    // we skip re-sending the whole subscriptions collection and answer with
    // a bare 304 instead — this is where most of the bandwidth savings
    // come from, since most polls land on "nothing changed".
    const etag = 'W/"' + crypto.createHash('sha1').update(body).digest('hex') + '"';
    res.set('ETag', etag);
    res.set('Cache-Control', 'no-cache'); // always revalidate, never serve stale silently
    if (req.headers['if-none-match'] === etag) {
      return res.status(304).end();
    }
    res.set('Content-Type', 'application/json');
    res.send(body);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.get('/api/subscriptions/:id', async (req, res) => {
  try {
    const sub = await subscriptionsCollection.findOne({ id: req.params.id });
    if (!sub) return res.status(404).json({ error: 'Not found' });
    const auth = getAuth(req);
    const [managerMayManage, managerMaySeeCustomers] = auth && auth.r === 'manager' ? await Promise.all([
      managerHasAccess(auth.u, 'subscriptions', 'edit'),
      managerHasAccess(auth.u, 'customers', 'edit'),
      managerHasAccess(auth.u, 'customers')
    ]).then(([subscriptionsEdit, customersEdit, customersView]) => [subscriptionsEdit || customersEdit, customersView]) : [false, false];
    res.json(maskSubscriptionForViewer(sub, auth, managerMayManage, managerMaySeeCustomers));
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/subscriptions', requireAccess('subscriptions', 'add'), async (req, res) => {
  try {
    const { id, name, type, accounts, costPerMonth, sellingPrice, slots, askFor, description, importantNote, logo, netflixPricing } = req.body;
    const existing = await subscriptionsCollection.findOne({ id });
    if (existing) {
      return res.status(400).json({ error: 'Subscription id already exists' });
    }
    const newSub = {
      id,
      name,
      type,
      accounts: dedupeAccounts(accounts || []),
      costPerMonth: costPerMonth || SUBSCRIPTION_COSTS[type] || 0,
      sellingPrice: sellingPrice || 0,
      slots: slots || 0,
      askFor: askFor || ['name', 'number'],
      description: description || '',
      importantNote: importantNote || '',
      logo: logo || '',
      netflixPricing: netflixPricing || {},
      createdAt: new Date()
    };
    await subscriptionsCollection.insertOne(newSub);
    res.json(newSub);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Accounts are uniquely identified by their login email — a duplicate email
// means the same real-world account got submitted twice (e.g. a double-
// tapped Save button before the UI gave feedback). Left alone, every
// duplicate gets counted again in the cost calculation below, which is how
// "2 accounts" quietly becomes "8 accounts" worth of cost. This merges any
// duplicates back into one entry, combining their screens (so no customer
// data is lost) rather than just discarding the extra one blindly.
function dedupeAccounts(accounts) {
  if (!Array.isArray(accounts)) return accounts;
  const byEmail = new Map();
  const order = [];
  for (const acc of accounts) {
    const key = (acc.email || '').trim().toLowerCase();
    if (!key) { order.push(acc); continue; } // no email — nothing safe to match on, keep as-is
    if (!byEmail.has(key)) {
      const clone = { ...acc, screens: [...(acc.screens || [])] };
      byEmail.set(key, clone);
      order.push(clone);
    } else {
      const existing = byEmail.get(key);
      const seenScreenIds = new Set(existing.screens.map(s => s.id));
      for (const scr of (acc.screens || [])) {
        if (!seenScreenIds.has(scr.id)) {
          existing.screens.push(scr);
          seenScreenIds.add(scr.id);
        }
      }
    }
  }
  return order;
}

// Subscription-level edits intentionally never accept `accounts`. Account and
// screen mutations have dedicated atomic routes below, so a stale admin tab
// cannot replace customer allocations that arrived after it loaded.
app.put('/api/subscriptions/:id', requireAccess('subscriptions', 'edit'), async (req, res) => {
  try {
    const { name, type, costPerMonth, sellingPrice, slots, askFor, description, importantNote, logo, netflixPricing } = req.body || {};
    const update = {};
    if (name !== undefined) update.name = name;
    if (type !== undefined) update.type = type;
    if (costPerMonth !== undefined) update.costPerMonth = costPerMonth;
    if (sellingPrice !== undefined) update.sellingPrice = sellingPrice;
    if (slots !== undefined) update.slots = slots;
    if (askFor !== undefined) update.askFor = askFor;
    if (description !== undefined) update.description = description;
    if (importantNote !== undefined) update.importantNote = importantNote;
    if (logo !== undefined) update.logo = logo;
    if (netflixPricing !== undefined) update.netflixPricing = netflixPricing;
    if (Object.keys(update).length === 0) {
      return res.status(400).json({ error: 'No subscription fields to update' });
    }
    const result = await subscriptionsCollection.updateOne(
      { id: req.params.id },
      { $set: update }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Not found' });
    }
    const updated = await subscriptionsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Atomic account-level edit. Only the selected account's fields are changed;
// no request can replace the enclosing accounts array.
app.put('/api/subscriptions/:id/accounts/:accountId', requireAccess('subscriptions', 'edit'), async (req, res) => {
  try {
    const { email, password, purchaseDate } = req.body || {};
    const setObj = {};
    // Empty strings mean "leave this field alone", never "erase it". Anyone
    // who is not the admin receives masked account data (see
    // maskSubscriptionForViewer), so an edit form opened by a manager submits
    // the masked empty value for fields they cannot see — which must not be
    // allowed to wipe a credential the shop is actively reselling. To clear a
    // field on purpose, the admin edits it explicitly.
    if (email !== undefined && String(email).trim() !== '') setObj['accounts.$[acc].email'] = email;
    if (password !== undefined && String(password).trim() !== '') setObj['accounts.$[acc].password'] = password;
    if (purchaseDate !== undefined) setObj['accounts.$[acc].purchaseDate'] = purchaseDate;

    if (Object.keys(setObj).length === 0) {
      return res.status(400).json({ error: 'No account fields to update' });
    }
    const result = await subscriptionsCollection.updateOne(
      { id: req.params.id, 'accounts.id': req.params.accountId },
      { $set: setObj },
      { arrayFilters: [{ 'acc.id': req.params.accountId }] }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Subscription or account not found' });
    }
    const updated = await subscriptionsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Atomic screen-level edit. This leaves its customer list, and every other
// account/screen, exactly as they are.
app.put('/api/subscriptions/:id/accounts/:accountId/screens/:screenId', requireAccess('subscriptions', 'edit'), async (req, res) => {
  try {
    const { name, pin, pinResetAt, needsPinReset } = req.body || {};
    const setObj = {};
    // Same rule as the account route: a blank value arriving from a masked
    // view is "unchanged", not "delete the PIN". Screen PINs are sold to
    // customers, so silently erasing one is data loss, not a no-op.
    if (name !== undefined && String(name).trim() !== '') setObj['accounts.$[acc].screens.$[scr].name'] = name;
    if (pin !== undefined && String(pin).trim() !== '') setObj['accounts.$[acc].screens.$[scr].pin'] = pin;
    if (pinResetAt !== undefined) setObj['accounts.$[acc].screens.$[scr].pinResetAt'] = pinResetAt;
    if (needsPinReset !== undefined) setObj['accounts.$[acc].screens.$[scr].needsPinReset'] = needsPinReset;

    if (Object.keys(setObj).length === 0) {
      return res.status(400).json({ error: 'No screen fields to update' });
    }
    const result = await subscriptionsCollection.updateOne(
      {
        id: req.params.id,
        accounts: { $elemMatch: { id: req.params.accountId, 'screens.id': req.params.screenId } }
      },
      { $set: setObj },
      { arrayFilters: [{ 'acc.id': req.params.accountId }, { 'scr.id': req.params.screenId }] }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Subscription, account, or screen not found' });
    }
    const updated = await subscriptionsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Atomic account creation: appends only the new account, preserving all live
// purchases already attached to other accounts.
app.post('/api/subscriptions/:id/accounts', requireAccess('subscriptions', 'edit'), async (req, res) => {
  try {
    const input = req.body || {};
    const account = {
      ...input,
      isDemo: !!input.isDemo,
      id: input.id || crypto.randomUUID(),
      screens: Array.isArray(input.screens) ? input.screens : []
    };
    const result = await subscriptionsCollection.updateOne(
      { id: req.params.id },
      { $push: { accounts: account } }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Subscription not found' });
    }
    const updated = await subscriptionsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Atomic account deletion: pulls only the chosen account, never a stale copy
// of the full accounts array.
app.delete('/api/subscriptions/:id/accounts/:accountId', requireAccess('subscriptions', 'delete'), async (req, res) => {
  try {
    const result = await subscriptionsCollection.updateOne(
      { id: req.params.id, 'accounts.id': req.params.accountId },
      { $pull: { accounts: { id: req.params.accountId } } }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Subscription or account not found' });
    }
    const updated = await subscriptionsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// One-click cleanup for subscriptions that already have duplicate accounts.
// The conditional accounts match makes this compare-and-swap: if a customer
// purchase lands while dedupe is calculating, the write retries from the new
// document instead of erasing that purchase with an older accounts snapshot.
app.post('/api/subscriptions/:id/dedupe-accounts', requireAccess('subscriptions', 'edit'), async (req, res) => {
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      const sub = await subscriptionsCollection.findOne({ id: req.params.id });
      if (!sub) return res.status(404).json({ error: 'Not found' });
      const before = (sub.accounts || []).length;
      const deduped = dedupeAccounts(sub.accounts || []);
      const duplicatesRemoved = before - deduped.length;
      if (duplicatesRemoved === 0) return res.json({ ...sub, duplicatesRemoved: 0 });

      const result = await subscriptionsCollection.updateOne(
        { id: req.params.id, accounts: sub.accounts },
        { $set: { accounts: deduped } }
      );
      if (result.modifiedCount > 0) {
        const updated = await subscriptionsCollection.findOne({ id: req.params.id });
        return res.json({ ...updated, duplicatesRemoved });
      }
    }
    return res.status(409).json({ error: 'Subscription changed while cleaning duplicates — please try again' });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});


app.delete('/api/subscriptions/:id', requireAccess('subscriptions', 'delete'), async (req, res) => {
  try {
    const result = await subscriptionsCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'Not found' });
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Customer allocation (atomic — never overwrites the whole subscription doc) ----
// This is what fixes purchase details "disappearing": every purchase, edit, or delete
// below only touches the exact account/screen it targets instead of replacing the
// entire accounts array, so two things happening at once can never wipe each other out.

app.post('/api/subscriptions/:id/allocate', requireSelfOrAdminBody(), async (req, res) => {
  try {
    const { accountId, screenId, customer, purchaseId } = req.body;
    if (!accountId || !screenId || !customer || !customer.username) {
      return res.status(400).json({ error: 'accountId, screenId and customer are required' });
    }

    // The real slot credentials are only returned to the logged-in customer
    // buying it for themselves (or the admin). Everyone else gets blanks —
    // this stops the allocate endpoint being used to harvest account keys.
    const auth = getAuth(req);
    const managerMaySeeCreds = auth && auth.r === 'manager' && (
      await managerHasAccess(auth.u, 'customers', 'edit') ||
      await managerHasAccess(auth.u, 'subscriptions', 'edit') ||
      await managerHasAccess(auth.u, 'waiting', 'grant')
    );
    const maySeeCreds = !!auth && (auth.r === 'admin' || auth.u === customer.username || managerMaySeeCreds);

    // Same purchase step submitted twice? Don't add the customer a second
    // time — just return the subscription as it already stands.
    // Account/screen ids are not globally unique across subscriptions. Include
    // the subscription id so one deal allocation cannot suppress another.
    const key = purchaseId ? `allocate:${req.params.id}:${purchaseId}:${accountId}:${screenId}` : null;
    const claimed = await claimIdempotencyKey(key);
    if (!claimed) {
      const existing = await subscriptionsCollection.findOne({ id: req.params.id });
      if (!existing) return res.status(404).json({ error: 'Subscription not found' });
      return res.json({
        ...maskSubscriptionForViewer(existing, auth),
        claimedCredentials: maySeeCreds ? slotCredentials(existing, accountId, screenId) : BLANK_CREDENTIALS
      });
    }

    const buyerUser = await usersCollection.findOne({ username: customer.username });
    const hasDemoCreditHistory = !(buyerUser && (buyerUser.hasDemoCredits || buyerUser.isDemo))
      ? !!(await creditHistoryCollection.findOne({ username: customer.username, type: 'credit', isDemo: true }))
      : true;
    const isDemoCustomer = Boolean(
      customer.isDemo ||
      (buyerUser && (buyerUser.hasDemoCredits || buyerUser.isDemo)) ||
      hasDemoCreditHistory
    );

    const customerToInsert = {
      name: customer.name || '',
      username: customer.username,
      password: customer.password || '',
      whatsapp: customer.whatsapp || '',
      expiryDate: customer.expiryDate || '',
      months: customer.months || 0,
      days: customer.days || 0,
      screens: customer.screens || 1,
      email: customer.email || '',
      purchasedAt: customer.purchasedAt || new Date().toISOString(),
      sourceWaitingId: customer.sourceWaitingId || null,
      isDemo: isDemoCustomer
    };
    const result = await subscriptionsCollection.updateOne(
      { id: req.params.id },
      { $push: { 'accounts.$[acc].screens.$[scr].customers': customerToInsert } },
      { arrayFilters: [{ 'acc.id': accountId }, { 'scr.id': screenId }] }
    );
    if (result.matchedCount === 0) {
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      return res.status(404).json({ error: 'Subscription, account, or screen not found' });
    }
    if (result.modifiedCount === 0) {
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      return res.status(409).json({ error: 'That account/screen is no longer available — please try again' });
    }
    const updated = await subscriptionsCollection.findOne({ id: req.params.id });
    res.json({
      ...maskSubscriptionForViewer(updated, auth),
      claimedCredentials: maySeeCreds ? slotCredentials(updated, accountId, screenId) : BLANK_CREDENTIALS
    });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/subscriptions/:id/accounts/:accountId/screens/:screenId/customers/:username', requireAccess('customers', 'edit'), async (req, res) => {
  try {
    const { name, password, whatsapp, expiryDate, months, days, email, newUsername } = req.body;
    const setObj = {};
    if (name !== undefined) setObj['accounts.$[acc].screens.$[scr].customers.$[cust].name'] = name;
    // "Blank means unchanged": a masked view reports this field as an empty
    // string, and posting that back must not erase the stored value.
    if (password !== undefined && String(password).trim() !== '') setObj['accounts.$[acc].screens.$[scr].customers.$[cust].password'] = password;
    if (whatsapp !== undefined) setObj['accounts.$[acc].screens.$[scr].customers.$[cust].whatsapp'] = whatsapp;
    if (expiryDate !== undefined) setObj['accounts.$[acc].screens.$[scr].customers.$[cust].expiryDate'] = expiryDate;
    if (months !== undefined) setObj['accounts.$[acc].screens.$[scr].customers.$[cust].months'] = months;
    if (days !== undefined) setObj['accounts.$[acc].screens.$[scr].customers.$[cust].days'] = days;
    if (email !== undefined && String(email).trim() !== '') setObj['accounts.$[acc].screens.$[scr].customers.$[cust].email'] = email;
    if (newUsername !== undefined && newUsername !== req.params.username) {
      setObj['accounts.$[acc].screens.$[scr].customers.$[cust].username'] = newUsername;
    }
    if (Object.keys(setObj).length === 0) {
      return res.status(400).json({ error: 'No fields to update' });
    }
    const result = await subscriptionsCollection.updateOne(
      { id: req.params.id },
      { $set: setObj },
      { arrayFilters: [
          { 'acc.id': req.params.accountId },
          { 'scr.id': req.params.screenId },
          { 'cust.username': req.params.username }
        ] }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Subscription, account, or screen not found' });
    }
    if (result.modifiedCount === 0) {
      return res.status(404).json({ error: 'Customer not found on that screen' });
    }
    const updated = await subscriptionsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Customer self-service renewal: extends one specific customer's expiry by
// the same duration they originally purchased (months or days), charging
// their credits wallet at the subscription's current per-month price —
// same "server decides the price, never trust the client" rule as regular
// purchases. Deduct-then-extend, with a refund if the extend step fails
// for any reason, so a renewal can never charge without actually renewing.
app.post('/api/subscriptions/:id/accounts/:accountId/screens/:screenId/customers/:username/renew', requireSelfOrAdminParam(), async (req, res) => {
  try {
    const { purchaseId } = req.body || {};

    const sub = await subscriptionsCollection.findOne({ id: req.params.id });
    if (!sub) return res.status(404).json({ error: 'Subscription not found' });
    const acc = (sub.accounts || []).find(a => a.id === req.params.accountId);
    const screen = acc && (acc.screens || []).find(s => s.id === req.params.screenId);
    const customer = screen && (screen.customers || []).find(c => c.username === req.params.username);
    if (!customer) return res.status(404).json({ error: 'Customer not found on that screen' });

    const renewMonths = Number(customer.months) || 0;
    const renewDays = renewMonths > 0 ? 0 : (Number(customer.days) || 30);
    const perMonth = Number(sub.sellingPrice) || 0;
    // Netflix's tiered per-screen pricing only has whole-month tiers, so a
    // days-based renewal (not a fixed number of months) still falls back to
    // the plain per-month rate — there's no clean tiered equivalent for a
    // partial month.
    const amount = sub.type === 'netflix' && renewMonths > 0
      ? getNetflixPriceServer(sub, customer.screens, renewMonths)
      : renewMonths > 0
        ? Math.round(perMonth * renewMonths)
        : Math.round(perMonth * (renewDays / 30));
    if (!amount || amount <= 0) {
      return res.status(400).json({ error: "This subscription doesn't have a valid renewal price set — contact support." });
    }

    // Idempotency: a duplicate/retried renewal request with the same
    // purchaseId just returns the already-renewed state instead of
    // charging or extending a second time.
    const key = purchaseId ? `renew:${req.params.username}:${purchaseId}` : null;
    const claimed = await claimIdempotencyKey(key);
    if (!claimed) {
      const current = await usersCollection.findOne({ username: req.params.username });
      const freshSub = await subscriptionsCollection.findOne({ id: req.params.id });
      const freshCust = freshSub && freshSub.accounts.find(a => a.id === req.params.accountId)?.screens.find(s => s.id === req.params.screenId)?.customers.find(c => c.username === req.params.username);
      return res.json({ success: true, newExpiryDate: freshCust?.expiryDate, newBalance: current?.credits });
    }

    const chargeResult = await usersCollection.findOneAndUpdate(
      { username: req.params.username, credits: { $gte: amount } },
      { $inc: { credits: -amount } },
      { returnDocument: 'after' }
    );
    const chargedUser = chargeResult && chargeResult.value !== undefined ? chargeResult.value : chargeResult;
    if (!chargedUser) {
      const user = await usersCollection.findOne({ username: req.params.username });
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      if (!user) return res.status(404).json({ error: 'User not found' });
      return res.status(400).json({ error: `Not enough credits — renewing costs RS ${amount}, you have RS ${user.credits}.` });
    }

    // Extend from whichever is later: the current expiry (so renewing
    // early doesn't waste remaining days) or today (if it already lapsed).
    const now = new Date();
    now.setHours(0, 0, 0, 0);
    const currentExpiry = customer.expiryDate ? new Date(customer.expiryDate) : now;
    const base = currentExpiry > now ? currentExpiry : now;
    const newExpiry = new Date(base);
    if (renewMonths > 0) newExpiry.setMonth(newExpiry.getMonth() + renewMonths);
    else newExpiry.setDate(newExpiry.getDate() + renewDays);
    const newExpiryDate = newExpiry.toISOString().split('T')[0];

    const extendResult = await subscriptionsCollection.updateOne(
      { id: req.params.id },
      { $set: { 'accounts.$[acc].screens.$[scr].customers.$[cust].expiryDate': newExpiryDate } },
      { arrayFilters: [{ 'acc.id': req.params.accountId }, { 'scr.id': req.params.screenId }, { 'cust.username': req.params.username }] }
    );

    if (extendResult.matchedCount === 0 || extendResult.modifiedCount === 0) {
      // Extension didn't land (e.g. the customer/screen vanished between
      // our read and write) — refund the charge so nothing was paid for
      // nothing, then report the failure.
      await usersCollection.updateOne({ username: req.params.username }, { $inc: { credits: amount } });
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      return res.status(404).json({ error: 'Could not renew — that screen or customer no longer exists. You have not been charged.' });
    }

    await creditHistoryCollection.insertOne({
      id: crypto.randomUUID(),
      username: req.params.username,
      type: 'debit',
      amount,
      reason: `Renewed ${sub.name}`,
      purchaseId: purchaseId || null,
      balanceAfter: chargedUser.credits,
      createdAt: new Date()
    });

    res.json({ success: true, newExpiryDate, newBalance: chargedUser.credits, amountCharged: amount });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/subscriptions/:id/accounts/:accountId/screens/:screenId/customers/:username', requireAccess('customers', 'delete'), async (req, res) => {
  try {
    const result = await subscriptionsCollection.updateOne(
      { id: req.params.id },
      { $pull: { 'accounts.$[acc].screens.$[scr].customers': { username: req.params.username } } },
      { arrayFilters: [{ 'acc.id': req.params.accountId }, { 'scr.id': req.params.screenId }] }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Subscription, account, or screen not found' });
    }
    const updated = await subscriptionsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ─── Subscription Cart ─────────────────────────────────────────
// A customer's own multi-item subscription cart. Separate from the existing
// "social" cart collection — the two live side-by-side and never mix.
// Prices shown in the cart are DISPLAY ONLY; the checkout route re-derives
// them from the live subscription document so a stale cart can never
// under-charge.
app.get('/api/subscription-cart/:username', requireSelfUserParam(), async (req, res) => {
  try {
    const items = await subscriptionCartCollection
      .find({ username: req.params.username })
      .sort({ createdAt: 1 })
      .toArray();
    res.json(items);
  } catch (err) {
    console.error('GET /api/subscription-cart failed:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Add one configured subscription to the cart. Stores everything the
// checkout route needs to (a) recompute the price, (b) recompute the
// allocation server-side, and (c) know which optional fields the customer
// already provided.
app.post('/api/subscription-cart', requireSelfUserBody('username'), rateLimit({ id: 'subscription-cart-add', limit: 40, windowMs: 60 * 60 * 1000 }), async (req, res) => {
  try {
    const {
      username,
      subscriptionId,
      screens,
      durationType,
      months,
      days,
      sameAccount,
      specificScreenId,
      email,
      priceSnapshot,
    } = req.body || {};

    if (!username || !subscriptionId) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    // The price the client saw is display-only; log it so a mismatch at
    // checkout can be attributed, but never trust it for the actual charge.
    const sub = await subscriptionsCollection.findOne({ id: subscriptionId });
    if (!sub) return res.status(404).json({ error: 'Subscription not found' });

    const isNetflix = sub.type === 'netflix';
    const isSimple = !['netflix', 'amazon'].includes(sub.type);

    // Duration normalization.
    const duration = durationType === 'days' ? 'days' : 'months';
    const totalMonths = duration === 'months' ? (Number(months) || 1) : 0;
    const totalDays = duration === 'days' ? (Number(days) || 30) : 0;
    if (duration === 'months' && (!totalMonths || totalMonths < 1)) {
      return res.status(400).json({ error: 'Invalid duration' });
    }
    if (duration === 'days' && (!totalDays || totalDays < 1)) {
      return res.status(400).json({ error: 'Invalid duration' });
    }

    // Screens only apply to Netflix; other types are fixed at 1.
    const screensValue = isNetflix ? Math.max(1, Math.min(5, Number(screens) || 1)) : 1;

    // Sanity check the price the client showed — must be a positive integer
    // when the subscription actually has a selling price configured.
    const clientShownPrice = Number(priceSnapshot);
    if (Number.isFinite(clientShownPrice) && clientShownPrice < 0) {
      return res.status(400).json({ error: 'Invalid price' });
    }

    // Reject custom-type subs — the CustomFlow is a request, not a purchase,
    // and doesn't use this cart.
    if (sub.type === 'custom') {
      return res.status(400).json({ error: 'Custom subscriptions use the request flow, not the cart' });
    }

    const item = {
      id: crypto.randomUUID(),
      username,
      subscriptionId,
      subscriptionName: sub.name,
      subscriptionType: sub.type,
      screens: screensValue,
      durationType: duration,
      months: totalMonths,
      days: totalDays,
      sameAccount: isNetflix ? !!sameAccount : false,
      specificScreenId: isNetflix && specificScreenId ? String(specificScreenId) : null,
      email: (email || '').toString().trim().slice(0, 200),
      // Display-only price. Real price is recomputed at checkout.
      priceSnapshot: Number.isFinite(clientShownPrice) ? clientShownPrice : 0,
      createdAt: new Date(),
    };
    await subscriptionCartCollection.insertOne(item);
    const items = await subscriptionCartCollection.find({ username }).sort({ createdAt: 1 }).toArray();
    res.json(items);
  } catch (err) {
    console.error('POST /api/subscription-cart failed:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/subscription-cart/:username/:itemId', requireSelfUserParam(), async (req, res) => {
  try {
    await subscriptionCartCollection.deleteOne({ id: req.params.itemId, username: req.params.username });
    const items = await subscriptionCartCollection.find({ username: req.params.username }).sort({ createdAt: 1 }).toArray();
    res.json(items);
  } catch (err) {
    console.error('DELETE /api/subscription-cart failed:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Pay for every subscription in the cart at once. Order of operations:
//   1. Re-load the cart, re-derive every price from the live subscription
//      document (never the client's priceSnapshot).
//   2. Pre-compute an allocation plan for each item — this is a read-only
//      step so we can tell the customer the real total before charging.
//   3. Atomically deduct the total from the customer's credit balance.
//   4. For each item, atomically push the allocation to its account/screen.
//      If allocation fails at this stage (rare — slot got taken between
//      steps 2 and 4), the item falls back to the waiting list, matching
//      the single-purchase flow's behavior.
//   5. Log a single credit-history entry for the whole checkout.
//   6. Clear the cart.
// Any failure in steps 3 or 4 that can't fall back safely triggers an
// automatic refund of the credit total so the customer never pays for
// nothing.
app.post('/api/subscription-cart/:username/checkout', requireSelfUserParam(), rateLimit({ id: 'subscription-cart-checkout', limit: 10, windowMs: 15 * 60 * 1000 }), async (req, res) => {
  try {
    const { username } = req.params;
    const { purchaseId } = req.body || {};

    // Idempotency: a retried checkout with the same purchaseId just returns
    // the already-processed state — never charges twice.
    const idemKey = purchaseId ? `subscription-cart-checkout:${username}:${purchaseId}` : null;
    const claimed = await claimIdempotencyKey(idemKey);
    if (!claimed) {
      const existing = await usersCollection.findOne({ username });
      return res.json({
        success: true,
        duplicate: true,
        newBalance: existing?.credits ?? null,
        items: [],
        charged: 0,
      });
    }

    const items = await subscriptionCartCollection.find({ username }).sort({ createdAt: 1 }).toArray();
    if (items.length === 0) {
      if (idemKey) await processedPurchasesCollection.deleteOne({ _id: idemKey });
      return res.status(400).json({ error: 'Your cart is empty' });
    }

    const user = await usersCollection.findOne({ username });
    if (!user) {
      if (idemKey) await processedPurchasesCollection.deleteOne({ _id: idemKey });
      return res.status(404).json({ error: 'User not found' });
    }

    // ── Step 1 + 2: recompute prices and allocation plans ────────────
    const planned = [];
    let total = 0;
    for (const item of items) {
      const sub = await subscriptionsCollection.findOne({ id: item.subscriptionId });
      if (!sub) {
        // Subscription was deleted after being added — drop the item.
        planned.push({ item, status: 'missing', reason: 'subscription_not_found' });
        continue;
      }
      let itemPrice = 0;
      if (sub.type === 'netflix') {
        const monthsForPricing = item.durationType === 'months'
          ? item.months
          : Math.max(1, Math.ceil((item.days || 30) / 30));
        itemPrice = getNetflixPriceServer(sub, item.screens, monthsForPricing);
      } else {
        const perMonth = Number(sub.sellingPrice) || 0;
        const monthsForPricing = item.durationType === 'months'
          ? item.months
          : Math.max(1, Math.ceil((item.days || 30) / 30));
        itemPrice = Math.round(perMonth * monthsForPricing);
      }
      if (!Number.isSafeInteger(itemPrice) || itemPrice <= 0) {
        planned.push({ item, status: 'unpriced', reason: 'no_price_configured', sub });
        continue;
      }
      const plan = computeAllocationPlan(sub, {
        screens: item.screens,
        sameAccount: item.sameAccount,
        specificScreenId: item.specificScreenId,
      }, username, user.whatsapp || '');
      planned.push({
        item,
        status: plan.waiting ? 'waiting' : 'ready',
        reason: plan.reason,
        sub,
        price: itemPrice,
        allocations: plan.allocations,
      });
      // Waiting items are still charged — same as the single-purchase flow.
      total += itemPrice;
    }

    if (!Number.isSafeInteger(total) || total < 0) {
      if (idemKey) await processedPurchasesCollection.deleteOne({ _id: idemKey });
      return res.status(400).json({ error: 'Invalid cart total' });
    }
    if (total === 0) {
      if (idemKey) await processedPurchasesCollection.deleteOne({ _id: idemKey });
      return res.status(400).json({ error: 'Nothing in your cart can be purchased right now — some items are no longer available.' });
    }

    // ── Step 3: atomic credits deduction ─────────────────────────────
    const charged = await usersCollection.findOneAndUpdate(
      { username, credits: { $gte: total } },
      { $inc: { credits: -total } },
      { returnDocument: 'after' }
    );
    const chargedUser = charged && charged.value !== undefined ? charged.value : charged;
    if (!chargedUser) {
      const current = await usersCollection.findOne({ username });
      if (idemKey) await processedPurchasesCollection.deleteOne({ _id: idemKey });
      return res.status(400).json({
        error: `You need RS ${total} in credits to check out this cart — you currently have RS ${current?.credits || 0}. Top up and try again.`
      });
    }

    // ── Step 4: allocate (or queue) each item ────────────────────────
    const results = [];
    let allocationFailureRequiresRefund = 0;
    const purchaseIdForCustomer = purchaseId || crypto.randomUUID();
    const now = new Date();
    const totalDaysForExpiry = (item) => item.durationType === 'months'
      ? item.months * 30
      : item.days;
    const expiryFor = (item) => {
      const e = new Date(now);
      e.setDate(e.getDate() + totalDaysForExpiry(item));
      return e.toISOString().split('T')[0];
    };

    for (const plan of planned) {
      if (plan.status === 'missing' || plan.status === 'unpriced') {
        results.push({ item: plan.item, status: plan.status, reason: plan.reason });
        continue;
      }

      const hasDemoHistory = !(user.hasDemoCredits || user.isDemo)
        ? !!(await creditHistoryCollection.findOne({ username: user.username, type: 'credit', isDemo: true }))
        : true;
      const isDemoCartCustomer = Boolean(user.hasDemoCredits || user.isDemo || hasDemoHistory);

      const customerPayload = {
        name: user.name || user.username,
        username: user.username,
        password: '',
        whatsapp: user.whatsapp || '',
        expiryDate: expiryFor(plan.item),
        months: plan.item.durationType === 'months' ? plan.item.months : 0,
        days: totalDaysForExpiry(plan.item),
        screens: plan.item.screens,
        email: plan.item.email || '',
        purchasedAt: now.toISOString(),
        isDemo: isDemoCartCustomer,
      };

      if (plan.status === 'waiting') {
        // No slot — still queued for admin fulfillment, exactly like the
        // single-purchase out-of-stock flow.
        try {
          await waitingCollection.insertOne({
            id: `waiting-${crypto.createHash('sha256').update(`${username}:${purchaseIdForCustomer}:${plan.item.subscriptionId}`).digest('hex').slice(0, 32)}`,
            subscriptionId: plan.item.subscriptionId,
            subscriptionName: plan.item.subscriptionName,
            isCustomRequest: false,
            name: user.name || user.username,
            username,
            whatsapp: user.whatsapp || '',
            months: plan.item.durationType === 'months' ? plan.item.months : 1,
            email: plan.item.email || '',
            paidWithCredits: true,
            creditsAmount: plan.price,
            fulfilled: false,
            purchasedAt: now.toISOString(),
            createdAt: now,
          });
          results.push({ item: plan.item, status: 'waiting', price: plan.price, reason: plan.reason });
        } catch (err) {
          console.error('Cart checkout: waiting entry failed:', err);
          results.push({ item: plan.item, status: 'waiting_save_failed', price: plan.price });
        }
        continue;
      }

      // Ready — attempt to allocate atomically. If it fails (slot taken
      // between the plan step and here), fall back to waiting.
      let allocated = false;
      const failedReasons = [];
      for (const alloc of plan.allocations) {
        const customerToInsert = {
          ...customerPayload,
          expiryDate: expiryFor(plan.item),
        };
        const updateResult = await subscriptionsCollection.updateOne(
          { id: plan.item.subscriptionId },
          { $push: { 'accounts.$[acc].screens.$[scr].customers': customerToInsert } },
          { arrayFilters: [{ 'acc.id': alloc.accountId }, { 'scr.id': alloc.screenId }] }
        );
        if (updateResult.matchedCount === 0 || updateResult.modifiedCount === 0) {
          failedReasons.push({ alloc, reason: 'slot_unavailable' });
          continue;
        }
        allocated = true;
        results.push({
          item: plan.item,
          status: 'allocated',
          price: plan.price,
          accountId: alloc.accountId,
          screenId: alloc.screenId,
          screenName: alloc.screenName,
        });
      }

      if (!allocated) {
        // Every planned allocation failed — treat as waiting.
        try {
          await waitingCollection.insertOne({
            id: `waiting-${crypto.createHash('sha256').update(`${username}:${purchaseIdForCustomer}:${plan.item.subscriptionId}:fallback`).digest('hex').slice(0, 32)}`,
            subscriptionId: plan.item.subscriptionId,
            subscriptionName: plan.item.subscriptionName,
            isCustomRequest: false,
            name: user.name || user.username,
            username,
            whatsapp: user.whatsapp || '',
            months: plan.item.durationType === 'months' ? plan.item.months : 1,
            email: plan.item.email || '',
            paidWithCredits: true,
            creditsAmount: plan.price,
            fulfilled: false,
            purchasedAt: now.toISOString(),
            createdAt: now,
          });
          results.push({ item: plan.item, status: 'waiting', price: plan.price, reason: 'alloc_failed' });
        } catch (err) {
          console.error('Cart checkout: fallback waiting entry failed:', err);
          allocationFailureRequiresRefund += plan.price;
          results.push({ item: plan.item, status: 'refund_pending', price: plan.price });
        }
      }
    }

    // ── Step 4b: refund any items that couldn't be allocated OR queued ──
    if (allocationFailureRequiresRefund > 0) {
      await usersCollection.updateOne({ username }, { $inc: { credits: allocationFailureRequiresRefund } });
      console.error(`Cart checkout: refunded ${allocationFailureRequiresRefund} credits due to un-allocatable items`);
    }

    // ── Step 5: credit history (single entry for the whole cart) ─────
    try {
      const chargedSoFar = total - allocationFailureRequiresRefund;
      if (chargedSoFar > 0) {
        await creditHistoryCollection.insertOne({
          id: crypto.randomUUID(),
          username,
          type: 'debit',
          amount: chargedSoFar,
          reason: `Purchased ${items.length} subscription${items.length === 1 ? '' : 's'} from cart`,
          purchaseId: purchaseIdForCustomer,
          balanceAfter: (await usersCollection.findOne({ username }))?.credits ?? null,
          createdAt: new Date(),
        });
      }
    } catch (err) {
      // Never fail the whole checkout over an accounting write.
      console.error('Cart checkout: credit history write failed:', err);
    }

    // ── Step 6: clear the cart ────────────────────────────────────────
    await subscriptionCartCollection.deleteMany({ username });

    const freshUser = await usersCollection.findOne({ username });
    res.json({
      success: true,
      charged: total - allocationFailureRequiresRefund,
      refunded: allocationFailureRequiresRefund,
      newBalance: freshUser?.credits ?? null,
      items: results,
    });
  } catch (err) {
    console.error('POST /api/subscription-cart/:username/checkout failed:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Users ----
app.post('/api/users/signup', rateLimit({ id: 'user-signup', limit: 5, windowMs: 60 * 60 * 1000 }), async (req, res) => {
  try {
    const { name, username, password, whatsapp } = req.body;
    if (!name || !username || !password || !whatsapp) {
      return res.status(400).json({ error: 'All fields required' });
    }
    // Mirrors the checklist shown on the sign-up form — enforced here too
    // since a request can always bypass the client-side UI.
    if (/\s/.test(username) || !/^[A-Za-z0-9]+$/.test(username)) {
      return res.status(400).json({ error: 'Username must not contain spaces or special characters' });
    }
    if (!/[A-Za-z]/.test(username)) {
      return res.status(400).json({ error: 'Username must include at least one letter — it can\'t be only numbers' });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters' });
    }
    if (!/^[A-Z]/.test(password)) {
      return res.status(400).json({ error: 'Password must start with a capital letter' });
    }
    if (!/[0-9]/.test(password)) {
      return res.status(400).json({ error: 'Password must contain at least 1 number' });
    }
    if (!/[^A-Za-z0-9]/.test(password)) {
      return res.status(400).json({ error: 'Password must contain at least 1 special character' });
    }
    if (password === username) {
      return res.status(400).json({ error: 'Password must be different from username' });
    }
    const reservedError = reservedUsernameError(username);
    if (reservedError) {
      return res.status(400).json({ error: reservedError });
    }
    // This check keeps its specific wording on purpose: it is a real UX need
    // on the signup form, and it only reveals whether one guessed username
    // exists. Every other existence check in this file is generic now (see
    // GET /api/users/:username).
    const existing = await usersCollection.findOne({ username });
    if (existing) {
      return res.status(400).json({ error: 'Username already exists' });
    }
    // One account per WhatsApp number — without this, the same person
    // could keep creating fresh accounts indefinitely.
    const existingWhatsapp = await usersCollection.findOne({ whatsapp });
    if (existingWhatsapp) {
      return res.status(400).json({ error: 'An account with this WhatsApp number already exists' });
    }
    const newUser = {
      name,
      username,
      password: encryptCustomerPassword(password),
      whatsapp,
      purchaseCount: 0,
      credits: 0,
      // Default portal appearance settings
      avatarStyle: 'default_boy', // or 'default_girl' if you add a gender field to signup later
      portalTheme: 'classic',
      createdAt: new Date()
    };
    await usersCollection.insertOne(newUser);
    res.json({ success: true, user: sanitizeUser(newUser), token: signToken({ u: newUser.username, r: 'user' }) });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/users/login', rateLimit({ id: 'user-login', limit: 10, windowMs: 15 * 60 * 1000, key: ipIdentifierOnly(req => req.body && req.body.username) }), async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await usersCollection.findOne({ username });
    if (!user || !verifyCustomerPassword(password, user.password)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    // Upgrade a legacy plain-text or scrypt-hashed password to reversible
    // encryption on first successful login — this is the only moment the
    // server ever has the real plaintext in hand to do that with.
    if (!isEncrypted(user.password)) {
      await usersCollection.updateOne({ username }, { $set: { password: encryptCustomerPassword(password) } });
    }
    res.json({ success: true, user: sanitizeUser(user), token: signToken({ u: user.username, r: 'user' }) });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Forgot-password step 1: verify identity by matching the WhatsApp number
// on file for this username. Numbers are compared after stripping spaces,
// dashes and a leading "+" so small formatting differences don't block a
// legitimate match. Never reveals whether the username itself exists.
const verifyWhatsappFailures = new Map();
const verifyWhatsappLocks = new Map();
app.post('/api/users/verify-whatsapp', rateLimit({ id: 'whatsapp-verify', limit: 5, windowMs: 15 * 60 * 1000, key: ipIdentifierOnly(req => req.body && req.body.username) }), async (req, res) => {
  try {
    const { username, whatsapp } = req.body;
    if (!username || !whatsapp) {
      return res.status(400).json({ error: 'Username and WhatsApp number are required' });
    }
    const usernameKey = String(username).trim().toLowerCase();
    const lockedUntil = verifyWhatsappLocks.get(usernameKey) || 0;
    if (lockedUntil > Date.now()) {
      res.set('Retry-After', String(Math.ceil((lockedUntil - Date.now()) / 1000)));
      return res.status(429).json({ error: 'Too many requests — please wait and try again.' });
    }
    const normalize = (n) => String(n || '').replace(/[\s\-()]/g, '').replace(/^\+/, '');
    const user = await usersCollection.findOne({ username });
    if (!user || normalize(user.whatsapp) !== normalize(whatsapp)) {
      const prior = verifyWhatsappFailures.get(usernameKey);
      const next = !prior || Date.now() - prior.startedAt >= 15 * 60 * 1000
        ? { count: 1, startedAt: Date.now() }
        : { ...prior, count: prior.count + 1 };
      verifyWhatsappFailures.set(usernameKey, next);
      if (next.count >= 5) verifyWhatsappLocks.set(usernameKey, Date.now() + 15 * 60 * 1000);
      return res.status(401).json({ success: false, error: 'That WhatsApp number does not match our records for this username.' });
    }
    verifyWhatsappFailures.delete(usernameKey);
    verifyWhatsappLocks.delete(usernameKey);
    res.json({ success: true, resetToken: await signResetToken(username) });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});


// ─── CUSTOMER PORTAL SETTINGS ──────────────────────────────────────
// Password changes are self-service but require the current password.
// WhatsApp stays read-only because it is the verified account identity.
const USERNAME_CHANGE_INTERVAL_MS = 30 * 24 * 60 * 60 * 1000;
// Names an ordinary signup or rename must never be able to take: a visitor
// registered as "admin" or "support" would impersonate staff in every
// customer list, review thread and chat that renders a username.
const RESERVED_USERNAMES = new Set([
  'admin', 'root', 'support', 'owner', 'system', 'help', 'official', 'staff', 'moderator', 'mod',
]);
function reservedUsernameError(username) {
  return RESERVED_USERNAMES.has(String(username || '').trim().toLowerCase())
    ? 'That username is not available — please choose another'
    : null;
}
function usernameValidationError(username) {
  const reservedError = reservedUsernameError(username);
  if (reservedError) return reservedError;
  if (!username || /\s/.test(username) || !/^[A-Za-z0-9]+$/.test(username)) return 'Username must not contain spaces or special characters';
  if (!/[A-Za-z]/.test(username)) return "Username must include at least one letter — it can't be only numbers";
  return null;
}
function passwordValidationError(password, username) {
  if (!password || password.length < 8) return 'Password must be at least 8 characters';
  if (!/^[A-Z]/.test(password)) return 'Password must start with a capital letter';
  if (!/[0-9]/.test(password)) return 'Password must contain at least 1 number';
  if (!/[^A-Za-z0-9]/.test(password)) return 'Password must contain at least 1 special character';
  if (password === username) return 'Password must be different from username';
  return null;
}
async function findCustomerSettingsUser(sessionUsername) {
  return usersCollection.findOne({ $or: [{ username: sessionUsername }, { previousUsernames: sessionUsername }] });
}
// Preserve every customer-facing reference during a rename so an approved
// request never strands purchases, credits, orders, carts, grants, or reviews.
async function migrateUsernameReferences(oldUsername, newUsername) {
  await Promise.all([
    subscriptionsCollection.updateMany({}, { $set: { 'accounts.$[].screens.$[].customers.$[cust].username': newUsername } }, { arrayFilters: [{ 'cust.username': oldUsername }] }),
    waitingCollection.updateMany({ username: oldUsername }, { $set: { username: newUsername } }),
    customGrantsCollection.updateMany({ username: oldUsername }, { $set: { username: newUsername } }),
    socialOrdersCollection.updateMany({ username: oldUsername }, { $set: { username: newUsername } }),
    cartCollection.updateMany({ username: oldUsername }, { $set: { username: newUsername } }),
    creditHistoryCollection.updateMany({ username: oldUsername }, { $set: { username: newUsername } }),
    reviewsCollection.updateMany({ username: oldUsername }, { $set: { username: newUsername } })
  ]);
}
app.get('/api/users/me/settings', requireUser, async (req, res) => {
  try {
    const user = await findCustomerSettingsUser(req.authUsername);
    if (!user) return res.status(404).json({ error: 'User not found' });
    const pending = await usernameChangeRequestsCollection.findOne({ oldUsername: user.username, status: 'pending' });
    const lastChangedAt = user.usernameLastChangedAt || null;
    const nextRequestAt = lastChangedAt ? new Date(new Date(lastChangedAt).getTime() + USERNAME_CHANGE_INTERVAL_MS) : null;
    res.json({
      username: user.username,
      whatsapp: user.whatsapp || '',
      usernameLastChangedAt: lastChangedAt,
      nextUsernameChangeRequestAt: nextRequestAt,
      canRequestUsernameChange: !pending && (!nextRequestAt || nextRequestAt <= new Date()),
      accountRenamed: user.username !== req.authUsername,
      pendingUsernameChange: pending ? { id: pending.id, oldUsername: pending.oldUsername, requestedUsername: pending.requestedUsername, requestedAt: pending.requestedAt } : null
    });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});
// Update portal appearance preferences (avatar and theme)
app.put('/api/users/:username/appearance', requireSelfUserParam(), async (req, res) => {
  try {
    const { avatarStyle, portalTheme } = req.body || {};
    const update = {};
    
    // Whitelist allowed values to prevent arbitrary string injection
    const ALLOWED_AVATARS = ['default_boy', 'default_girl', 'ninja', 'robot', 'cat'];
    const ALLOWED_THEMES = ['classic', 'hellokitty', 'spiderman', 'cod', 'ben10'];
    
    if (avatarStyle !== undefined) {
      if (!ALLOWED_AVATARS.includes(avatarStyle)) return res.status(400).json({ error: 'Invalid avatar style' });
      update.avatarStyle = avatarStyle;
    }
    if (portalTheme !== undefined) {
      if (!ALLOWED_THEMES.includes(portalTheme)) return res.status(400).json({ error: 'Invalid portal theme' });
      update.portalTheme = portalTheme;
    }

    if (Object.keys(update).length === 0) return res.status(400).json({ error: 'Nothing to update' });

    await usersCollection.updateOne({ username: req.params.username }, { $set: update });
    const updatedUser = await usersCollection.findOne({ username: req.params.username });
    
    res.json({ success: true, user: sanitizeUser(updatedUser) });
  } catch (err) {
    console.error('PUT /api/users/:username/appearance failed:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/users/me/password', requireUser, rateLimit({ id: 'change-password', limit: 8, windowMs: 15 * 60 * 1000 }), async (req, res) => {
  try {
    const user = await findCustomerSettingsUser(req.authUsername);
    if (!user) return res.status(404).json({ error: 'User not found' });
    if (user.username !== req.authUsername) return res.status(409).json({ error: 'Your username was changed. Please sign in again with the approved username first.' });
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !verifyCustomerPassword(currentPassword, user.password)) return res.status(401).json({ error: 'Your current password is incorrect' });
    const validationError = passwordValidationError(newPassword, user.username);
    if (validationError) return res.status(400).json({ error: validationError });
    if (verifyCustomerPassword(newPassword, user.password)) return res.status(400).json({ error: 'New password must be different from your current password' });
    await usersCollection.updateOne({ _id: user._id }, { $set: { password: encryptCustomerPassword(newPassword), passwordChangedAt: new Date() } });
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});
app.post('/api/users/me/username-change-requests', requireUser, rateLimit({ id: 'username-change', limit: 5, windowMs: 24 * 60 * 60 * 1000 }), async (req, res) => {
  try {
    const user = await findCustomerSettingsUser(req.authUsername);
    if (!user) return res.status(404).json({ error: 'User not found' });
    if (user.username !== req.authUsername) return res.status(409).json({ error: 'Your username was changed. Please sign in again with the approved username first.' });
    const requestedUsername = String((req.body || {}).username || '').trim();
    if (requestedUsername === user.username) return res.status(400).json({ error: 'Choose a different username' });
    const validationError = usernameValidationError(requestedUsername);
    if (validationError) return res.status(400).json({ error: validationError });
    const lastChangedAt = user.usernameLastChangedAt;
    const nextRequestAt = lastChangedAt && new Date(new Date(lastChangedAt).getTime() + USERNAME_CHANGE_INTERVAL_MS);
    if (nextRequestAt && nextRequestAt > new Date()) {
      const daysLeft = Math.ceil((nextRequestAt.getTime() - Date.now()) / (24 * 60 * 60 * 1000));
      return res.status(429).json({ error: `You can change your username once every 30 days. Try again in ${daysLeft} day${daysLeft === 1 ? '' : 's'}.`, nextRequestAt });
    }
    const clash = await usersCollection.findOne({ username: requestedUsername });
    if (clash) return res.status(409).json({ error: 'That username is already taken' });
    const now = new Date();
    const pending = await usernameChangeRequestsCollection.findOne({ oldUsername: user.username, status: 'pending' });
    if (pending) {
      await usernameChangeRequestsCollection.updateOne({ id: pending.id, status: 'pending' }, { $set: { requestedUsername, requestedAt: now, whatsapp: user.whatsapp || '' } });
      return res.json({ success: true, request: { ...pending, requestedUsername, requestedAt: now, whatsapp: user.whatsapp || '' } });
    }
    const request = { id: crypto.randomUUID(), oldUsername: user.username, requestedUsername, userId: String(user._id), whatsapp: user.whatsapp || '', status: 'pending', requestedAt: now };
    await usernameChangeRequestsCollection.insertOne(request);
    res.status(201).json({ success: true, request });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});
app.get('/api/admin/username-change-requests', requireAccess('users', 'manageUsername'), async (req, res) => {
  try { res.json(await usernameChangeRequestsCollection.find({ status: 'pending' }).sort({ requestedAt: 1 }).toArray()); }
   catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});
app.post('/api/admin/username-change-requests/:id/approve', requireAccess('users', 'manageUsername'), async (req, res) => {
  try {
    const claimResult = await usernameChangeRequestsCollection.findOneAndUpdate({ id: req.params.id, status: 'pending' }, { $set: { status: 'processing', processingAt: new Date() } }, { returnDocument: 'after' });
    const request = claimResult && claimResult.value !== undefined ? claimResult.value : claimResult;
    if (!request) return res.status(404).json({ error: 'This request is no longer pending' });
    const user = await usersCollection.findOne({ username: request.oldUsername });
    if (!user) {
      await usernameChangeRequestsCollection.updateOne({ id: request.id }, { $set: { status: 'cancelled', reviewedAt: new Date(), reviewNote: 'The original username no longer exists.' } });
      return res.status(409).json({ error: 'The customer account has changed since this request was made.' });
    }
    const clash = await usersCollection.findOne({ username: request.requestedUsername });
    if (clash) {
      await usernameChangeRequestsCollection.updateOne({ id: request.id, status: 'processing' }, { $set: { status: 'pending' }, $unset: { processingAt: '' } });
      return res.status(409).json({ error: 'That requested username is now taken.' });
    }
    const now = new Date();
    try {
      const moved = await usersCollection.updateOne({ _id: user._id, username: request.oldUsername }, { $set: { username: request.requestedUsername, usernameLastChangedAt: now }, $addToSet: { previousUsernames: request.oldUsername } });
      if (moved.matchedCount === 0) throw new Error('The customer account changed before approval could finish.');
      await migrateUsernameReferences(request.oldUsername, request.requestedUsername);
      const reviewer = getAuth(req);
      await usernameChangeRequestsCollection.updateOne({ id: request.id }, { $set: { status: 'approved', approvedAt: now, reviewedAt: now, reviewedBy: reviewer?.u || 'admin' }, $unset: { processingAt: '' } });
      res.json({ success: true, newUsername: request.requestedUsername });
    } catch (err) {
      await usernameChangeRequestsCollection.updateOne({ id: request.id, status: 'processing' }, { $set: { status: 'pending' }, $unset: { processingAt: '' } });
      throw err;
    }
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});
app.post('/api/admin/username-change-requests/:id/reject', requireAccess('users', 'manageUsername'), async (req, res) => {
  try {
    const result = await usernameChangeRequestsCollection.findOneAndUpdate({ id: req.params.id, status: 'pending' }, { $set: { status: 'rejected', reviewedAt: new Date(), reviewedBy: getAuth(req)?.u || 'admin' } }, { returnDocument: 'after' });
    const request = result && result.value !== undefined ? result.value : result;
    if (!request) return res.status(404).json({ error: 'This request is no longer pending' });
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.get('/api/users', requireAccess('users'), async (req, res) => {
  try {
    const users = await usersCollection.find({}).toArray();
    const sanitized = users.map(u => {
      const { password, ...rest } = u;
      return rest;
    });
    res.json(sanitized);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.get('/api/users/:username', async (req, res) => {
  try {
    const user = await usersCollection.findOne({ username: req.params.username });
    const auth = getAuth(req);
    const isOwner = !!(auth && auth.r === 'user' && user && auth.u === user.username);
    const isAdmin = !!(auth && auth.r === 'admin');
    // One uniform 401 for "no such user" AND "not allowed to see this one".
    // A 404-for-missing / 200-for-existing pair (or any other difference
    // between the two answers) would let anyone enumerate which usernames
    // exist just by watching status codes.
    if (!user || (!isOwner && !isAdmin)) {
      return res.status(401).json({ error: 'Not authorized' });
    }

    // The encrypted password blob never leaves the server's key domain, not
    // even to the account that owns it.
    const { password: storedPassword, ...safeUser } = user;

    if (isAdmin) {
      // Only the admin gets the decrypted plaintext — a genuine operational
      // need (the Credentials view). If it cannot be decrypted (e.g. the
      // account predates reversible encryption and is still a one-way scrypt
      // hash), say so explicitly instead of handing back the unusable hash
      // as if it were a password.
      const decrypted = decryptCustomerPassword(storedPassword);
      return res.json({ ...safeUser, password: decrypted, passwordAvailable: decrypted !== null });
    }

    // Customer viewing their own profile: shape unchanged, no password field
    // with a usable value in it. They already know their password — echoing
    // it back only creates a leak surface (Network tab, extensions, error
    // reporters).
    res.json({ ...safeUser, password: null, passwordAvailable: false });
  } catch (err) {
    console.error('GET /api/users/:username failed:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/users/:username/incrementPurchase', requireSelfOrAdminParam(), async (req, res) => {
  try {
    const result = await usersCollection.updateOne(
      { username: req.params.username },
      { $inc: { purchaseCount: 1 } }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    const updated = await usersCollection.findOne({ username: req.params.username });
    res.json(sanitizeUser(updated));
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/users/:username/addCredits', requireAccess('users', 'addCredits'), async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const { reason, isDemo } = req.body;
    const isDemoFlag = Boolean(isDemo);
    if (!Number.isSafeInteger(amount) || amount <= 0) {
      return res.status(400).json({ error: 'Invalid amount' });
    }
    const updateOp = isDemoFlag
      ? { $inc: { credits: amount }, $set: { hasDemoCredits: true, isDemo: true } }
      : { $inc: { credits: amount } };
    const result = await usersCollection.findOneAndUpdate(
      { username: req.params.username },
      updateOp,
      { returnDocument: 'after' }
    );
    const updated = result && result.value !== undefined ? result.value : result;
    if (!updated) {
      return res.status(404).json({ error: 'User not found' });
    }
    // Keep a record of every credit change so the customer (and admin) can
    // see a full history: when credits were added, when they were used,
    // and on what.
    await creditHistoryCollection.insertOne({
      id: crypto.randomUUID(),
      username: req.params.username,
      type: 'credit',
      amount: amount,
      reason: reason || (isDemoFlag ? 'Demo credits added by admin' : 'Credits added by admin'),
      isDemo: isDemoFlag,
      balanceAfter: updated.credits,
      createdAt: new Date()
    });
    res.json(sanitizeUser(updated));
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Full credit history for a customer: every add and every spend, with the
// date/time and what it was for, newest first.
app.get('/api/users/:username/credit-history', requireSelfOrAccess('users', undefined), async (req, res) => {
  try {
    const list = await creditHistoryCollection
      .find({ username: req.params.username })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(list);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Atomic credit deduction. The find-then-update version of this used to
// check `user.credits < amount` and THEN write the decrement as a second,
// separate step — if two purchase requests landed close together (e.g. a
// double-tapped purchase button) they could both read the same starting
// balance, both pass the check, and both deduct, pushing credits negative
// and letting a purchase go through without really being paid for. Doing
// the check and the decrement in a single findOneAndUpdate makes it
// impossible for two concurrent requests to both succeed against the same
// balance.
app.post('/api/users/:username/deductCredits', requireSelfOrAccess('users', 'addCredits'), async (req, res) => {
  try {
    let { purchaseId, reason, subscriptionId, months, screens, dealId, socialServiceId, socialPlatformId, socialVariationId, quantity } = req.body;
    let amount = Number(req.body.amount);
    const auth = getAuth(req);
    if (auth && auth.r === 'user' && !purchaseId) {
      return res.status(400).json({ error: 'A purchase reference is required' });
    }
    if (auth && auth.r === 'user' && !subscriptionId && !dealId && !socialServiceId) {
      return res.status(400).json({ error: 'Choose a valid subscription or service before spending credits' });
    }

    // For a real purchase, never trust the credit amount the browser sends —
    // always recompute it here from the subscription's (or deal's) actual
    // current price in the database. The client only sends subscriptionId/
    // months/screens (or dealId) to identify WHAT was bought; the server
    // decides WHAT IT COSTS. This closes two problems at once: a customer's
    // browser showing a stale/out-of-date price (e.g. after the admin
    // changes it) can no longer result in under-charging, and nobody can
    // tamper with the request to pay less than the real price.
    // Admin's manual credit adjustments (add/deduct from the Users tab)
    // pass neither subscriptionId nor dealId, so they keep using the raw
    // `amount` exactly as before.
    if (subscriptionId) {
      const sub = await subscriptionsCollection.findOne({ id: subscriptionId });
      if (!sub) return res.status(404).json({ error: 'Subscription not found' });
      const totalMonths = Number(months) || 1;
      // Netflix is sold by screen count too, with its own bulk-discount
      // tables (see getNetflixPriceServer) — a plain perMonth × months
      // rate would silently undercharge anyone buying more than 1 screen.
      amount = sub.type === 'netflix'
        ? getNetflixPriceServer(sub, screens, totalMonths)
        : Math.round((Number(sub.sellingPrice) || 0) * totalMonths);
    } else if (dealId) {
      const deal = await dealsCollection.findOne({ id: dealId });
      if (!deal) return res.status(404).json({ error: 'Deal not found' });
      if (!deal.active) return res.status(400).json({ error: 'This deal is no longer available' });
      amount = Number(deal.discountPrice) || 0;
    } else if (socialServiceId) {
      try {
        const priced = await getSocialServicePrice(socialPlatformId, socialServiceId, socialVariationId, quantity);
        amount = priced.price;
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }
    }

    if (!Number.isSafeInteger(amount) || amount <= 0) {
      return res.status(400).json({ error: 'Invalid amount' });
    }

    // If this exact purchase already deducted credits (e.g. the request
    // arrived twice), just return the user's current data instead of
    // deducting a second time.
    const key = purchaseId ? `credits:${req.params.username}:${purchaseId}` : null;
    const claimed = await claimIdempotencyKey(key);
    if (!claimed) {
      const existing = await usersCollection.findOne({ username: req.params.username });
      if (!existing) return res.status(404).json({ error: 'User not found' });
      const { password, ...rest } = existing;
      return res.json(rest);
    }

    const result = await usersCollection.findOneAndUpdate(
      { username: req.params.username, credits: { $gte: amount } },
      { $inc: { credits: -amount } },
      { returnDocument: 'after' }
    );
    const updated = result && result.value !== undefined ? result.value : result;
    if (!updated) {
      const user = await usersCollection.findOne({ username: req.params.username });
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      if (!user) return res.status(404).json({ error: 'User not found' });
      return res.status(400).json({ error: 'Insufficient credits' });
    }
    try {
      await creditHistoryCollection.insertOne({
        id: crypto.randomUUID(),
        username: req.params.username,
        type: 'debit',
        amount: amount,
        reason: reason || 'Credits used for a purchase',
        purchaseId: purchaseId || null,
        balanceAfter: updated.credits,
        createdAt: new Date()
      });
    } catch (historyError) {
      await usersCollection.updateOne({ username: req.params.username }, { $inc: { credits: amount } });
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      throw historyError;
    }
    res.json(sanitizeUser(updated));
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Delete a user account (login credentials only — their existing purchased
// subscription entries are left untouched; remove those separately if needed).
app.delete('/api/users/:username', requireAccess('users', 'delete'), async (req, res) => {
  try {
    const result = await usersCollection.deleteOne({ username: req.params.username });
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Edit a user's username/password/whatsapp/credits. If the username changes,
// every existing purchase record under the old username is atomically renamed
// to the new one so the customer doesn't lose access to their portal.
app.put('/api/users/:username', async (req, res) => {
  try {
    const oldUsername = req.params.username;
    const { username: newUsername, password, whatsapp, credits, resetToken } = req.body;

    const auth = getAuth(req);
    const authorized = (auth && auth.r === 'admin') || await verifyResetTokenAsync(resetToken, oldUsername);
    if (!authorized) {
      return res.status(401).json({ error: 'Not authorized to modify this account' });
    }

    const existingUser = await usersCollection.findOne({ username: oldUsername });
    if (!existingUser) return res.status(404).json({ error: 'User not found' });

    if (newUsername && newUsername !== oldUsername) {
      const renameError = usernameValidationError(newUsername);
      if (renameError) return res.status(400).json({ error: renameError });
      const clash = await usersCollection.findOne({ username: newUsername });
      if (clash) return res.status(400).json({ error: 'That username is already taken' });
    }

    const update = {};
    if (newUsername !== undefined && newUsername !== '') update.username = newUsername;
    if (password !== undefined && password !== '') update.password = encryptCustomerPassword(password);
    if (whatsapp !== undefined) update.whatsapp = whatsapp;
    if (credits !== undefined) update.credits = credits;

    const isUsernameChange = !!(newUsername && newUsername !== oldUsername);
    if (Object.keys(update).length > 0) {
      const operations = { $set: update };
      if (isUsernameChange) operations.$addToSet = { previousUsernames: oldUsername };
      await usersCollection.updateOne({ username: oldUsername }, operations);
    }

    if (isUsernameChange) await migrateUsernameReferences(oldUsername, newUsername);

    // Now that the change this token authorized has actually been applied,
    // burn it: a single-use reset token cannot be replayed even though the
    // raw token string may still be sitting in a browser or a log somewhere.
    // Admin-authenticated edits carry no token and need no burning.
    if (!(auth && auth.r === 'admin') && resetToken) await consumeResetTokenAsync(resetToken);

    const finalUsername = (newUsername && newUsername !== oldUsername) ? newUsername : oldUsername;
    const updated = await usersCollection.findOne({ username: finalUsername });
    const { password: pw, ...sanitized } = updated;
    res.json(sanitized);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Deals ----
app.get('/api/deals', async (req, res) => {
  try {
    const deals = await dealsCollection.find({}).toArray();
    res.json(deals);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.get('/api/deals/active', async (req, res) => {
  try {
    const deals = await dealsCollection.find({ active: true }).toArray();
    res.json(deals);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/deals', requireAccess('deals', 'add'), async (req, res) => {
  try {
    const { id, subscriptionIds, title, description, actualPrice, discountPrice, active,
      socialPlatformId, socialPlatformName, socialServiceId, socialServiceName, socialQuantity } = req.body;
    const isSocialDeal = !!socialServiceId;
    if (!id || !title || actualPrice == null || discountPrice == null) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    if (!isSocialDeal && (!subscriptionIds || !subscriptionIds.length)) {
      return res.status(400).json({ error: 'Select at least one subscription, or a social media service' });
    }
    if (isSocialDeal && (!socialQuantity || Number(socialQuantity) <= 0)) {
      return res.status(400).json({ error: 'Enter a quantity for the social media deal' });
    }
    const existing = await dealsCollection.findOne({ id });
    if (existing) {
      return res.status(400).json({ error: 'Deal id already exists' });
    }
    const newDeal = {
      id,
      subscriptionIds: isSocialDeal ? [] : subscriptionIds,
      title,
      description: description || '',
      actualPrice,
      discountPrice,
      active: active !== undefined ? active : true,
      // A social-media deal is a fixed package (e.g. "1000 Instagram
      // Followers") at a flat discount price — unlike the normal
      // per-1000 pricing customers pick a quantity for themselves — so it
      // carries its own quantity here instead of asking the customer.
      socialPlatformId: isSocialDeal ? socialPlatformId : '',
      socialPlatformName: isSocialDeal ? (socialPlatformName || '') : '',
      socialServiceId: isSocialDeal ? socialServiceId : '',
      socialServiceName: isSocialDeal ? (socialServiceName || '') : '',
      socialQuantity: isSocialDeal ? Number(socialQuantity) : 0,
      createdAt: new Date()
    };
    await dealsCollection.insertOne(newDeal);
    res.json(newDeal);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/deals/:id', requireAccess('deals', 'edit'), async (req, res) => {
  try {
    const { subscriptionIds, title, description, actualPrice, discountPrice, active,
      socialPlatformId, socialPlatformName, socialServiceId, socialServiceName, socialQuantity } = req.body;
    const update = {};
    if (subscriptionIds !== undefined) update.subscriptionIds = subscriptionIds;
    if (title !== undefined) update.title = title;
    if (description !== undefined) update.description = description;
    if (actualPrice !== undefined) update.actualPrice = actualPrice;
    if (discountPrice !== undefined) update.discountPrice = discountPrice;
    if (active !== undefined) update.active = active;
    if (socialPlatformId !== undefined) update.socialPlatformId = socialPlatformId;
    if (socialPlatformName !== undefined) update.socialPlatformName = socialPlatformName;
    if (socialServiceId !== undefined) update.socialServiceId = socialServiceId;
    if (socialServiceName !== undefined) update.socialServiceName = socialServiceName;
    if (socialQuantity !== undefined) update.socialQuantity = Number(socialQuantity) || 0;
    const result = await dealsCollection.updateOne(
      { id: req.params.id },
      { $set: update }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Deal not found' });
    }
    const updated = await dealsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/deals/:id', requireAccess('deals', 'delete'), async (req, res) => {
  try {
    const result = await dealsCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'Deal not found' });
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ─── SOCIAL MEDIA SERVICES ────────────────────────────────────
// A "platform" (Instagram, TikTok, etc) holds a list of "services"
// (Followers, Likes, Comments...) each priced per 1000 units, and each
// declaring which inputs it needs from the customer (account link and/or
// video link — a service can require either, both, or neither).
app.get('/api/social-services', async (req, res) => {
  try {
    const platforms = await socialServicesCollection.find({}).toArray();
    res.json(platforms);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/social-services', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const { id, name, icon, logo, description } = req.body;
    if (!id || !name) return res.status(400).json({ error: 'Platform name is required' });
    const existing = await socialServicesCollection.findOne({ id });
    if (existing) return res.status(400).json({ error: 'Platform id already exists' });
    const platform = { id, name, icon: icon || '', logo: logo || '', description: description || '', services: [], createdAt: new Date() };
    await socialServicesCollection.insertOne(platform);
    res.json(platform);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/social-services/:id', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const { name, icon, logo, description } = req.body;
    const update = {};
    if (name !== undefined) update.name = name;
    if (icon !== undefined) update.icon = icon;
    if (logo !== undefined) update.logo = logo;
    if (description !== undefined) update.description = description;
    const result = await socialServicesCollection.updateOne({ id: req.params.id }, { $set: update });
    if (result.matchedCount === 0) return res.status(404).json({ error: 'Platform not found' });
    const updated = await socialServicesCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/social-services/:id', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const result = await socialServicesCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) return res.status(404).json({ error: 'Platform not found' });
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// A service's requiredFields is a subset of ['accountLink','videoLink'] —
// whatever's listed there is what the customer gets asked for before they
// can send the order.
app.post('/api/social-services/:id/services', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const { name, costPrice, sellingPrice, requiredFields } = req.body;
    if (!name) return res.status(400).json({ error: 'Service name is required' });
    const platform = await socialServicesCollection.findOne({ id: req.params.id });
    if (!platform) return res.status(404).json({ error: 'Platform not found' });
    const service = {
      id: Date.now().toString(),
      name,
      costPrice: costPrice || 0,
      sellingPrice: sellingPrice || 0,
      requiredFields: Array.isArray(requiredFields) ? requiredFields.filter(f => ['accountLink', 'videoLink'].includes(f)) : [],
      active: true
    };
    await socialServicesCollection.updateOne({ id: req.params.id }, { $push: { services: service } });
    const updated = await socialServicesCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/social-services/:id/services/:serviceId', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const { name, costPrice, sellingPrice, requiredFields, active } = req.body;
    const platform = await socialServicesCollection.findOne({ id: req.params.id });
    if (!platform) return res.status(404).json({ error: 'Platform not found' });
    const services = (platform.services || []).map(s => {
      if (s.id !== req.params.serviceId) return s;
      return {
        ...s,
        name: name !== undefined ? name : s.name,
        costPrice: costPrice !== undefined ? costPrice : s.costPrice,
        sellingPrice: sellingPrice !== undefined ? sellingPrice : s.sellingPrice,
        requiredFields: requiredFields !== undefined ? requiredFields.filter(f => ['accountLink', 'videoLink'].includes(f)) : s.requiredFields,
        active: active !== undefined ? active : s.active
      };
    });
    await socialServicesCollection.updateOne({ id: req.params.id }, { $set: { services } });
    const updated = await socialServicesCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/social-services/:id/services/:serviceId', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const platform = await socialServicesCollection.findOne({ id: req.params.id });
    if (!platform) return res.status(404).json({ error: 'Platform not found' });
    const services = (platform.services || []).filter(s => s.id !== req.params.serviceId);
    await socialServicesCollection.updateOne({ id: req.params.id }, { $set: { services } });
    const updated = await socialServicesCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// A service can optionally have "variations" — sub-types the customer
// picks after choosing the service itself (e.g. a Followers service might
// offer Lifetime Warranty / Non-Refill / 6 Month Warranty variations, each
// with its own price and required link). Services with no variations keep
// working exactly as before, priced and ordered directly.
app.post('/api/social-services/:id/services/:serviceId/variations', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const { name, costPrice, sellingPrice, requiredFields } = req.body;
    if (!name) return res.status(400).json({ error: 'Variation name is required' });
    const platform = await socialServicesCollection.findOne({ id: req.params.id });
    if (!platform) return res.status(404).json({ error: 'Platform not found' });
    const service = (platform.services || []).find(s => s.id === req.params.serviceId);
    if (!service) return res.status(404).json({ error: 'Service not found' });
    const variation = {
      id: Date.now().toString(),
      name,
      costPrice: costPrice || 0,
      sellingPrice: sellingPrice || 0,
      requiredFields: Array.isArray(requiredFields) ? requiredFields.filter(f => ['accountLink', 'videoLink'].includes(f)) : [],
      active: true
    };
    const services = platform.services.map(s => s.id === req.params.serviceId
      ? { ...s, variations: [...(s.variations || []), variation] }
      : s);
    await socialServicesCollection.updateOne({ id: req.params.id }, { $set: { services } });
    const updated = await socialServicesCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/social-services/:id/services/:serviceId/variations/:variationId', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const { name, costPrice, sellingPrice, requiredFields, active } = req.body;
    const platform = await socialServicesCollection.findOne({ id: req.params.id });
    if (!platform) return res.status(404).json({ error: 'Platform not found' });
    const services = (platform.services || []).map(s => {
      if (s.id !== req.params.serviceId) return s;
      const variations = (s.variations || []).map(v => {
        if (v.id !== req.params.variationId) return v;
        return {
          ...v,
          name: name !== undefined ? name : v.name,
          costPrice: costPrice !== undefined ? costPrice : v.costPrice,
          sellingPrice: sellingPrice !== undefined ? sellingPrice : v.sellingPrice,
          requiredFields: requiredFields !== undefined ? requiredFields.filter(f => ['accountLink', 'videoLink'].includes(f)) : v.requiredFields,
          active: active !== undefined ? active : v.active
        };
      });
      return { ...s, variations };
    });
    await socialServicesCollection.updateOne({ id: req.params.id }, { $set: { services } });
    const updated = await socialServicesCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/social-services/:id/services/:serviceId/variations/:variationId', requireAccess('social', 'manageServices'), async (req, res) => {
  try {
    const platform = await socialServicesCollection.findOne({ id: req.params.id });
    if (!platform) return res.status(404).json({ error: 'Platform not found' });
    const services = (platform.services || []).map(s => s.id === req.params.serviceId
      ? { ...s, variations: (s.variations || []).filter(v => v.id !== req.params.variationId) }
      : s);
    await socialServicesCollection.updateOne({ id: req.params.id }, { $set: { services } });
    const updated = await socialServicesCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ─── SOCIAL MEDIA ORDERS ──────────────────────────────────────
// Customers don't need an account to order — same as the rest of the
// site's WhatsApp-driven flow, this just also keeps a record the admin
// can see and track from the dashboard.
app.get('/api/social-orders', requireAccess('social'), async (req, res) => {
  try {
    const orders = await socialOrdersCollection.find({}).sort({ createdAt: -1 }).toArray();
    res.json(orders);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/social-orders', rateLimit({ id: 'social-orders', limit: 10, windowMs: 60 * 60 * 1000 }), async (req, res) => {
  try {
    const { platformId, platformName, serviceId, serviceName, quantity, accountLink, videoLink, name, whatsapp, price, dealId } = req.body;
    let { username } = req.body;
    const auth = getAuth(req);
    if (auth && auth.r === 'user' && username && auth.u !== username) {
      return res.status(403).json({ error: 'You can only place an order for your own account' });
    }
    if (auth && auth.r === 'user') username = auth.u;
    if (!platformName || !serviceName || !quantity || !whatsapp) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    const order = {
      id: Date.now().toString(),
      platformId: platformId || '',
      platformName,
      serviceId: serviceId || '',
      serviceName,
      quantity: Number(quantity) || 0,
      accountLink: accountLink || '',
      videoLink: videoLink || '',
      name: name || '',
      username: username || '',
      whatsapp,
      price: Number(price) || 0,
      dealId: dealId || '',
      status: 'pending',
      createdAt: new Date()
    };
    await socialOrdersCollection.insertOne(order);
    res.json(order);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// A logged-in customer's own order history — both "in process" (pending)
// and "successfully purchased" (completed) social media orders — shown in
// their Cart / My Orders tab.
app.get('/api/social-orders/user/:username', requireSelfOrAdminParam(), async (req, res) => {
  try {
    const orders = await socialOrdersCollection.find({ username: req.params.username }).sort({ createdAt: -1 }).toArray();
    res.json(orders);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/social-orders/:id', requireAccess('social', 'manageOrders'), async (req, res) => {
  try {
    const { status } = req.body;
    const update = {};
    if (status !== undefined) update.status = status;
    const result = await socialOrdersCollection.updateOne({ id: req.params.id }, { $set: update });
    if (result.matchedCount === 0) return res.status(404).json({ error: 'Order not found' });
    const updated = await socialOrdersCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/social-orders/:id', requireAccess('social', 'manageOrders'), async (req, res) => {
  try {
    const result = await socialOrdersCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) return res.status(404).json({ error: 'Order not found' });
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ─── SOCIAL MEDIA CART ─────────────────────────────────────────
// A social media service on its own is often cheaper than our Rs 300
// minimum order amount, so customers add services to a cart (one or more
// platforms/services) and only pay once the cart total clears Rs 300.
const MIN_CART_PURCHASE = 300;

app.get('/api/cart/:username', requireSelfUserParam(), async (req, res) => {
  try {
    const items = await cartCollection.find({ username: req.params.username }).sort({ createdAt: 1 }).toArray();
    res.json(items);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/cart', rateLimit({ id: 'cart-add', limit: 30, windowMs: 60 * 60 * 1000 }), requireSelfUserBody(), async (req, res) => {
  try {
    const { username, platformId, serviceId, quantity, accountLink, videoLink, variationId } = req.body;
    if (!username || !platformId || !serviceId || !quantity) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    let priced;
    try {
      priced = await getSocialServicePrice(platformId, serviceId, variationId, quantity);
    } catch (err) {
      return res.status(400).json({ error: err.message });
    }
    if (req.body.price !== undefined && Number(req.body.price) !== priced.price) {
      return res.status(409).json({ error: 'The service price has changed. Refresh and try again.' });
    }
    const item = {
      id: Date.now().toString(),
      username,
      platformId: platformId || '',
      platformName: priced.platform.name,
      serviceId: serviceId || '',
      serviceName: priced.service.name + (variationId ? ` - ${(priced.service.variations || []).find(v => v.id === variationId).name}` : ''),
      variationId: variationId || '',
      quantity: Number(quantity) || 0,
      accountLink: accountLink || '',
      videoLink: videoLink || '',
      price: priced.price,
      createdAt: new Date()
    };
    await cartCollection.insertOne(item);
    const items = await cartCollection.find({ username }).sort({ createdAt: 1 }).toArray();
    res.json(items);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/cart/:username/:itemId', requireSelfUserParam(), async (req, res) => {
  try {
    await cartCollection.deleteOne({ id: req.params.itemId, username: req.params.username });
    const items = await cartCollection.find({ username: req.params.username }).sort({ createdAt: 1 }).toArray();
    res.json(items);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Pay for everything currently in the cart in one go — deducts the combined
// total from credits, files a waiting/fulfillment entry and an order record
// per item (same as a direct social order), then empties the cart.
app.post('/api/cart/:username/checkout', requireSelfUserParam(), async (req, res) => {
  try {
    const { username } = req.params;
    const { purchaseId } = req.body;
    const items = await cartCollection.find({ username }).sort({ createdAt: 1 }).toArray();
    if (!items.length) return res.status(400).json({ error: 'Your cart is empty' });

    const total = items.reduce((sum, it) => sum + (Number(it.price) || 0), 0);
    if (total < MIN_CART_PURCHASE) {
      return res.status(400).json({ error: `Minimum purchase amount is Rs ${MIN_CART_PURCHASE} — add more services to your cart to checkout.` });
    }

    const key = purchaseId ? `cart-checkout:${username}:${purchaseId}` : null;
    const claimed = await claimIdempotencyKey(key);
    if (!claimed) {
      const existing = await usersCollection.findOne({ username });
      if (!existing) return res.status(404).json({ error: 'User not found' });
      return res.json(sanitizeUser(existing));
    }

    const result = await usersCollection.findOneAndUpdate(
      { username, credits: { $gte: total } },
      { $inc: { credits: -total } },
      { returnDocument: 'after' }
    );
    const updated = result && result.value !== undefined ? result.value : result;
    if (!updated) {
      const user = await usersCollection.findOne({ username });
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      if (!user) return res.status(404).json({ error: 'User not found' });
      return res.status(400).json({ error: 'Insufficient credits' });
    }

    await creditHistoryCollection.insertOne({
      id: crypto.randomUUID(),
      username,
      type: 'debit',
      amount: total,
      reason: 'Social media cart checkout',
      purchaseId: purchaseId || null,
      balanceAfter: updated.credits,
      createdAt: new Date()
    });

    const now = new Date();
    const waitingEntries = items.map(it => ({
      id: `${Date.now().toString()}${Math.random().toString(36).slice(2, 6)}`,
      subscriptionId: null,
      subscriptionName: `${it.platformName} - ${it.serviceName}`,
      isCustomRequest: false,
      name: updated.name || updated.username,
      username,
      whatsapp: updated.whatsapp || '',
      months: 1,
      email: '',
      paidWithCredits: true,
      creditsAmount: it.price,
      isSocialOrder: true,
      platformId: it.platformId || null,
      platformName: it.platformName,
      serviceId: it.serviceId || null,
      serviceName: it.serviceName,
      quantity: it.quantity,
      linkType: it.accountLink ? 'accountLink' : (it.videoLink ? 'videoLink' : ''),
      linkValue: it.accountLink || it.videoLink || '',
      price: it.price,
      fulfilled: false,
      purchasedAt: now.toISOString(),
      createdAt: now
    }));
    if (waitingEntries.length) await waitingCollection.insertMany(waitingEntries);

    const orders = items.map(it => ({
      id: `${Date.now().toString()}${Math.random().toString(36).slice(2, 6)}`,
      platformId: it.platformId || '',
      platformName: it.platformName,
      serviceId: it.serviceId || '',
      serviceName: it.serviceName,
      quantity: it.quantity,
      accountLink: it.accountLink || '',
      videoLink: it.videoLink || '',
      name: updated.name || updated.username,
      username,
      whatsapp: updated.whatsapp || '',
      price: it.price,
      dealId: '',
      status: 'pending',
      createdAt: now
    }));
    if (orders.length) await socialOrdersCollection.insertMany(orders);

    await cartCollection.deleteMany({ username });

    res.json({ user: sanitizeUser(updated), orders });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});


// ---- OTP ----
// Only the admin (or a manager granted the OTP section) may mint an OTP.
// The customer never generates their own — the admin relays it. Without this
// check anyone could flood the OTP collection with random identifiers and
// bury the real entries in the admin's OTP log.
app.post('/api/otp/generate', requireAccess('otp'), rateLimit({ id: 'otp-generate', limit: 10, windowMs: 5 * 60 * 1000, key: ipIdentifierOnly(req => req.body && req.body.userIdentifier) }), async (req, res) => {
  try {
    const { userIdentifier, description } = req.body;
    if (!userIdentifier || !String(userIdentifier).trim()) {
      return res.status(400).json({ error: 'Customer identifier is required' });
    }
    const otp = String(crypto.randomInt(1000, 10000));
    // Matches the 60-second countdown shown on screen — it used to be
    // 5 minutes here while the UI displayed a 1-minute countdown, so the
    // code kept working long after it visibly said "expired".
    const expiresAt = new Date(Date.now() + 60 * 1000);
    const newOTP = {
      id: crypto.randomUUID(),
      otp,
      userIdentifier: String(userIdentifier).trim(),
      description: description || '',
      createdAt: new Date(),
      expiresAt,
      verified: false,
    };
    await otpsCollection.insertOne(newOTP);
    console.log('✅ OTP generated for a customer identifier');
    res.json({ success: true, otpId: newOTP.id });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/otp/verify', rateLimit({ id: 'otp-verify', limit: 5, windowMs: 5 * 60 * 1000 }), async (req, res) => {
  try {
    const { otp, otpId } = req.body;
    if (!otp || !otpId) return res.status(400).json({ error: 'OTP and request ID are required' });
    const record = await otpsCollection.findOne({ id: otpId, otp: String(otp), verified: false });
    if (!record) {
      return res.status(400).json({ error: 'Invalid OTP' });
    }
    const auth = getAuth(req);
    if (!auth || auth.r !== 'user' || auth.u !== record.userIdentifier) {
      return res.status(403).json({ error: 'This OTP was issued for a different account' });
    }
    if (record.expiresAt < new Date()) {
      return res.status(400).json({ error: 'Time is up! Please request a new OTP.', expired: true });
    }
    const verifyResult = await otpsCollection.updateOne(
      { _id: record._id, verified: false },
      { $set: { verified: true } }
    );
    if (verifyResult.modifiedCount === 0) return res.status(400).json({ error: 'Invalid OTP' });
    console.log('✅ OTP verified for its intended customer');
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.get('/api/otp/list', requireAccess('otp'), async (req, res) => {
  try {
    const list = await otpsCollection.find({})
      .sort({ createdAt: -1 })
      .limit(100)
      .toArray();
    res.json(list);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Promotions ----
app.get('/api/promotions', async (req, res) => {
  try {
    const promos = await promotionsCollection.find({}).toArray();
    res.json(promos);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/promotions', requireAccess('promotions', 'add'), async (req, res) => {
  try {
    const { id, heading, image, active } = req.body;
    if (!id || !heading || !image) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    const existing = await promotionsCollection.findOne({ id });
    if (existing) {
      return res.status(400).json({ error: 'Promotion id already exists' });
    }
    const newPromo = {
      id,
      heading,
      image,
      active: active !== undefined ? active : true,
      createdAt: new Date()
    };
    await promotionsCollection.insertOne(newPromo);
    res.json(newPromo);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.put('/api/promotions/:id', requireAccess('promotions', 'edit'), async (req, res) => {
  try {
    const { heading, image, active } = req.body;
    const update = {};
    if (heading !== undefined) update.heading = heading;
    if (image !== undefined) update.image = image;
    if (active !== undefined) update.active = active;
    const result = await promotionsCollection.updateOne(
      { id: req.params.id },
      { $set: update }
    );
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Promotion not found' });
    }
    const updated = await promotionsCollection.findOne({ id: req.params.id });
    res.json(updated);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/promotions/:id', requireAccess('promotions', 'delete'), async (req, res) => {
  try {
    const result = await promotionsCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'Promotion not found' });
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Waiting Customers ----
// Two ways a customer lands here:
// 1. They paid/verified for a subscription that has no account/slot
//    available yet (out of stock) — subscriptionId is set.
// 2. They submitted a "Custom Subscription Request" for something not
//    listed at all — subscriptionId is null and isCustomRequest is true.
// Either way, nothing is auto-removed: the admin sees it here until they
// manually mark it fulfilled once the account has been created and given
// to the customer.
app.get('/api/waiting', async (req, res) => {
  try {
    const { username } = req.query;
    if (username) {
      // Customer-facing fetch — so their own portal can show "this is
      // still pending" for anything of theirs waiting on the admin to add
      // an account. Only their own entries, and only once they've verified
      // that this is actually them (or the admin looking on their behalf).
      const auth = getAuth(req);
      if (!auth || (auth.r !== 'admin' && auth.u !== username)) return res.json([]);
      const list = await waitingCollection.find({ username, fulfilled: { $ne: true } }).sort({ createdAt: -1 }).toArray();
      return res.json(list);
    }
    // No username → the admin's full list, same access check as before.
    const auth = getAuth(req);
    if (!auth) return res.status(401).json({ error: 'Login required' });
    if (auth.r === 'admin') {
      const list = await waitingCollection.find({}).sort({ createdAt: -1 }).toArray();
      return res.json(list);
    }
    if (auth.r === 'manager') {
      const ok = await managerHasAccess(auth.u, 'waiting');
      if (!ok) return res.status(403).json({ error: 'You do not have permission for this action' });
      const list = await waitingCollection.find({}).sort({ createdAt: -1 }).toArray();
      return res.json(list);
    }
    return res.status(401).json({ error: 'Admin login required' });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/waiting', rateLimit({ id: 'waiting-create', limit: 10, windowMs: 60 * 60 * 1000 }), async (req, res) => {
  try {
    const {
      subscriptionId, subscriptionName, isCustomRequest,
      name, username, whatsapp, months, email,
      paidWithCredits, creditsAmount, purchasedAt, purchaseId,
      // Social media service order fields — set when a customer confirms a
      // follower/likes/views/comments order paid for with credits, instead
      // of a subscription. subscriptionName is still filled in (as
      // "Platform — Service") so this reuses the same waiting list without
      // needing a separate collection.
      isSocialOrder, platformId, platformName, serviceId, serviceName,
      quantity, linkType, linkValue, price
    } = req.body;
    if (!subscriptionName || !username || !whatsapp) {
      // Log which field was missing, never the body itself: it carries the
      // customer's name, WhatsApp number and e-mail, none of which belong in
      // a server log that is kept and read far more widely than the request.
      console.error('POST /api/waiting rejected — missing subscriptionName/username/whatsapp', JSON.stringify({ fields: Object.keys(req.body || {}) }));
      return res.status(400).json({ error: 'subscriptionName, username and whatsapp are required' });
    }
    const auth = getAuth(req);
    if (auth && auth.r === 'user' && auth.u !== username) {
      return res.status(403).json({ error: 'You can only create a request for your own account' });
    }

    // Same waiting-request submitted twice? Don't add a duplicate entry.
    const key = purchaseId ? `waiting:${username}:${purchaseId}:${subscriptionId || 'custom'}` : null;
    const claimed = await claimIdempotencyKey(key);
    if (!claimed) {
      return res.json({ duplicate: true });
    }

    const entry = {
      id: purchaseId ? `waiting-${crypto.createHash('sha256').update(`${username}:${purchaseId}:${subscriptionId || 'custom'}`).digest('hex').slice(0, 32)}` : crypto.randomUUID(),
      subscriptionId: subscriptionId || null,
      subscriptionName,
      isCustomRequest: !!isCustomRequest,
      name: name || username,
      username: username || '',
      whatsapp,
      months: months || 1,
      email: email || '',
      paidWithCredits: !!paidWithCredits,
      creditsAmount: creditsAmount || 0,
      isSocialOrder: !!isSocialOrder,
      platformId: platformId || null,
      platformName: platformName || '',
      serviceId: serviceId || null,
      serviceName: serviceName || '',
      quantity: quantity || 0,
      linkType: linkType || '',
      linkValue: linkValue || '',
      price: price || 0,
      fulfilled: false,
      purchasedAt: purchasedAt || new Date().toISOString(),
      createdAt: new Date()
    };
    try {
      await waitingCollection.insertOne(entry);
    } catch (err) {
      if (err.code === 11000 && entry.id) return res.json({ duplicate: true });
      throw err;
    }
    res.json(entry);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/waiting/:id', requireAccess('waiting', 'delete'), async (req, res) => {
  try {
    const waiting = await waitingCollection.findOne({ id: req.params.id });
    if (!waiting) return res.status(404).json({ error: 'Waiting entry not found' });
    if (!waiting.isSocialOrder) {
      return res.status(409).json({ error: 'Grant credentials before fulfilling this waiting entry' });
    }
    const result = await waitingCollection.deleteOne({ id: req.params.id, isSocialOrder: true });
    if (result.deletedCount === 0) {
      return res.status(409).json({ error: 'Waiting entry changed; refresh and try again' });
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// A subscription waiting entry can only be fulfilled once the credentials
// have been persisted to the customer's portal. Keeping this verification
// server-side prevents a UI mistake or failed grant request from deleting
// the customer's only record of a paid purchase.
app.post('/api/waiting/:id/fulfill', requireAccess('waiting', 'grant'), async (req, res) => {
  try {
    const waiting = await waitingCollection.findOne({ id: req.params.id });
    if (!waiting) return res.status(404).json({ error: 'Waiting entry not found' });
    if (waiting.isSocialOrder) {
      return res.status(400).json({ error: 'Social orders use the social order completion action' });
    }

    let hasPortalGrant = false;
    if (waiting.id) {
      const candidates = waiting.subscriptionId
        ? await subscriptionsCollection.find({ id: waiting.subscriptionId }).toArray()
        : await subscriptionsCollection.find({ 'accounts.screens.customers.username': waiting.username }).toArray();
      hasPortalGrant = candidates.some(sub => (sub.accounts || []).some(account =>
        (account.screens || []).some(screen => (screen.customers || []).some(customer =>
          customer.username === waiting.username && (
            customer.sourceWaitingId === waiting.id ||
            (!customer.sourceWaitingId && waiting.purchasedAt && customer.purchasedAt === waiting.purchasedAt)
          )
        ))
      ));
    }
    if (!hasPortalGrant) {
      const customGrant = await customGrantsCollection.findOne({
        username: waiting.username,
        sourceWaitingId: waiting.id
      });
      hasPortalGrant = !!customGrant;
    }
    if (!hasPortalGrant) {
      return res.status(409).json({ error: 'Grant credentials to the customer before fulfilling this waiting entry' });
    }

    const result = await waitingCollection.deleteOne({ id: waiting.id });
    if (!result.deletedCount) return res.status(409).json({ error: 'Waiting entry changed; refresh and try again' });
    res.json({ success: true, id: waiting.id });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Customer Reviews ----
// Public read (anyone, logged in or not, can see reviews). Posting one
// requires a logged-in customer account. A customer can post more than
// one review — each submission adds a new review rather than overwriting
// a previous one.
app.get('/api/reviews', async (req, res) => {
  try {
    const list = await reviewsCollection.find({}).sort({ createdAt: -1 }).toArray();
    res.json(list);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/reviews', rateLimit({ id: 'review-create', limit: 5, windowMs: 60 * 60 * 1000 }), async (req, res) => {
  try {
    const rating = parseInt(req.body.rating, 10);
    const reviewText = (req.body.reviewText || '').toString().trim();
    // Both required together: a rating with no review, or a review with
    // no rating, are both rejected here — not just discouraged client-side.
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({ error: 'Please select a rating from 1 to 5 stars' });
    }
    if (!reviewText) {
      return res.status(400).json({ error: 'Please write a review along with your rating' });
    }

    // Logged in: use the real account username, same as always. Not
    // logged in: no login required anymore — just take whatever name they
    // typed, the same way an admin-authored review already accepts a
    // freeform name.
    const auth = getAuth(req);
    let username;
    if (auth && auth.r === 'user') {
      username = auth.u;
    } else {
      username = (req.body.name || '').toString().trim();
      if (!username) {
        return res.status(400).json({ error: 'Please enter your name' });
      }
      if (username.length > 32) {
        return res.status(400).json({ error: 'That name is too long' });
      }
      // Anonymous reviewers may not post as staff: "Admin" or "Zetlify
      // Support" under a 5-star review is a trust signal a visitor cannot
      // verify, so the names that imply it are refused outright.
      const RESERVED_AUTHOR = /^(admin|administrator|owner|staff|support|zetlify|official|moderator|mod|help|team|ceo)$/i;
      if (RESERVED_AUTHOR.test(username)) {
        return res.status(400).json({ error: 'That name is reserved — please use your own name' });
      }
    }

    const now = new Date().toISOString();
    const doc = {
      id: Date.now().toString(),
      username,
      rating,
      reviewText,
      createdAt: now,
      updatedAt: now
    };
    await reviewsCollection.insertOne(doc);
    res.json(doc);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Admin-only — lets the admin post a review directly (rating + text +
// whatever name should show with it), without needing a matching
// logged-in customer account.
app.post('/api/reviews/admin', requireAdmin, async (req, res) => {
  try {
    const rating = parseInt(req.body.rating, 10);
    const reviewText = (req.body.reviewText || '').toString().trim();
    const username = (req.body.username || '').toString().trim();
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({ error: 'Please select a rating from 1 to 5 stars' });
    }
    if (!reviewText) {
      return res.status(400).json({ error: 'Please write the review text' });
    }
    if (!username) {
      return res.status(400).json({ error: 'Please enter a name to show with the review' });
    }
    const now = new Date().toISOString();
    const doc = {
      id: Date.now().toString(),
      username,
      rating,
      reviewText,
      createdAt: now,
      updatedAt: now
    };
    await reviewsCollection.insertOne(doc);
    res.json(doc);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Admin-only — removes a review outright (e.g. spam, abusive language,
// or a customer's request to take it down). No "soft delete" — once
// removed it's gone, matching how deals/promotions/users are deleted
// elsewhere in the admin panel.
app.delete('/api/reviews/:id', requireAdmin, async (req, res) => {
  try {
    const result = await reviewsCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'Review not found' });
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Help / FAQ (admin-added, on top of the built-in ones in the UI) ----
app.get('/api/faqs', async (req, res) => {
  try {
    const list = await faqsCollection.find({}).sort({ createdAt: 1 }).toArray();
    res.json(list);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/faqs', requireAccess('faqs', 'add'), async (req, res) => {
  try {
    const { question, answer, category } = req.body;
    if (!question || !answer) {
      return res.status(400).json({ error: 'question and answer are required' });
    }
    const entry = {
      id: Date.now().toString(),
      question,
      answer,
      category: category || 'General',
      createdAt: new Date()
    };
    await faqsCollection.insertOne(entry);
    res.json(entry);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/faqs/:id', requireAccess('faqs', 'delete'), async (req, res) => {
  try {
    const result = await faqsCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'FAQ not found' });
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Notices (customer notes board) ----
// Two kinds of entries can appear on a customer's board:
//  1. Auto-generated security heads-up messages — computed fresh on every
//     request, not stored — about an upcoming PIN change on a screen this
//     customer shares with someone else whose subscription is expiring.
//  2. Admin broadcast messages, sent from the Admin Portal to every
//     customer at once and stored here.
app.get('/api/notices', async (req, res) => {
  try {
    const auth = getAuth(req);
    if (!auth || auth.r !== 'admin') return res.status(401).json({ error: 'Admin login required' });
    const list = await noticesCollection.find({}).sort({ createdAt: -1 }).toArray();
    res.json(list);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/notices', requireAccess('broadcast', 'send'), async (req, res) => {
  try {
    const auth = getAuth(req);
    if (!auth || auth.r !== 'admin') return res.status(401).json({ error: 'Admin login required' });
    const { message } = req.body;
    if (!message || !message.trim()) return res.status(400).json({ error: 'message is required' });
    const entry = { id: Date.now().toString(), message: message.trim(), createdAt: new Date() };
    await noticesCollection.insertOne(entry);
    res.json(entry);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/notices/:id', requireAccess('broadcast', 'delete'), async (req, res) => {
  try {
    const auth = getAuth(req);
    if (!auth || auth.r !== 'admin') return res.status(401).json({ error: 'Admin login required' });
    const result = await noticesCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) return res.status(404).json({ error: 'Notice not found' });
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// A shared screen's PIN gets regenerated the day AFTER a departing
// customer's expiry (once the admin has had a chance to get their
// access/device back). This works out, for one "someone else on my screen
// is expiring" event, whether today is 2 days before that change, 1 day
// before, the day of, or already handled — and if so, which message (if
// any) belongs on the notes board today.
//
// RECENT_PIN_RESET_SUPPRESSION_DAYS: a PIN reset only counts as "this
// person's departure was already handled" if it happened on/after their
// own expiry AND within this many days — an old reset (from a different,
// unrelated departure on this same screen, or routine PIN rotation) must
// never permanently silence notices for someone else. Tune this if that
// feels too aggressive or too lax.
const RECENT_PIN_RESET_SUPPRESSION_DAYS = 7;
function pinChangeNoteForExpiry(expiryDate, screen) {
  if (!expiryDate) return null;
  const exp = new Date(expiryDate);
  if (isNaN(exp.getTime())) return null;
  exp.setHours(0, 0, 0, 0);
  const today = new Date();
  today.setHours(0, 0, 0, 0);

  // Already handled: the PIN was reset on/after this person's expiry, and
  // that reset was recent — so the admin has already dealt with this
  // specific departure. We require BOTH conditions (not just resetAt >=
  // exp) because otherwise a reset from a totally unrelated, older
  // departure on this same screen (or a one-off manual PIN reset months
  // ago) would permanently silence notices for every future customer
  // whose expiry happens to fall before that old timestamp.
  if (screen.pinResetAt) {
    const resetAt = new Date(screen.pinResetAt);
    resetAt.setHours(0, 0, 0, 0);
    const sinceReset = Math.round((today - resetAt) / (1000 * 60 * 60 * 24));
    if (resetAt >= exp && sinceReset >= 0 && sinceReset <= RECENT_PIN_RESET_SUPPRESSION_DAYS) {
      return null;
    }
  }

  const changeDay = new Date(exp);
  changeDay.setDate(changeDay.getDate() + 1);
  const daysToChange = Math.round((changeDay - today) / (1000 * 60 * 60 * 24));
  if (daysToChange < 0 || daysToChange > 2) return null;

  if (daysToChange === 2) return "For your security, we'll be changing this screen's PIN soon. We'll update it here — stay tuned!";
  if (daysToChange === 1) return "For your security, we'll be changing this screen's PIN tomorrow. We'll update it here — stay tuned!";
  if (daysToChange === 0) return "For your security, we're changing this screen's PIN today. We'll update it here — stay tuned!";
  return null;
}

app.get('/api/my-notes', async (req, res) => {
  try {
    const auth = getAuth(req);
    if (!auth) return res.status(401).json({ error: 'Please log in first' });
    if (auth.r !== 'user') return res.status(400).json({ error: 'This endpoint is for a logged-in customer' });
    const username = auth.u;

    const subs = await subscriptionsCollection.find({}).toArray();
    const securityNotes = [];
    for (const sub of subs) {
      for (const acc of (sub.accounts || [])) {
        for (const screen of (acc.screens || [])) {
          const customers = screen.customers || [];
          if (!customers.some(c => c.username === username)) continue; // not my screen
          for (const other of customers) {
            if (other.username === username) continue; // that's the departing person, not the screen-mate reading this
            const msg = pinChangeNoteForExpiry(other.expiryDate, screen);
            if (msg) {
              securityNotes.push({
                id: `pin-${sub.id}-${acc.id}-${screen.id}-${other.username}`,
                type: 'security',
                message: `${sub.name} — ${screen.name}: ${msg}`,
                date: new Date().toISOString()
              });
            }
          }
        }
      }
    }

    const broadcasts = await noticesCollection.find({}).sort({ createdAt: -1 }).toArray();
    const broadcastNotes = broadcasts.map(n => ({
      id: `broadcast-${n.id}`,
      type: 'broadcast',
      message: n.message,
      date: n.createdAt
    }));

    const combined = [...securityNotes, ...broadcastNotes];
    combined.sort((a, b) => new Date(b.date) - new Date(a.date));
    res.json(combined);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Custom Grants ----
// A custom grant is a manually-fulfilled subscription that doesn't come
// from the regular accounts/screens catalog — e.g. a customer asked for
// something out of stock or not normally sold, and the admin sourced a
// one-off account for it by hand. It still shows up in the customer's
// portal like a real purchase (name, email, password, expiry), and still
// counts toward income, but the cost/selling price used for that
// calculation are admin-only — never sent back on a customer-scoped fetch.
app.get('/api/custom-grants', async (req, res) => {
  try {
    const { username } = req.query;
    const auth = getAuth(req);
    if (username) {
      if (!auth || (auth.r !== 'admin' && (auth.r !== 'user' || auth.u !== username))) {
        return res.status(auth ? 403 : 401).json({ error: 'You can only access your own custom grants' });
      }
      // Customer-facing fetch — strip the admin-only cost/pricing fields, and
      // only include the granted account password for the customer themselves
      // (or the admin), so nobody can read someone else's keys by guessing a
      // username.
      const canSeeCreds = !!auth && (auth.r === 'admin' || auth.u === username);
      const list = await customGrantsCollection.find({ username }).sort({ createdAt: -1 }).toArray();
      const sanitized = list.map(({ costPerMonth, matchedSubscriptionId, password, ...rest }) =>
        canSeeCreds ? { ...rest, password } : rest);
      return res.json(sanitized);
    }
    // Managers with customer-list or custom-grant access can see records
    // needed to support customers, but never internal cost or credentials.
    if (auth && auth.r === 'manager' && (
      await managerHasAccess(auth.u, 'customers') ||
      await managerHasAccess(auth.u, 'waiting', 'grant')
    )) {
      const list = await customGrantsCollection.find({}).sort({ createdAt: -1 }).toArray();
      return res.json(list.map(({ costPerMonth, sellingPrice, matchedSubscriptionId, password, ...rest }) => rest));
    }
    // No username → the admin's full list (with pricing + keys).
    if (!auth || auth.r !== 'admin') return res.json([]);
    const list = await customGrantsCollection.find({}).sort({ createdAt: -1 }).toArray();
    res.json(list);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/custom-grants', requireAccess('waiting', 'grant'), async (req, res) => {
  try {
    const {
      username, name, whatsapp, subscriptionName, email, password, notes,
      months, days, matchedSubscriptionId, costPerMonth, sellingPrice,
      purchasedAt, sourceWaitingId, isDemo
    } = req.body;
    if (!username || !subscriptionName || !subscriptionName.trim()) {
      return res.status(400).json({ error: 'username and subscriptionName are required' });
    }
    if (sourceWaitingId) {
      const existingGrant = await customGrantsCollection.findOne({ sourceWaitingId, username });
      if (existingGrant) return res.json(existingGrant);
    }

    const buyerUser = await usersCollection.findOne({ username });
    const hasDemoCreditHistory = !(buyerUser && (buyerUser.hasDemoCredits || buyerUser.isDemo))
      ? !!(await creditHistoryCollection.findOne({ username, type: 'credit', isDemo: true }))
      : true;
    const isDemoGrant = Boolean(
      isDemo ||
      (buyerUser && (buyerUser.hasDemoCredits || buyerUser.isDemo)) ||
      hasDemoCreditHistory
    );

    // "Already listed" means: trust that catalog subscription's own
    // cost/selling price for the income calculation rather than whatever
    // was typed in — single source of truth, and it's what keeps this
    // consistent with every other cost figure in the Income tab.
    let finalCostPerMonth = Number(costPerMonth) || 0;
    let finalSellingPrice = Number(sellingPrice) || 0;
    if (matchedSubscriptionId) {
      const matched = await subscriptionsCollection.findOne({ id: matchedSubscriptionId });
      if (matched) {
        finalCostPerMonth = matched.costPerMonth || 0;
        finalSellingPrice = matched.sellingPrice || 0;
      }
    } else if (!isDemoGrant && !costPerMonth && !sellingPrice) {
      return res.status(400).json({ error: 'Cost and selling price are required for a subscription not in your catalog' });
    }

    const now = new Date();
    const totalDays = months ? Number(months) * 30 : (Number(days) || 30);
    const expiry = new Date(now);
    expiry.setDate(expiry.getDate() + totalDays);

    const entry = {
      id: crypto.randomUUID(),
      username,
      name: name || '',
      whatsapp: whatsapp || '',
      subscriptionName: subscriptionName.trim(),
      email: email || '',
      password: password || '',
      notes: notes || '',
      months: months ? Number(months) : 0,
      days: totalDays,
      expiryDate: expiry.toISOString().split('T')[0],
      matchedSubscriptionId: matchedSubscriptionId || null,
      costPerMonth: finalCostPerMonth,
      sellingPrice: finalSellingPrice,
      purchasedAt: purchasedAt || now.toISOString(),
      sourceWaitingId: sourceWaitingId || null,
      isDemo: isDemoGrant,
      createdAt: now
    };
    await customGrantsCollection.insertOne(entry);
    res.json(entry);
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/custom-grants/:id', requireAccess('waiting', 'grant'), async (req, res) => {
  try {
    const result = await customGrantsCollection.deleteOne({ id: req.params.id });
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'Not found' });
    }
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/custom-grants/:id/renew', async (req, res) => {
  try {
    const auth = getAuth(req);
    if (!auth) return res.status(401).json({ error: 'Authentication required' });

    const grant = await customGrantsCollection.findOne({ id: req.params.id });
    if (!grant) return res.status(404).json({ error: 'Custom grant not found' });

    if (auth.r !== 'user' || auth.u !== grant.username) {
      return res.status(403).json({ error: 'You can only renew your own subscription' });
    }

    const { purchaseId } = req.body || {};
    const renewMonths = Number(grant.months) || 0;
    const renewDays = renewMonths > 0 ? 0 : (Number(grant.days) || 30);
    const perMonth = Number(grant.sellingPrice) || 0;
    const price = renewMonths > 0
      ? Math.round(perMonth * renewMonths)
      : Math.round(perMonth * (renewDays / 30));
    if (!price || price <= 0) {
      return res.status(400).json({ error: "This subscription doesn't have a valid renewal price set — contact support." });
    }

    const key = purchaseId ? `renew-custom-grant:${grant.id}:${purchaseId}` : null;
    const claimed = await claimIdempotencyKey(key);
    if (!claimed) {
      const current = await usersCollection.findOne({ username: grant.username });
      const freshGrant = await customGrantsCollection.findOne({ id: grant.id });
      return res.json({ success: true, newExpiryDate: freshGrant?.expiryDate, newBalance: current?.credits, amountCharged: price });
    }

    const chargeResult = await usersCollection.findOneAndUpdate(
      { username: grant.username, credits: { $gte: price } },
      { $inc: { credits: -price } },
      { returnDocument: 'after' }
    );
    const chargedUser = chargeResult && chargeResult.value !== undefined ? chargeResult.value : chargeResult;
    if (!chargedUser) {
      const user = await usersCollection.findOne({ username: grant.username });
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      if (!user) return res.status(404).json({ error: 'User not found' });
      return res.status(400).json({ error: `Not enough credits — renewing costs RS ${price}, you have RS ${user.credits}.` });
    }

    const now = new Date();
    now.setHours(0, 0, 0, 0);
    const currentExpiry = grant.expiryDate ? new Date(grant.expiryDate) : now;
    const base = currentExpiry > now ? currentExpiry : now;
    const newExpiry = new Date(base);
    if (renewMonths > 0) newExpiry.setMonth(newExpiry.getMonth() + renewMonths);
    else newExpiry.setDate(newExpiry.getDate() + renewDays);
    const newExpiryDate = newExpiry.toISOString().split('T')[0];

    const extendResult = await customGrantsCollection.updateOne(
      { id: grant.id },
      { $set: { expiryDate: newExpiryDate } }
    );

    if (extendResult.matchedCount === 0 || extendResult.modifiedCount === 0) {
      await usersCollection.updateOne({ username: grant.username }, { $inc: { credits: price } });
      if (key) await processedPurchasesCollection.deleteOne({ _id: key });
      return res.status(404).json({ error: 'Could not renew — that custom grant no longer exists. You have not been charged.' });
    }

    await creditHistoryCollection.insertOne({
      id: crypto.randomUUID(),
      username: grant.username,
      type: 'debit',
      amount: price,
      reason: `Renewed ${grant.subscriptionName} (custom grant)`,
      purchaseId: purchaseId || null,
      balanceAfter: chargedUser.credits,
      createdAt: new Date()
    });

    res.json({ success: true, newExpiryDate, newBalance: chargedUser.credits, amountCharged: price });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- INCOME CALCULATION ----
// costPerMonth = what YOU pay for the account (your expense/cost).
// sellingPrice = what YOU charge the customer (your revenue).
// profit = revenue - cost. All three are reported separately, plus a
// breakdown by subscription type and an optional custom date range.
app.get('/api/income', requireAccess('income'), async (req, res) => {
  try {
    const { period, startDate: customStart, endDate: customEnd } = req.query;
    const now = new Date();
    let startDate = new Date(now);
    let endDate = now;

    if (period === 'monthly') {
      startDate.setDate(1);
      startDate.setHours(0, 0, 0, 0);
    } else if (period === '30') {
      startDate.setDate(startDate.getDate() - 30);
    } else if (period === '60') {
      startDate.setDate(startDate.getDate() - 60);
    } else if (period === '90') {
      startDate.setDate(startDate.getDate() - 90);
    } else if (period === 'custom' && customStart) {
      startDate = new Date(customStart);
      startDate.setHours(0, 0, 0, 0);
      endDate = customEnd ? new Date(customEnd) : now;
      endDate.setHours(23, 59, 59, 999);
    } else {
      startDate = new Date(0);
    }

    const overlapDays = (aStart, aEnd, bStart, bEnd) => {
      const start = new Date(Math.max(aStart.getTime(), bStart.getTime()));
      const end = new Date(Math.min(aEnd.getTime(), bEnd.getTime()));
      if (start >= end) return 0;
      return Math.max(0, (end - start) / 86400000);
    };

    const durationDays = (start, end) => {
      if (!start || !end) return 30;
      const days = (end.getTime() - start.getTime()) / 86400000;
      return Math.max(1, days);
    };

    const getOrderPrice = (sub, entry) => {
      const months = Number(entry?.months) || 0;
      const days = Number(entry?.days) || 0;
      const base = Number(sub?.sellingPrice) || 0;
      if (sub?.type === 'netflix' && months > 0) {
        return getNetflixPriceServer(sub, Number(entry?.screens) || 1, months);
      }
      if (months > 0) return Math.round(base * months);
      if (days > 0) return Math.round(base * (days / 30));
      return Math.round(base);
    };

    const getProratedOrderValue = (sub, entry, queryStart, queryEnd) => {
      const months = Number(entry?.months) || 0;
      const days = Number(entry?.days) || 0;
      const totalDays = months > 0 ? months * 30 : (days > 0 ? days : 30);
      const purchaseDate = entry?.purchasedAt ? new Date(entry.purchasedAt) : null;
      const expiryDate = entry?.expiryDate ? new Date(entry.expiryDate) : null;
      let start = purchaseDate;
      let end = expiryDate;

      if (!start && end && totalDays > 0) {
        start = new Date(end);
        start.setDate(start.getDate() - totalDays);
      }
      if (!end && start && totalDays > 0) {
        end = new Date(start);
        end.setDate(end.getDate() + totalDays);
      }
      if (!start || !end || Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
        return 0;
      }

      const overlap = overlapDays(start, end, queryStart, queryEnd);
      if (overlap <= 0) return 0;
      const totalValue = getOrderPrice(sub, entry);
      const totalSpan = durationDays(start, end);
      return totalValue * (overlap / totalSpan);
    };

    const getAccountCostForWindow = (account, subCost, queryStart, queryEnd) => {
      const purchaseDate = account?.purchaseDate ? new Date(account.purchaseDate) : null;
      if (!purchaseDate || Number.isNaN(purchaseDate.getTime())) {
        return 0;
      }
      const monthlyCost = Number(subCost) || 0;
      if (!monthlyCost) return 0;

      let cycleStart = new Date(purchaseDate);
      let total = 0;
      let iterations = 0;
      while (cycleStart < queryEnd && iterations < 1500) {
        const cycleEnd = new Date(cycleStart);
        cycleEnd.setDate(cycleEnd.getDate() + 30);
        const overlap = overlapDays(cycleStart, cycleEnd, queryStart, queryEnd);
        if (overlap > 0) {
          total += monthlyCost * (overlap / 30);
        }
        cycleStart = new Date(cycleStart);
        cycleStart.setDate(cycleStart.getDate() + 30);
        iterations += 1;
      }
      return total;
    };

    const subs = await subscriptionsCollection.find({}).toArray();
    let totalRevenue = 0, totalCost = 0;
    let customers = [];
    let revenueByType = {}, costByType = {};
    let subscriptionBreakdown = [];

    subs.forEach(sub => {
      const realAccounts = (sub.accounts || []).filter(acc => !acc.isDemo);
      if (realAccounts.length === 0) return;

      const costPerMonth = Number(sub.costPerMonth) || 0;
      const subType = sub.type;
      const totalAccountCost = realAccounts.reduce((sum, acc) => {
        const amount = getAccountCostForWindow(acc, costPerMonth, startDate, endDate);
        return sum + amount;
      }, 0);

      totalCost += totalAccountCost;
      costByType[subType] = (costByType[subType] || 0) + totalAccountCost;
      subscriptionBreakdown.push({
        subscriptionId: sub.id,
        name: sub.name,
        type: subType,
        accountsCount: realAccounts.length,
        costPerAccount: costPerMonth,
        totalCost: totalAccountCost,
        accountEmails: realAccounts.map(a => a.email).filter(Boolean)
      });

      realAccounts.forEach(acc => {
        if (acc.isDemo) return;
        (acc.screens || []).forEach(screen => {
          (screen.customers || []).forEach(c => {
            if (c.isDemo) return;
            const orderRevenue = getProratedOrderValue(sub, c, startDate, endDate);
            if (orderRevenue <= 0) return;
            totalRevenue += orderRevenue;
            revenueByType[subType] = (revenueByType[subType] || 0) + orderRevenue;
            customers.push({
              customerName: c.name || c.username,
              subscriptionType: sub.type,
              subscriptionName: sub.name,
              screenName: screen.name,
              accountEmail: acc.email,
              months: Number(c.months) || (Number(c.days) > 0 ? 0 : 1),
              revenue: orderRevenue,
              expiryDate: c.expiryDate,
              purchasedAt: c.purchasedAt || (c.expiryDate ? new Date(c.expiryDate) : null)
            });
          });
        });
      });
    });

    const customGrants = await customGrantsCollection.find({}).toArray();
    customGrants.forEach(g => {
      if (g.isDemo) return;
      const months = Number(g.months) || 0;
      const days = Number(g.days) || 0;
      const totalDays = months > 0 ? months * 30 : (days > 0 ? days : 30);
      const grantStart = g.purchasedAt ? new Date(g.purchasedAt) : null;
      const grantEnd = g.expiryDate ? new Date(g.expiryDate) : (grantStart ? new Date(grantStart) : null);
      if (!grantStart || !grantEnd || Number.isNaN(grantStart.getTime()) || Number.isNaN(grantEnd.getTime())) {
        return;
      }

      const overlap = overlapDays(grantStart, grantEnd, startDate, endDate);
      if (overlap <= 0) return;

      const cost = Number(g.costPerMonth) || 0;
      const totalRevenueValue = Math.round((Number(g.sellingPrice) || 0) * (months > 0 ? months : (days > 0 ? (days / 30) : 1)));
      const proratedCost = cost * (overlap / totalDays);
      const proratedRevenue = totalRevenueValue * (overlap / totalDays);
      totalCost += proratedCost;
      totalRevenue += proratedRevenue;
      costByType['custom'] = (costByType['custom'] || 0) + proratedCost;
      revenueByType['custom'] = (revenueByType['custom'] || 0) + proratedRevenue;

      customers.push({
        customerName: g.name || g.username,
        subscriptionType: 'custom',
        subscriptionName: g.subscriptionName + ' (custom grant)',
        screenName: 'N/A',
        accountEmail: g.email,
        months: months || (days > 0 ? 0 : 1),
        revenue: proratedRevenue,
        expiryDate: g.expiryDate,
        purchasedAt: g.purchasedAt || grantStart
      });
    });

    const totalProfit = totalRevenue - totalCost;
    const profitByType = {};
    const allTypes = new Set([...Object.keys(revenueByType), ...Object.keys(costByType)]);
    allTypes.forEach(t => {
      profitByType[t] = (revenueByType[t] || 0) - (costByType[t] || 0);
    });

    res.json({
      totalRevenue,
      totalCost,
      totalProfit,
      revenueByType,
      costByType,
      profitByType,
      customers,
      subscriptionBreakdown,
      period: period || 'all',
      startDate: startDate.toISOString(),
      endDate: endDate.toISOString()
    });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }

});

// ─── Manager accounts ─────────────────────────────────────────────
// Never expose a manager's password hash to the browser.
function sanitizeManager(mgr) {
  if (!mgr) return mgr;
  const { password, ...safe } = mgr;
  return safe;
}

// List of the 15 sections and their optional sub-actions, so the admin's
// "create/edit manager" screen can build its checkboxes without hardcoding
// the list on the frontend too.
app.get('/api/managers/sections', requireAdmin, (req, res) => {
  res.json(MANAGER_SECTIONS);
});

app.get('/api/managers', requireAdmin, async (req, res) => {
  try {
    const managers = await managersCollection.find({}).toArray();
    res.json(managers.map(sanitizeManager));
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/api/managers', requireAdmin, async (req, res) => {
  try {
    const { username, password, permissions, name } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }
    const clean = String(username).trim().toLowerCase();
    if (!clean) return res.status(400).json({ error: 'Username and password are required' });
    const existing = await managersCollection.findOne({ _id: clean });
    if (existing) return res.status(409).json({ error: 'A manager with this username already exists' });
    const doc = {
      _id: clean,
      name: (name && name.trim()) || username.trim(),
      password: hashPassword(password),
      permissions: normalizeManagerPermissions(permissions),
      active: true,
      createdAt: new Date(),
    };
    await managersCollection.insertOne(doc);
    res.json({ success: true, manager: sanitizeManager(doc) });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Update a manager's permissions and/or password and/or active state.
// Password is optional here — omit it to leave the existing one in place.
app.put('/api/managers/:username', requireAdmin, async (req, res) => {
  try {
    const clean = String(req.params.username).trim().toLowerCase();
    const mgr = await managersCollection.findOne({ _id: clean });
    if (!mgr) return res.status(404).json({ error: 'Manager not found' });
    const { password, permissions, active } = req.body;
    const update = {};
    if (permissions !== undefined) update.permissions = normalizeManagerPermissions(permissions);
    if (password !== undefined && password !== '') update.password = hashPassword(password);
    if (active !== undefined) update.active = !!active;
    if (Object.keys(update).length === 0) {
      return res.status(400).json({ error: 'Nothing to update' });
    }
    await managersCollection.updateOne({ _id: clean }, { $set: update });
    const updated = await managersCollection.findOne({ _id: clean });
    res.json({ success: true, manager: sanitizeManager(updated) });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

app.delete('/api/managers/:username', requireAdmin, async (req, res) => {
  try {
    const clean = String(req.params.username).trim().toLowerCase();
    await managersCollection.deleteOne({ _id: clean });
    res.json({ success: true });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Manager login: same shape as admin login (password checked server-side,
// only a signed token comes back), but the token carries role 'manager'
// instead of 'admin', so every downstream permission check treats it
// differently and looks up that manager's specific grants.
app.post('/api/manager/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ success: false, error: 'Username and password are required' });
    }
    const clean = String(username).trim().toLowerCase();
    const mgr = await managersCollection.findOne({ _id: clean });
    if (!mgr || !mgr.active || !verifyPassword(password, mgr.password)) {
      return res.status(401).json({ success: false, error: 'Invalid username or password' });
    }
    res.json({ success: true, token: signToken({ u: clean, r: 'manager' }) });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// Lets the logged-in manager's own browser fetch their current, live
// permission set (so the UI shows/hides the right sections and buttons),
// and works for the admin too (who implicitly has everything).
app.get('/api/manager/me', async (req, res) => {
  try {
    const auth = getAuth(req);
    if (!auth) return res.status(401).json({ error: 'Login required' });
    if (auth.r === 'admin') {
      const all = {};
      for (const key of Object.keys(MANAGER_SECTIONS)) {
        const options = {};
        for (const optKey of Object.keys(MANAGER_SECTIONS[key].options)) options[optKey] = true;
        all[key] = { enabled: true, options };
      }
      return res.json({ username: 'admin', role: 'admin', name: 'Mutahhar', permissions: all });
    }
    if (auth.r === 'manager') {
      const mgr = await managersCollection.findOne({ _id: auth.u });
      if (!mgr || !mgr.active) return res.status(401).json({ error: 'Manager account no longer active' });
      return res.json({ username: mgr._id, role: 'manager', name: mgr.name || mgr._id, permissions: normalizeManagerPermissions(mgr.permissions) });
    }
    return res.status(401).json({ error: 'Admin or manager login required' });
  } catch (err) {
    console.error('[500]', (res.req && res.req.method) || 'REQ', (res.req && res.req.originalUrl) || '', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ---- Health ----
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', database: db ? 'connected' : 'disconnected' });
});

// ─── Start server ──────────────────────────────────────────

// Automatically and permanently remove subscription entries that have expired.
// Uses an atomic $pull across every account/screen at once (no read-modify-write),
// so it can never collide with or erase a purchase that's being saved at the same time.
async function cleanupExpiredCustomers() {
  try {
    const todayStr = new Date().toISOString().slice(0, 10); // 'YYYY-MM-DD'

    // Before deleting anything: permanently flag any screen that has an
    // expired customer the admin hasn't handled yet (i.e. no PIN reset
    // since that customer expired). This has to happen BEFORE the $pull
    // below, because once that customer record is gone, screenNeedsReset()
    // on the frontend has nothing left to compute the reminder from. That
    // used to mean: if the admin didn't open the portal within the hour
    // between expiry and this cleanup running, the blink reminder would
    // silently vanish before they ever saw it. needsPinReset survives the
    // deletion — handleGeneratePin() on the frontend clears it once the
    // admin actually resets the PIN.
    const subsWithExpired = await subscriptionsCollection.find({
      'accounts.screens.customers.expiryDate': { $exists: true, $ne: '', $lt: todayStr }
    }).toArray();

    for (const sub of subsWithExpired) {
      for (const acc of (sub.accounts || [])) {
        for (const screen of (acc.screens || [])) {
          if (screen.needsPinReset || !acc.id || !screen.id) continue;
          const hasUnhandledExpired = (screen.customers || []).some(c => {
            if (!c.expiryDate || c.expiryDate >= todayStr) return false;
            if (screen.pinResetAt && screen.pinResetAt.slice(0, 10) >= c.expiryDate) return false;
            return true;
          });
          if (!hasUnhandledExpired) continue;

          // Set one scalar field on this exact screen. The compare on the
          // observed pinResetAt prevents this cleanup from re-flagging a
          // screen an admin reset after this job read the document.
          const screenMatch = {
            id: screen.id,
            needsPinReset: { $ne: true },
            pinResetAt: screen.pinResetAt === undefined ? { $exists: false } : screen.pinResetAt
          };
          await subscriptionsCollection.updateOne(
            {
              _id: sub._id,
              accounts: { $elemMatch: { id: acc.id, screens: { $elemMatch: screenMatch } } }
            },
            { $set: { 'accounts.$[acc].screens.$[scr].needsPinReset': true } },
            { arrayFilters: [{ 'acc.id': acc.id }, { 'scr.id': screen.id }] }
          );
        }
      }
    }

    const result = await subscriptionsCollection.updateMany(
      {},
      {
        $pull: {
          'accounts.$[].screens.$[].customers': {
            expiryDate: { $exists: true, $ne: '', $lt: todayStr }
          }
        }
      }
    );
    if (result.modifiedCount > 0) {
      console.log(`🧹 Cleaned up expired customer entries from ${result.modifiedCount} subscription(s)`);
    }
  } catch (err) {
    console.error('❌ Cleanup error:', err);
  }
}

// ─── TERMINAL ERROR BOUNDARY ─────────────────────────────────
// Anything that arrives before a route runs — an oversized body, malformed
// JSON, a parser failure — used to fall through to Express's built-in error
// handler, which answers with an HTML page containing the full stack trace:
// absolute paths, dependency file names, line numbers. A failed request must
// never hand a caller a map of the server. The client gets a short message in
// the same JSON shape every other endpoint uses; the detail goes to the log,
// where it belongs.
app.use((err, req, res, next) => {
  const status = Number(err && (err.status || err.statusCode)) || 500;
  const message =
    status === 413 ? 'Request body too large' :
    status === 415 ? 'Unsupported content type' :
    status === 400 ? 'Malformed request' :
    status === 404 ? 'Not found' :
    'Something went wrong';
  console.error('[error]', req.method, req.originalUrl, status, (err && err.message) || err);
  if (res.headersSent) return next(err);
  res.status(status).json({ error: message });
});

// Unmatched /api paths used to fall through to whatever serves non-API
// routes and come back as 200 text/html — which reads as success to an API
// client and hides typos and deleted endpoints. Answer them as a plain 404.
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));

// Note: no SPA catch-all here — Firebase Hosting's own rewrite
// ({ "source": "**", "destination": "/index.html" } in firebase.json)
// serves index.html for non-API routes before the request ever reaches
// this function. Only /api/** is routed here.

// ─── SCHEDULED CLEANUP ──────────────────────────────────────
// Runs on a real hourly clock, independent of request traffic or cold
// starts — this is what the admin portal's "screen keeps blinking until
// you regenerate the PIN" reminder (screenNeedsReset() in index.html) was
// originally built around. Deploying this requires the Blaze (pay-as-you-go)
// plan, which this project is already on since Cloud Functions on the free
// Spark plan can't make outbound requests to MongoDB Atlas at all.
exports.cleanupExpiredCustomersScheduled = onSchedule('every 60 minutes', async () => {
  await ensureReady();
  await cleanupExpiredCustomers();
});

// ─── EXPORT AS FIREBASE CLOUD FUNCTION ──────────────────────
exports.api = functions.https.onRequest(app);