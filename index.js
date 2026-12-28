// P46: Allow existing protected Runware image funnel to serve Agenda breakfast/lunch thumbnails.
// LinkLyfe_P05_20261030_SafetyIntegrity_v1 — targeted drop-in; see PATCH_NOTES_P05.txt.
// LinkLyfe production subscription identity hardening v20.
// Adds server-authoritative Google Play subscription verification bound to signed-in Firebase accounts.
// Uses existing Firebase/Admin/App Check/security middleware conventions; no separate subscription route file required.
// Custom Flow one-result image generation v2.
// Adds isolated /custom_flow_image Runware generation; existing Explore, Trip, Recipe/Fitness image routes and /generate remain unchanged.
// LinkLyfe Explore generated post images v19.
// Adds an isolated authenticated /explore_image Runware endpoint; existing image routes and /generate remain unchanged.
// LinkLyfe Fitness visual results Runware generalization v18.
// Extends the existing authenticated /recipe_remix_images endpoint to supported normal-mode visual results.
// Recipe Remix behavior remains unchanged; fitness/quick and fitness/meals use explicit requestedTitles.
// LinkLyfe Patch 1-9: protected one-image Trip Runware endpoint.
// LinkLyfe Recipe Remix Runware minimal-schema delivery v17.
// Uses the existing authenticated /recipe_remix_images endpoint with FLUX.2 [klein] 4B.
// v17 sends Runware's minimal documented text-to-image request, then immediately downloads
// each returned imageURL server-side and returns base64 JPEG data to the existing Android seam.
// Existing /generate behavior, Mini-Brain prompts, ModeContracts generation rules, and all other routes are unchanged.
// LinkLyfe Phase 6 monitoring + alert-signal backend v11
// Adds safe structured monitoring events for security rejections, rate limits,
// validation failures, slow requests, and server errors without logging user content.
// Phase 5 App Check / Play Integrity enforcement behavior remains unchanged.
// LinkLyfe Phase 5 App Check / Play Integrity backend v10
// Verifies X-Firebase-AppCheck on all authenticated production endpoints.
// Defaults to MONITOR mode so rollout cannot break older installed app versions.
// LinkLyfe Phase 4 backend hardening v9
// Removes user-content logging, adds request metadata logging + request IDs,
// generic public error responses, deliberate CORS, security headers,
// removes the public test route, and deletes unused HERE Route Planner code.
// Phase 2 Firebase auth and Phase 3 rate limits/validation remain unchanged.
// LinkLyfe Phase 3 security hardening v8
// Adds bounded JSON parsing, authenticated UID + network rate limits,
// expensive-endpoint burst/sustained limits, and strict request validation.
// No Android contract changes; Phase 2 Firebase authentication is preserved.
// LinkLyfe narrow hotfix v7
// Fixes GOOGLE_PLACES_API_KEY declaration accidentally commented out in v6.
// No route behavior, Firebase auth, Places logic, or Routes logic changed.
// LinkLyfe drop-in replacement
// Route Planner Google Places + Google Routes v6.
// Selected Place IDs route directly through Google Routes; HERE is no longer used by Route Planner.
// Phase 2 Firebase auth remains fail-closed and unchanged.
// LinkLyfe drop-in replacement
// Route Planner Google Places Autocomplete v5.
// Preserves Phase 2 Firebase auth, HERE route geocoding, and normal-mode routing repair.
// LinkLyfe drop-in replacement
// Route Planner HERE Autosuggest v4.
// Preserves Phase 2 Firebase auth and the normal-mode Route Planner regional-routing repair.
// LinkLyfe drop-in replacement
// Route Planner routing repair v3: normal-mode region inference + user-order preservation support.
// Phase 2 Firebase ID-token authentication remains unchanged.
// index.js — HelloAI Backend (Full Working Version + Agent Smith + Evidence Search via SerpApi DuckDuckGo)

const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const { OpenAI } = require("openai");
const { initializeApp, applicationDefault, cert, getApps } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getAppCheck } = require("firebase-admin/app-check");
const crypto = require("crypto");
const { randomUUID } = crypto;
const fs = require("fs");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

// Load .env variables
dotenv.config();

// --------------------------------------------------
// FIREBASE ADMIN AUTHENTICATION (PHASE 2)
// --------------------------------------------------
// Preferred on Render: store the service-account JSON only in the protected
// FIREBASE_SERVICE_ACCOUNT_JSON environment variable. Never commit it to GitHub.
// GOOGLE_APPLICATION_CREDENTIALS remains supported for deployments that use a
// protected service-account file / Application Default Credentials instead.
function initializeLinklyfeFirebaseAdmin() {
  if (getApps().length > 0) return getApps()[0];

  const serviceAccountJson = (process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "").trim();
  if (serviceAccountJson) {
    const serviceAccount = JSON.parse(serviceAccountJson);
    return initializeApp({
      credential: cert(serviceAccount),
      projectId: serviceAccount.project_id
    });
  }

  if (process.env.GOOGLE_APPLICATION_CREDENTIALS) {
    return initializeApp({
      credential: applicationDefault(),
      projectId: process.env.FIREBASE_PROJECT_ID || undefined
    });
  }

  throw new Error("Firebase Admin credentials are not configured.");
}

try {
  initializeLinklyfeFirebaseAdmin();
} catch (_) {
  console.error(
    "❌ Firebase Admin initialization failed. Configure FIREBASE_SERVICE_ACCOUNT_JSON " +
    "or GOOGLE_APPLICATION_CREDENTIALS before starting the backend."
  );
  process.exit(1);
}

// Ensure OpenAI key exists
if (!process.env.OPENAI_API_KEY) {
  console.error("❌ Missing OPENAI_API_KEY in .env");
  process.exit(1);
}

// SerpApi (DuckDuckGo) key for Evidence Search
const SERPAPI_API_KEY = process.env.SERPAPI_API_KEY;
// Shared restricted Google Maps Platform key: Places API (New) + Routes API only.
const GOOGLE_PLACES_API_KEY = process.env.GOOGLE_PLACES_API_KEY || "";

// Recipe Remix live images (server-side only; never expose this key to Android).
// The endpoint is optional: if RUNWARE_API_KEY is absent, every existing LinkLyfe
// route continues to start and work normally.
const RUNWARE_API_KEY = String(process.env.RUNWARE_API_KEY || "").trim();
const RUNWARE_API_URL = "https://api.runware.ai/v1";
const RUNWARE_RECIPE_REMIX_MODEL =
  String(process.env.RUNWARE_RECIPE_REMIX_MODEL || "runware:400@4").trim() ||
  "runware:400@4";
const RUNWARE_IMAGE_GENERATION_TIMEOUT_MS = 45_000;
const RUNWARE_IMAGE_DOWNLOAD_TIMEOUT_MS = 20_000;

// Phase 5 App Check rollout:
// - monitor (default): verify/log tokens but never block an otherwise authenticated request.
// - enforce: reject missing/invalid App Check tokens.
// Keep monitor during initial rollout so existing installed versions are not broken.
const APP_CHECK_ENFORCEMENT_MODE =
  String(process.env.APP_CHECK_ENFORCEMENT_MODE || "monitor")
    .trim()
    .toLowerCase() === "enforce"
    ? "enforce"
    : "monitor";


// --------------------------------------------------
// PRODUCTION SUBSCRIPTION IDENTITY HARDENING
// --------------------------------------------------
// Subscription verification is stricter than ordinary generation traffic:
// - a non-anonymous Firebase account is required;
// - the purchase token is verified server-side with Google Play;
// - the token is bound to one Firebase UID in server-owned Firestore records;
// - App Check is required by default for billing endpoints even while the rest
//   of the app remains in monitor mode during rollout.
const LINKLYFE_SUBSCRIPTION_PACKAGE_NAME =
  String(process.env.GOOGLE_PLAY_PACKAGE_NAME || "com.linklyfe.app").trim();
const LINKLYFE_SUBSCRIPTION_PRODUCT_ID =
  String(process.env.LINKLYFE_SUBSCRIPTION_PRODUCT_ID || "linklyfe_unlimited").trim();
const LINKLYFE_SUBSCRIPTION_ALLOWED_BASE_PLANS = new Set([
  String(process.env.LINKLYFE_MONTHLY_BASE_PLAN_ID || "monthly").trim(),
  String(process.env.LINKLYFE_YEARLY_BASE_PLAN_ID || "yearly").trim()
]);
const LINKLYFE_BILLING_REQUIRE_APP_CHECK =
  String(process.env.LINKLYFE_BILLING_REQUIRE_APP_CHECK || "true")
    .trim()
    .toLowerCase() !== "false";
const LINKLYFE_BILLING_REVERIFY_MS = Number(
  process.env.LINKLYFE_BILLING_REVERIFY_MS || 6 * 60 * 60 * 1000
);
const LINKLYFE_BILLING_SERVER_GRACE_MS = Number(
  process.env.LINKLYFE_BILLING_SERVER_GRACE_MS || 72 * 60 * 60 * 1000
);
const LINKLYFE_SUBSCRIPTION_ENTITLEMENT_COLLECTION =
  "linklyfe_subscription_entitlements_v1";
const LINKLYFE_SUBSCRIPTION_TOKEN_COLLECTION =
  "linklyfe_subscription_purchase_tokens_v1";
// Version 2.0 first-open access: a backend-owned, per-Firebase-UID trial.
// Configure LINKLYFE_2_LAUNCH_AT to the fixed 2.0 public-release timestamp
// BEFORE publishing 2.0. Never advance it later; doing so changes eligibility.
// Older Firebase identities: 14 days on first 2.0 open. New: 7 days.
const LINKLYFE_2_LAUNCH_AT = String(process.env.LINKLYFE_2_LAUNCH_AT || "").trim();
const LINKLYFE_TRIAL_COLLECTION = "linklyfe_free_access_trials_v1";
// P05: Optional per-install trial continuity for newer clients. Hashed random install
// tokens do not encode hardware IDs. Older clients without tokens remain compatible.
const LINKLYFE_TRIAL_INSTALL_COLLECTION = "linklyfe_trial_installations_v1";
const LINKLYFE_TRIAL_GATE_MODE = ["off", "monitor", "enforce"].includes(
  String(process.env.LINKLYFE_TRIAL_GATE_MODE || "off").trim().toLowerCase()
) ? String(process.env.LINKLYFE_TRIAL_GATE_MODE || "off").trim().toLowerCase() : "off";
const LINKLYFE_TRIAL_DAY_MS = 24 * 60 * 60 * 1000;
const LINKLYFE_ANDROID_PUBLISHER_SCOPE =
  "https://www.googleapis.com/auth/androidpublisher";
const LINKLYFE_GOOGLE_OAUTH_TOKEN_URL =
  "https://oauth2.googleapis.com/token";

let linklyfeCachedGooglePlayAccessToken = null;
let linklyfeCachedGooglePlayAccessTokenExpiresAt = 0;

// V2 FORMAT LOCK: the new app uses an isolated GPT-6 Luna generation path.
// Legacy /generate and /agent_smith stay on GPT-4.1-mini by default.
// They have SEPARATE migration switches so changing one cannot disrupt the other.
// After the new app is verified, set LINKLYFE_LEGACY_GENERATE_MODEL=gpt-6-luna
// before 4.1-mini retires; older installed APKs keep their existing URLs.
const LINKLYFE_LEGACY_GENERATE_MODEL =
  String(process.env.LINKLYFE_LEGACY_GENERATE_MODEL || "gpt-4.1-mini").trim();
const LINKLYFE_AGENT_SMITH_MODEL =
  String(process.env.LINKLYFE_AGENT_SMITH_MODEL || "gpt-4.1-mini").trim();
const LINKLYFE_V2_TEXT_MODEL = "gpt-6-luna";

const client = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY
});

const app = express();
const PORT = process.env.PORT || 3000;

// --------------------------------------------------
// PHASE 4 — RESPONSE SECURITY + SAFE REQUEST LOGGING
// --------------------------------------------------

const defaultCorsOrigins = [
  "https://linklyfe.com",
  "https://www.linklyfe.com"
];

const configuredCorsOrigins = String(process.env.CORS_ALLOWED_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const allowedCorsOrigins = new Set([
  ...defaultCorsOrigins,
  ...configuredCorsOrigins
]);

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=()"
  );
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
  );
  res.setHeader("Cache-Control", "no-store");
  res.setHeader(
    "Strict-Transport-Security",
    "max-age=31536000; includeSubDomains"
  );
  next();
});

app.use((req, res, next) => {
  const requestId = randomUUID();
  const startedAt = process.hrtime.bigint();

  req.linklyfeRequestId = requestId;
  res.setHeader("X-Request-Id", requestId);

  res.on("finish", () => {
    const elapsedNs = process.hrtime.bigint() - startedAt;
    const durationMs = Number(elapsedNs / 1000000n);
    const appCheckStatus = req.linklyfeAppCheck?.status || "not_checked";

    console.log(JSON.stringify({
      event: "request_complete",
      requestId,
      method: req.method,
      route: req.path,
      status: res.statusCode,
      durationMs,
      appCheckStatus
    }));

    if (res.statusCode >= 500) {
      console.error(JSON.stringify({
        event: "request_server_error",
        requestId,
        route: req.path,
        status: res.statusCode,
        durationMs,
        appCheckStatus
      }));
    } else if (durationMs >= 15000) {
      console.warn(JSON.stringify({
        event: "request_slow",
        requestId,
        route: req.path,
        status: res.statusCode,
        durationMs,
        appCheckStatus
      }));
    }
  });

  next();
});

app.use(cors({
  origin(origin, callback) {
    // Native Android/server-to-server requests normally have no Origin header.
    if (!origin) return callback(null, true);
    return callback(null, allowedCorsOrigins.has(origin));
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization", "X-Firebase-AppCheck"],
  exposedHeaders: ["X-Request-Id"],
  credentials: false,
  maxAge: 600
}));

function safeBackendErrorMeta(err) {
  const rawCode =
    typeof err?.code === "string" || typeof err?.code === "number"
      ? String(err.code).slice(0, 80)
      : "";

  let upstreamStatus = null;
  const directStatus = Number(
    err?.status ??
    err?.statusCode ??
    err?.response?.status
  );

  if (Number.isFinite(directStatus) && directStatus >= 100 && directStatus <= 599) {
    upstreamStatus = directStatus;
  } else {
    const message = typeof err?.message === "string" ? err.message : "";
    const match = message.match(/\b([45]\d{2})\b/);
    if (match) upstreamStatus = Number(match[1]);
  }

  return {
    errorName:
      typeof err?.name === "string"
        ? err.name.slice(0, 80)
        : "Error",
    errorCode: rawCode || undefined,
    upstreamStatus: upstreamStatus || undefined
  };
}

function logBackendError(req, event, err, extra = {}) {
  console.error(JSON.stringify({
    event,
    requestId: req?.linklyfeRequestId || "startup",
    route: req?.path || "",
    ...safeBackendErrorMeta(err),
    ...extra
  }));
}

function logMonitoringEvent(req, event, extra = {}) {
  console.warn(JSON.stringify({
    event,
    requestId: req?.linklyfeRequestId || "startup",
    route: req?.path || "",
    ...extra
  }));
}

// Phase 3: bound request bodies before any expensive work.
// 96 KB comfortably covers current LinkLyfe prompts/forms while preventing
// unbounded JSON payloads from reaching Firebase/OpenAI/Google/SerpApi paths.
app.use(express.json({
  limit: "96kb",
  strict: true
}));

app.use((err, req, res, next) => {
  if (err?.type === "entity.too.large") {
    logMonitoringEvent(req, "request_body_rejected", { reason: "too_large" });
    return res.status(413).json({
      error: true,
      message: "Request body is too large."
    });
  }

  if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
    logMonitoringEvent(req, "request_body_rejected", { reason: "invalid_json" });
    return res.status(400).json({
      error: true,
      message: "Invalid JSON request body."
    });
  }

  return next(err);
});

function bearerTokenFromRequest(req) {
  const authorization = typeof req.headers.authorization === "string"
    ? req.headers.authorization.trim()
    : "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

async function requireFirebaseIdToken(req, res, next) {
  const idToken = bearerTokenFromRequest(req);
  if (!idToken) {
    logMonitoringEvent(req, "auth_rejected", { reason: "missing_token" });
    return res.status(401).json({
      error: true,
      message: "Authentication required."
    });
  }

  try {
    const decodedToken = await getAuth().verifyIdToken(idToken);
    req.linklyfeAuth = {
      uid: decodedToken.uid,
      provider: decodedToken.firebase?.sign_in_provider || "unknown",
      isAnonymous: decodedToken.firebase?.sign_in_provider === "anonymous",
      isAdmin: decodedToken.linklyfeAdmin === true
    };
    return next();
  } catch (_) {
    logMonitoringEvent(req, "auth_rejected", { reason: "invalid_token" });
    return res.status(401).json({
      error: true,
      message: "Authentication required."
    });
  }
}


function firebaseAppCheckTokenFromRequest(req) {
  const value = req.headers["x-firebase-appcheck"];
  return typeof value === "string" ? value.trim() : "";
}

async function verifyLinklyfeAppCheck(req, res, next) {
  const appCheckToken = firebaseAppCheckTokenFromRequest(req);

  if (!appCheckToken) {
    req.linklyfeAppCheck = { status: "missing" };
    logMonitoringEvent(req, "app_check_rejected", {
      reason: "missing_token",
      enforcementMode: APP_CHECK_ENFORCEMENT_MODE
    });

    if (APP_CHECK_ENFORCEMENT_MODE === "enforce") {
      return res.status(401).json({
        error: true,
        message: "App verification required."
      });
    }

    return next();
  }

  try {
    const decodedAppCheck = await getAppCheck().verifyToken(appCheckToken);

    req.linklyfeAppCheck = {
      status: "verified",
      appId:
        typeof decodedAppCheck?.app_id === "string"
          ? decodedAppCheck.app_id
          : ""
    };

    return next();
  } catch (_) {
    req.linklyfeAppCheck = { status: "invalid" };
    logMonitoringEvent(req, "app_check_rejected", {
      reason: "invalid_token",
      enforcementMode: APP_CHECK_ENFORCEMENT_MODE
    });

    if (APP_CHECK_ENFORCEMENT_MODE === "enforce") {
      return res.status(401).json({
        error: true,
        message: "App verification required."
      });
    }

    return next();
  }
}


// --------------------------------------------------
// PHASE 3 — RATE LIMITING + REQUEST VALIDATION
// --------------------------------------------------
// This limiter is intentionally dependency-free so the patch does not change
// package.json/package-lock.json. It protects both authenticated UID and a
// best-effort network key. If the service is horizontally scaled later, move
// the limiter state to a shared store such as Redis.

const phase3RateBuckets = new Map();
const PHASE3_RATE_BUCKET_TTL_MS = 30 * 60 * 1000;

function normalizedNetworkPart(value) {
  return String(value || "")
    .trim()
    .replace(/^::ffff:/i, "")
    .slice(0, 120);
}

function requestNetworkKey(req) {
  // Managed proxies normally append to X-Forwarded-For. Taking the right-most
  // entry avoids trusting a client-supplied left-most value when one exists.
  const forwarded = typeof req.headers["x-forwarded-for"] === "string"
    ? req.headers["x-forwarded-for"]
        .split(",")
        .map((part) => normalizedNetworkPart(part))
        .filter(Boolean)
    : [];

  const forwardedCandidate = forwarded.length
    ? forwarded[forwarded.length - 1]
    : "";

  return forwardedCandidate ||
    normalizedNetworkPart(req.socket?.remoteAddress) ||
    "unknown-network";
}

function prunePhase3RateBuckets(now = Date.now()) {
  for (const [key, bucket] of phase3RateBuckets.entries()) {
    if (!bucket || now - bucket.lastSeenAt > PHASE3_RATE_BUCKET_TTL_MS) {
      phase3RateBuckets.delete(key);
    }
  }
}

const phase3RatePruneTimer = setInterval(
  () => prunePhase3RateBuckets(),
  5 * 60 * 1000
);
phase3RatePruneTimer.unref?.();

function consumePhase3RateLimit(scope, identity, limit, windowMs) {
  const now = Date.now();
  const key = `${scope}:${identity}`;
  let bucket = phase3RateBuckets.get(key);

  if (!bucket || now >= bucket.resetAt) {
    bucket = {
      count: 0,
      resetAt: now + windowMs,
      lastSeenAt: now
    };
  }

  bucket.count += 1;
  bucket.lastSeenAt = now;
  phase3RateBuckets.set(key, bucket);

  if (bucket.count > limit) {
    return {
      blocked: true,
      retryAfterSeconds: Math.max(
        1,
        Math.ceil((bucket.resetAt - now) / 1000)
      )
    };
  }

  return {
    blocked: false,
    retryAfterSeconds: 0
  };
}

function phase3RateLimitMiddleware({
  scope,
  limit,
  windowMs,
  identity
}) {
  return (req, res, next) => {
    const identityValue = String(identity(req) || "").trim();
    if (!identityValue) {
      logMonitoringEvent(req, "rate_limit_identity_missing", { scope });
      return res.status(429).json({
        error: true,
        message: "Too many requests. Please try again shortly."
      });
    }

    const result = consumePhase3RateLimit(
      scope,
      identityValue,
      limit,
      windowMs
    );

    if (result.blocked) {
      logMonitoringEvent(req, "rate_limit_blocked", {
        scope,
        retryAfterSeconds: result.retryAfterSeconds
      });
      res.set("Retry-After", String(result.retryAfterSeconds));
      return res.status(429).json({
        error: true,
        message: "Too many requests. Please try again shortly."
      });
    }

    return next();
  };
}

const phase3NetworkGate = phase3RateLimitMiddleware({
  scope: "network-global",
  limit: 180,
  windowMs: 60 * 1000,
  identity: requestNetworkKey
});

const phase3UserGate = phase3RateLimitMiddleware({
  scope: "uid-global",
  limit: 90,
  windowMs: 60 * 1000,
  identity: (req) => req.linklyfeAuth?.uid
});

function phase3UserEndpointLimits(name, burstLimit, sustainedLimit) {
  return [
    phase3RateLimitMiddleware({
      scope: `${name}-burst`,
      limit: burstLimit,
      windowMs: 60 * 1000,
      identity: (req) => req.linklyfeAuth?.uid
    }),
    phase3RateLimitMiddleware({
      scope: `${name}-sustained`,
      limit: sustainedLimit,
      windowMs: 10 * 60 * 1000,
      identity: (req) => req.linklyfeAuth?.uid
    })
  ];
}

const phase3GenerateLimits = phase3UserEndpointLimits(
  "generate",
  6,
  24
);

// One request can create up to three Recipe Remix images or up to four supported normal-mode images
// in a single Runware batch. Keep the same full-run cadence as /generate so image traffic cannot
// be used as a cheap unauthenticated or unbounded media-generation proxy.
const phase3RecipeRemixImageLimits = phase3UserEndpointLimits(
  "recipe-remix-images",
  6,
  24
);

// Trip images create one Runware image per completed Trip result. Keep the same
// protected cadence as the existing image endpoint without sharing its counter.
const phase3TripImageLimits = phase3UserEndpointLimits(
  "trip-image",
  6,
  24
);

// Explore post images are user-triggered and limited separately from result imagery.
// Android exposes one initial generation plus one regenerate per composer draft;
// this server cap also prevents the route from becoming an unbounded image proxy.
const phase3ExploreImageLimits = phase3UserEndpointLimits(
  "explore-image",
  4,
  12
);

// Custom Flow image generation is one image per clarified flow. Keep its own counter so
// image creation cannot consume or bypass Explore/result-image quotas.
const phase3CustomFlowImageLimits = phase3UserEndpointLimits(
  "custom-flow-image",
  3,
  10
);
const phase3AgentSmithLimits = phase3UserEndpointLimits(
  "agent-smith",
  4,
  12
);
const phase3EvidenceSearchLimits = phase3UserEndpointLimits(
  "evidence-search",
  8,
  30
);
const phase3PlaceAutosuggestLimits = phase3UserEndpointLimits(
  "place-autosuggest",
  45,
  150
);

const phase3TravelRecommendationsLimits = phase3UserEndpointLimits(
  "travel-recommendations",
  6,
  18
);
const phase3RouteComputeLimits = phase3UserEndpointLimits(
  "route-compute",
  8,
  20
);


// Billing calls are lightweight but security-sensitive. Keep dedicated counters so
// repeated token-claim attempts cannot consume or hide inside generation quotas.
const phase3SubscriptionVerifyLimits = phase3UserEndpointLimits(
  "subscription-verify",
  8,
  24
);

const phase3SubscriptionStatusLimits = phase3UserEndpointLimits(
  "subscription-status",
  20,
  80
);

const phase3TrialStatusLimits = phase3UserEndpointLimits(
  "trial-status", 15, 60
);


function isJsonObject(value) {
  return value !== null &&
    typeof value === "object" &&
    !Array.isArray(value);
}

function validateAllowedKeys(value, allowedKeys) {
  if (!isJsonObject(value)) {
    return "Request body must be a JSON object.";
  }

  const allowed = new Set(allowedKeys);
  const hasUnknownKey = Object.keys(value).some((key) => !allowed.has(key));
  return hasUnknownKey
    ? "Request contains unsupported fields."
    : "";
}

function validateStringValue(
  value,
  {
    fieldName,
    required = false,
    minLength = 0,
    maxLength
  }
) {
  if (value === undefined || value === null) {
    return required ? `${fieldName} is required.` : "";
  }

  if (typeof value !== "string") {
    return `${fieldName} must be a string.`;
  }

  const trimmedLength = value.trim().length;
  if (required && trimmedLength === 0) {
    return `${fieldName} is required.`;
  }

  if (trimmedLength < minLength) {
    return `${fieldName} is too short.`;
  }

  if (typeof maxLength === "number" && value.length > maxLength) {
    return `${fieldName} is too long.`;
  }

  return "";
}

function validateSimplePromptBody(body, maxLength) {
  const shapeError = validateAllowedKeys(body, ["prompt"]);
  if (shapeError) return shapeError;

  return validateStringValue(body.prompt, {
    fieldName: "prompt",
    required: true,
    minLength: 1,
    maxLength
  });
}

function validateExploreImageBody(body) {
  const shapeError = validateAllowedKeys(body, ["description"]);
  if (shapeError) return shapeError;

  return validateStringValue(body.description, {
    fieldName: "description",
    required: true,
    minLength: 3,
    maxLength: 500
  });
}

function validateCustomFlowImageBody(body) {
  const shapeError = validateAllowedKeys(body, ["description"]);
  if (shapeError) return shapeError;

  return validateStringValue(body.description, {
    fieldName: "description",
    required: true,
    minLength: 3,
    maxLength: 1200
  });
}

const RUNWARE_SHARED_RESULT_IMAGE_MODE_KEYS = new Set([
  "recipe/fridge",
  "recipe/quick15",
  "recipe/budget",
  "fitness/quick",
  "fitness/meals",
  // P46: Agenda-only, locally cached meal thumbnails (no Firestore image uploads).
  "healthy_eating/breakfast",
  "healthy_eating/lunch"
]);

function validateRequestedTitles(value) {
  if (!Array.isArray(value)) {
    return "requestedTitles must be an array.";
  }

  if (value.length < 1 || value.length > 4) {
    return "requestedTitles must contain between 1 and 4 items.";
  }

  for (let index = 0; index < value.length; index += 1) {
    const error = validateStringValue(value[index], {
      fieldName: `requestedTitles[${index}]`,
      required: true,
      minLength: 2,
      maxLength: 120
    });
    if (error) return error;
  }

  return "";
}

function validateRecipeRemixImagesBody(body) {
  const shapeError = validateAllowedKeys(body, [
    "baseDish",
    "cuisine",
    "remixType",
    "modeKey",
    "requestedTitles",
    "result"
  ]);
  if (shapeError) return shapeError;

  const resultError = validateStringValue(body.result, {
    fieldName: "result",
    required: true,
    minLength: 20,
    maxLength: 24000
  });
  if (resultError) return resultError;

  const modeKey = safeString(body.modeKey).trim();
  if (modeKey) {
    if (!RUNWARE_SHARED_RESULT_IMAGE_MODE_KEYS.has(modeKey)) {
      return "modeKey is not supported for result images.";
    }

    const titlesError = validateRequestedTitles(body.requestedTitles);
    if (titlesError) return titlesError;
  } else if (body.requestedTitles !== undefined) {
    return "modeKey is required when requestedTitles is provided.";
  }

  const optionalFields = [
    ["baseDish", 300],
    ["cuisine", 100],
    ["remixType", 120]
  ];

  for (const [fieldName, maxLength] of optionalFields) {
    const error = validateStringValue(body[fieldName], {
      fieldName,
      required: false,
      maxLength
    });
    if (error) return error;
  }

  return "";
}

function validateTripImageBody(body) {
  const shapeError = validateAllowedKeys(body, [
    "modeKey",
    "destination",
    "dates",
    "tripGoal",
    "result"
  ]);
  if (shapeError) return shapeError;

  const modeError = validateStringValue(body.modeKey, {
    fieldName: "modeKey",
    required: true,
    minLength: 1,
    maxLength: 40
  });
  if (modeError) return modeError;
  if (!["trip/highlights", "trip/threeDay"].includes(String(body.modeKey || "").trim())) {
    return "modeKey is not supported for trip images.";
  }

  const destinationError = validateStringValue(body.destination, {
    fieldName: "destination",
    required: true,
    minLength: 2,
    maxLength: 240
  });
  if (destinationError) return destinationError;

  const resultError = validateStringValue(body.result, {
    fieldName: "result",
    required: true,
    minLength: 20,
    maxLength: 32000
  });
  if (resultError) return resultError;

  for (const [fieldName, maxLength] of [["dates", 120], ["tripGoal", 500]]) {
    const error = validateStringValue(body[fieldName], {
      fieldName,
      required: false,
      maxLength
    });
    if (error) return error;
  }

  return "";
}

function validateRouteLocationObject(value, fieldName) {
  const shapeError = validateAllowedKeys(value, ["text", "placeId"]);
  if (shapeError) return `${fieldName} is invalid.`;

  const textError = validateStringValue(value.text, {
    fieldName: `${fieldName}.text`,
    required: true,
    minLength: 1,
    maxLength: 240
  });
  if (textError) return textError;

  return validateStringValue(value.placeId, {
    fieldName: `${fieldName}.placeId`,
    required: false,
    maxLength: 180
  });
}

function respondPhase3ValidationError(res, message) {
  const safeReason = typeof message === "string"
    ? message.slice(0, 160)
    : "invalid_request";
  logMonitoringEvent(res?.req, "validation_rejected", { reason: safeReason });
  return res.status(400).json({
    error: true,
    message
  });
}


// --------------------------------------------------
// SUBSCRIPTION VERIFICATION HELPERS
// --------------------------------------------------
class LinklyfeSubscriptionHttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

class LinklyfeSubscriptionOwnershipConflictError extends Error {
  constructor() {
    super("This Google Play subscription is linked to another LinkLyfe account.");
    this.code = "purchase_owned_by_other_account";
  }
}

function linklyfeSubscriptionSha256(value) {
  return crypto
    .createHash("sha256")
    .update(String(value || ""), "utf8")
    .digest("hex");
}

function linklyfeSubscriptionBase64Url(input) {
  const buffer = Buffer.isBuffer(input)
    ? input
    : Buffer.from(String(input), "utf8");
  return buffer
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function readLinklyfeGooglePlayServiceAccount() {
  let raw = String(process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON || "").trim();

  if (!raw && process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_BASE64) {
    raw = Buffer.from(
      String(process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_BASE64),
      "base64"
    ).toString("utf8");
  }

  if (!raw && process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_FILE) {
    raw = fs.readFileSync(
      String(process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_FILE),
      "utf8"
    );
  }

  if (!raw) {
    throw new Error(
      "Google Play service account credentials are not configured."
    );
  }

  const parsed = JSON.parse(raw);
  if (!parsed.client_email || !parsed.private_key) {
    throw new Error(
      "Google Play service account JSON is missing client_email/private_key."
    );
  }

  parsed.private_key = String(parsed.private_key).replace(/\\n/g, "\n");
  return parsed;
}

async function linklyfeAndroidPublisherAccessToken() {
  const nowMs = Date.now();
  if (
    linklyfeCachedGooglePlayAccessToken &&
    nowMs + 60_000 < linklyfeCachedGooglePlayAccessTokenExpiresAt
  ) {
    return linklyfeCachedGooglePlayAccessToken;
  }

  const credential = readLinklyfeGooglePlayServiceAccount();
  const nowSeconds = Math.floor(nowMs / 1000);
  const header = linklyfeSubscriptionBase64Url(
    JSON.stringify({ alg: "RS256", typ: "JWT" })
  );
  const claims = linklyfeSubscriptionBase64Url(
    JSON.stringify({
      iss: credential.client_email,
      scope: LINKLYFE_ANDROID_PUBLISHER_SCOPE,
      aud: LINKLYFE_GOOGLE_OAUTH_TOKEN_URL,
      iat: nowSeconds,
      exp: nowSeconds + 3600
    })
  );
  const unsignedJwt = `${header}.${claims}`;
  const signature = crypto
    .createSign("RSA-SHA256")
    .update(unsignedJwt)
    .end()
    .sign(credential.private_key);
  const assertion = `${unsignedJwt}.${linklyfeSubscriptionBase64Url(signature)}`;

  const response = await fetch(LINKLYFE_GOOGLE_OAUTH_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });

  const body = await response.json().catch(() => ({}));
  if (!response.ok || !body.access_token) {
    throw new LinklyfeSubscriptionHttpError(
      response.status || 502,
      "google_play_auth_failed",
      body.error_description ||
        body.error ||
        "Could not authorize Google Play Developer API."
    );
  }

  linklyfeCachedGooglePlayAccessToken = body.access_token;
  linklyfeCachedGooglePlayAccessTokenExpiresAt =
    nowMs + Number(body.expires_in || 3600) * 1000;
  return linklyfeCachedGooglePlayAccessToken;
}

async function linklyfeGooglePlayRequest(url, options = {}) {
  const accessToken = await linklyfeAndroidPublisherAccessToken();
  const response = await fetch(url, {
    ...options,
    headers: {
      Authorization: `Bearer ${accessToken}`,
      ...(options.body
        ? { "Content-Type": "application/json; charset=utf-8" }
        : {}),
      ...(options.headers || {})
    }
  });

  const raw = await response.text();
  let parsed = {};
  if (raw) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = { message: raw.slice(0, 500) };
    }
  }

  if (!response.ok) {
    const message =
      parsed?.error?.message ||
      parsed?.message ||
      `Google Play request failed (${response.status}).`;
    throw new LinklyfeSubscriptionHttpError(
      response.status,
      "google_play_request_failed",
      message
    );
  }

  return parsed;
}

async function linklyfeGetSubscriptionFromGooglePlay(purchaseToken) {
  const url =
    `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(LINKLYFE_SUBSCRIPTION_PACKAGE_NAME)}` +
    `/purchases/subscriptionsv2/tokens/${encodeURIComponent(purchaseToken)}`;
  return linklyfeGooglePlayRequest(url, { method: "GET" });
}

async function linklyfeAcknowledgeSubscriptionIfNeeded(
  purchaseToken,
  productId,
  acknowledgementState
) {
  if (acknowledgementState !== "ACKNOWLEDGEMENT_STATE_PENDING") {
    return true;
  }

  const url =
    `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(LINKLYFE_SUBSCRIPTION_PACKAGE_NAME)}` +
    `/purchases/subscriptions/${encodeURIComponent(productId)}` +
    `/tokens/${encodeURIComponent(purchaseToken)}:acknowledge`;

  try {
    await linklyfeGooglePlayRequest(url, { method: "POST", body: "{}" });
    return true;
  } catch (error) {
    console.warn(JSON.stringify({
      event: "subscription_acknowledgement_failed",
      ...safeBackendErrorMeta(error)
    }));
    return false;
  }
}

function linklyfeIsGoogleInfrastructureError(error) {
  const status = Number(error?.status || 0);
  return (
    status === 0 ||
    status === 401 ||
    status === 403 ||
    status === 429 ||
    status >= 500
  );
}

function linklyfeIsTerminalPurchaseLookupError(error) {
  const status = Number(error?.status || 0);
  return status === 400 || status === 404 || status === 410;
}

function parseLinklyfePlaySubscription(play) {
  const lineItems = Array.isArray(play?.lineItems) ? play.lineItems : [];
  const matchingItems = lineItems.filter(
    (item) => item?.productId === LINKLYFE_SUBSCRIPTION_PRODUCT_ID
  );
  const item = matchingItems
    .slice()
    .sort(
      (a, b) =>
        Date.parse(b?.expiryTime || 0) - Date.parse(a?.expiryTime || 0)
    )[0];

  if (!item) {
    throw new LinklyfeSubscriptionHttpError(
      400,
      "wrong_product",
      "Purchase token is not for LinkLyfe Unlimited."
    );
  }

  const basePlanId = item?.offerDetails?.basePlanId || null;
  if (
    !basePlanId ||
    !LINKLYFE_SUBSCRIPTION_ALLOWED_BASE_PLANS.has(basePlanId)
  ) {
    throw new LinklyfeSubscriptionHttpError(
      400,
      "wrong_base_plan",
      "Purchase token is not for an active LinkLyfe base plan."
    );
  }

  const expiryMs = Date.parse(item.expiryTime || 0);
  const state = String(
    play?.subscriptionState || "SUBSCRIPTION_STATE_UNSPECIFIED"
  );
  const accessStates = new Set([
    "SUBSCRIPTION_STATE_ACTIVE",
    "SUBSCRIPTION_STATE_IN_GRACE_PERIOD",
    "SUBSCRIPTION_STATE_CANCELED"
  ]);
  const active =
    accessStates.has(state) &&
    Number.isFinite(expiryMs) &&
    expiryMs > Date.now();

  return {
    active,
    state,
    productId: item.productId,
    basePlanId,
    expiresAt: item.expiryTime || null,
    acknowledgementState: play?.acknowledgementState || null,
    linkedPurchaseToken: play?.linkedPurchaseToken || null,
    obfuscatedAccountId:
      play?.externalAccountIdentifiers?.obfuscatedExternalAccountId || null,
    isTestPurchase: Boolean(play?.testPurchase)
  };
}

function linklyfeSubscriptionEntitlementActiveNow(data) {
  if (!data?.active) return false;
  if (data?.state === "LINKLYFE_ADMIN") return true;
  const expiryMs = Date.parse(data?.expiresAt || 0);
  return Number.isFinite(expiryMs) && expiryMs > Date.now();
}

function linklyfeSubscriptionResponse(data, extras = {}) {
  return {
    active: linklyfeSubscriptionEntitlementActiveNow(data),
    state: data?.state || "SUBSCRIPTION_STATE_UNSPECIFIED",
    productId: data?.productId || LINKLYFE_SUBSCRIPTION_PRODUCT_ID,
    basePlanId: data?.basePlanId || null,
    expiresAt: data?.expiresAt || null,
    lastVerifiedAt: data?.lastVerifiedAt || null,
    ...extras
  };
}

async function requireLinklyfeSubscriptionAccount(req, res, next) {
  const idToken = bearerTokenFromRequest(req);
  if (!idToken) {
    logMonitoringEvent(req, "subscription_auth_rejected", {
      reason: "missing_token"
    });
    return res.status(401).json({
      active: false,
      code: "missing_auth",
      message: "A signed-in LinkLyfe account is required."
    });
  }

  try {
    const decodedToken = await getAuth().verifyIdToken(idToken, true);
    const provider = decodedToken?.firebase?.sign_in_provider || "unknown";
    if (!decodedToken?.uid || provider === "anonymous") {
      logMonitoringEvent(req, "subscription_auth_rejected", {
        reason: "account_required"
      });
      return res.status(401).json({
        active: false,
        code: "account_required",
        message: "A signed-in LinkLyfe account is required."
      });
    }

    req.linklyfeAuth = {
      uid: decodedToken.uid,
      provider,
      isAnonymous: false,
      isAdmin: decodedToken.linklyfeAdmin === true
    };

    if (LINKLYFE_BILLING_REQUIRE_APP_CHECK) {
      const appCheckToken = firebaseAppCheckTokenFromRequest(req);
      if (!appCheckToken) {
        req.linklyfeAppCheck = { status: "missing" };
        logMonitoringEvent(req, "subscription_app_check_rejected", {
          reason: "missing_token"
        });
        return res.status(401).json({
          active: false,
          code: "missing_app_check",
          message: "App verification required."
        });
      }

      try {
        const decodedAppCheck = await getAppCheck().verifyToken(appCheckToken);
        req.linklyfeAppCheck = {
          status: "verified",
          appId:
            typeof decodedAppCheck?.app_id === "string"
              ? decodedAppCheck.app_id
              : ""
        };
      } catch (_) {
        req.linklyfeAppCheck = { status: "invalid" };
        logMonitoringEvent(req, "subscription_app_check_rejected", {
          reason: "invalid_token"
        });
        return res.status(401).json({
          active: false,
          code: "invalid_app_check",
          message: "App verification required."
        });
      }
    } else {
      const appCheckToken = firebaseAppCheckTokenFromRequest(req);
      if (!appCheckToken) {
        req.linklyfeAppCheck = { status: "missing" };
      } else {
        try {
          const decodedAppCheck = await getAppCheck().verifyToken(appCheckToken);
          req.linklyfeAppCheck = {
            status: "verified",
            appId:
              typeof decodedAppCheck?.app_id === "string"
                ? decodedAppCheck.app_id
                : ""
          };
        } catch (_) {
          req.linklyfeAppCheck = { status: "invalid" };
        }
      }
    }

    return next();
  } catch (_) {
    logMonitoringEvent(req, "subscription_auth_rejected", {
      reason: "invalid_or_revoked_token"
    });
    return res.status(401).json({
      active: false,
      code: "invalid_auth",
      message: "A signed-in LinkLyfe account is required."
    });
  }
}

async function persistLinklyfeVerifiedPurchase(
  uid,
  purchaseToken,
  parsed,
  source
) {
  const db = getFirestore();
  const tokenHash = linklyfeSubscriptionSha256(purchaseToken);
  const linkedHash = parsed.linkedPurchaseToken
    ? linklyfeSubscriptionSha256(parsed.linkedPurchaseToken)
    : null;
  const expectedAccountId = linklyfeSubscriptionSha256(uid);

  if (
    parsed.obfuscatedAccountId &&
    parsed.obfuscatedAccountId !== expectedAccountId
  ) {
    throw new LinklyfeSubscriptionOwnershipConflictError();
  }

  const entitlementRef = db
    .collection(LINKLYFE_SUBSCRIPTION_ENTITLEMENT_COLLECTION)
    .doc(uid);
  const tokenRef = db
    .collection(LINKLYFE_SUBSCRIPTION_TOKEN_COLLECTION)
    .doc(tokenHash);
  const linkedTokenRef = linkedHash
    ? db.collection(LINKLYFE_SUBSCRIPTION_TOKEN_COLLECTION).doc(linkedHash)
    : null;

  await db.runTransaction(async (tx) => {
    const tokenSnapshot = await tx.get(tokenRef);
    if (tokenSnapshot.exists) {
      const owner = String(tokenSnapshot.data()?.ownerFirebaseUid || "");
      if (owner && owner !== uid) {
        throw new LinklyfeSubscriptionOwnershipConflictError();
      }
    }

    if (linkedTokenRef) {
      const linkedSnapshot = await tx.get(linkedTokenRef);
      if (linkedSnapshot.exists) {
        const linkedOwner = String(
          linkedSnapshot.data()?.ownerFirebaseUid || ""
        );
        if (linkedOwner && linkedOwner !== uid) {
          throw new LinklyfeSubscriptionOwnershipConflictError();
        }
      }
    }

    const nowIso = new Date().toISOString();
    tx.set(
      tokenRef,
      {
        ownerFirebaseUid: uid,
        purchaseToken,
        purchaseTokenHash: tokenHash,
        linkedPurchaseTokenHash: linkedHash,
        productId: parsed.productId,
        basePlanId: parsed.basePlanId,
        state: parsed.state,
        expiresAt: parsed.expiresAt,
        active: parsed.active,
        obfuscatedAccountId: parsed.obfuscatedAccountId || null,
        testPurchase: parsed.isTestPurchase,
        lastVerifiedAt: nowIso,
        updatedAt: FieldValue.serverTimestamp(),
        createdAt: tokenSnapshot.exists
          ? tokenSnapshot.data()?.createdAt || FieldValue.serverTimestamp()
          : FieldValue.serverTimestamp()
      },
      { merge: true }
    );

    if (linkedTokenRef) {
      tx.set(
        linkedTokenRef,
        {
          ownerFirebaseUid: uid,
          purchaseTokenHash: linkedHash,
          successorPurchaseTokenHash: tokenHash,
          productId: parsed.productId,
          updatedAt: FieldValue.serverTimestamp()
        },
        { merge: true }
      );
    }

    tx.set(
      entitlementRef,
      {
        ownerFirebaseUid: uid,
        active: parsed.active,
        productId: parsed.productId,
        basePlanId: parsed.basePlanId,
        state: parsed.state,
        expiresAt: parsed.expiresAt,
        purchaseTokenHash: tokenHash,
        linkedPurchaseTokenHash: linkedHash,
        testPurchase: parsed.isTestPurchase,
        lastVerifiedAt: nowIso,
        source,
        updatedAt: FieldValue.serverTimestamp()
      },
      { merge: true }
    );
  });
}

async function verifyAndPersistLinklyfeSubscription(
  uid,
  purchaseToken,
  source
) {
  const play = await linklyfeGetSubscriptionFromGooglePlay(purchaseToken);
  const parsed = parseLinklyfePlaySubscription(play);
  await persistLinklyfeVerifiedPurchase(uid, purchaseToken, parsed, source);
  const acknowledged = await linklyfeAcknowledgeSubscriptionIfNeeded(
    purchaseToken,
    parsed.productId,
    parsed.acknowledgementState
  );
  return { ...parsed, acknowledged };
}

function sendLinklyfeSubscriptionError(req, res, error) {
  if (error instanceof LinklyfeSubscriptionOwnershipConflictError) {
    logMonitoringEvent(req, "subscription_ownership_conflict", {});
    return res.status(409).json({
      active: false,
      code: error.code,
      message: error.message
    });
  }

  const status = Number(error?.status || 500);
  const safeStatus = status >= 400 && status <= 599 ? status : 500;
  const code = error?.code || "subscription_verification_failed";

  if (safeStatus >= 500) {
    logBackendError(req, "subscription_verification_failed", error);
  } else {
    logMonitoringEvent(req, "subscription_verification_rejected", {
      code,
      status: safeStatus
    });
  }

  const message =
    safeStatus >= 500
      ? "Subscription verification is temporarily unavailable."
      : error?.message || "Subscription verification failed.";

  return res.status(safeStatus).json({
    active: false,
    code,
    message
  });
}

// --------------------------------------------------
// HELPERS (Evidence Search)
// --------------------------------------------------

function safeString(x) {
  return typeof x === "string" ? x : "";
}

function extractDomain(url) {
  try {
    const u = new URL(url);
    return u.hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

function normalizePlaceQuery(text) {
  return safeString(text).replace(/\s+/g, " ").trim();
}

function normalizeComparableText(text) {
  return normalizePlaceQuery(text)
    .toLowerCase()
    .replace(/[’']/g, "")
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function tokenizeComparableText(text) {
  return normalizeComparableText(text)
    .split(" ")
    .map((x) => x.trim())
    .filter(Boolean);
}

// Very simple credibility heuristic (Phase 3b-ready; replace later)
function credibilityScoreFor(url, source) {
  const d = (extractDomain(url) || "").toLowerCase();
  const s = (safeString(source) || "").toLowerCase();

  const high = [
    "reuters.com",
    "apnews.com",
    "bbc.co.uk",
    "bbc.com",
    "ft.com",
    "wsj.com",
    "economist.com",
    "investopedia.com",
    "sec.gov",
    "federalreserve.gov",
    "bls.gov",
    "whitehouse.gov",
    "cdc.gov",
    "nih.gov",
    "who.int",
    "oecd.org",
    "worldbank.org",
    "imf.org",
    "nber.org",
    "nature.com",
    "science.org"
  ];

  const mid = [
    "wikipedia.org",
    "nerdwallet.com",
    "bankrate.com",
    "morningstar.com",
    "khanacademy.org"
  ];

  if (high.includes(d)) return 86;
  if (mid.includes(d)) return 78;
  if (d) return 72;
  return 60;
}


function googleAutocompleteContextTail(contextText) {
  const parts = normalizePlaceQuery(contextText)
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);

  if (parts.length >= 3) return parts.slice(-3).join(", ");
  if (parts.length >= 2) return parts.slice(-2).join(", ");
  return "";
}

function googleAutocompleteInput(query, contextText) {
  const cleanedQuery = normalizePlaceQuery(query);
  const tail = googleAutocompleteContextTail(contextText);

  if (!tail) return cleanedQuery;

  const normalizedQuery = normalizeComparableText(cleanedQuery);
  const normalizedTail = normalizeComparableText(tail);

  // Avoid duplicating region words the user already typed.
  if (normalizedTail && normalizedQuery.includes(normalizedTail)) {
    return cleanedQuery;
  }

  return `${cleanedQuery}, ${tail}`;
}

async function fetchGooglePlacePredictions(query, contextText) {
  if (!GOOGLE_PLACES_API_KEY) {
    throw new Error("Missing GOOGLE_PLACES_API_KEY in environment.");
  }

  const input = googleAutocompleteInput(query, contextText);
  const response = await fetch(
    "https://places.googleapis.com/v1/places:autocomplete",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Goog-Api-Key": GOOGLE_PLACES_API_KEY,
        "X-Goog-FieldMask": [
          "suggestions.placePrediction.placeId",
          "suggestions.placePrediction.text.text",
          "suggestions.placePrediction.structuredFormat.mainText.text",
          "suggestions.placePrediction.structuredFormat.secondaryText.text"
        ].join(",")
      },
      body: JSON.stringify({
        input,
        includeQueryPredictions: false,
        languageCode: "en"
      })
    }
  );

  if (!response.ok) {
    throw new Error(`Google Places autocomplete failed with status ${response.status}`);
  }

  const data = await response.json();
  return Array.isArray(data?.suggestions) ? data.suggestions : [];
}

function googlePlaceSuggestionFromPrediction(suggestion) {
  const prediction = suggestion?.placePrediction;
  if (!prediction) return null;

  const placeId = safeString(prediction?.placeId).trim();
  const title = safeString(prediction?.structuredFormat?.mainText?.text).trim();
  const subtitle = safeString(prediction?.structuredFormat?.secondaryText?.text).trim();
  const fullText = safeString(prediction?.text?.text).trim();

  if (!placeId || (!title && !fullText)) return null;

  return {
    id: placeId,
    title: title || fullText,
    subtitle,
    selectionText: fullText || [title, subtitle].filter(Boolean).join(", "),
    lat: null,
    lng: null
  };
}


function routeInputText(value) {
  return safeString(value?.text).trim();
}

function routeInputPlaceId(value) {
  return safeString(value?.placeId).trim();
}

function googleRouteWaypoint(value, contextText = "") {
  const placeId = routeInputPlaceId(value);
  if (placeId) return { placeId };

  let address = routeInputText(value);
  const context = safeString(contextText).trim();

  if (address && context) {
    const comparableAddress = normalizeComparableText(address);
    const comparableContext = normalizeComparableText(context);
    if (comparableContext && !comparableAddress.includes(comparableContext)) {
      address = `${address}, ${context}`;
    }
  }

  return address ? { address } : null;
}

function parseGoogleDurationSeconds(raw) {
  const value = safeString(raw).trim();
  if (!value.endsWith("s")) return null;
  const seconds = Number(value.slice(0, -1));
  return Number.isFinite(seconds) && seconds >= 0 ? seconds : null;
}

function routePointResponse(value) {
  const text = routeInputText(value);
  const placeId = routeInputPlaceId(value);
  return {
    query: text,
    shortName: text.split(",")[0]?.trim() || text,
    displayName: text,
    placeId,
    resolved: true,
    lat: null,
    lng: null
  };
}

async function fetchGoogleRouteSegment(points, contextText = "") {
  if (!GOOGLE_PLACES_API_KEY) {
    throw new Error("Google Maps Platform is not configured.");
  }
  if (!Array.isArray(points) || points.length < 2) {
    throw new Error("A route segment needs at least two points.");
  }

  const origin = googleRouteWaypoint(points[0], contextText);
  const destination = googleRouteWaypoint(points[points.length - 1], contextText);
  const intermediates = points
    .slice(1, -1)
    .map((point) => googleRouteWaypoint(point, contextText))
    .filter(Boolean);

  if (!origin || !destination) {
    throw new Error("Route origin and destination are required.");
  }

  const response = await fetch(
    "https://routes.googleapis.com/directions/v2:computeRoutes",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Goog-Api-Key": GOOGLE_PLACES_API_KEY,
        "X-Goog-FieldMask": [
          "routes.distanceMeters",
          "routes.duration",
          "routes.legs.distanceMeters",
          "routes.legs.duration"
        ].join(",")
      },
      body: JSON.stringify({
        origin,
        destination,
        intermediates,
        travelMode: "DRIVE",
        computeAlternativeRoutes: false
      })
    }
  );

  if (!response.ok) {
    throw new Error(`Google Routes failed with status ${response.status}`);
  }

  const data = await response.json();
  const route = Array.isArray(data?.routes) ? data.routes[0] : null;
  if (!route) {
    throw new Error("Google Routes returned no route.");
  }

  const legs = Array.isArray(route?.legs)
    ? route.legs.map((leg) => ({
        distanceMeters:
          typeof leg?.distanceMeters === "number" && Number.isFinite(leg.distanceMeters)
            ? Math.max(0, Math.round(leg.distanceMeters))
            : null,
        durationSeconds: parseGoogleDurationSeconds(leg?.duration)
      }))
    : [];

  return {
    legs,
    distanceMeters:
      typeof route?.distanceMeters === "number" && Number.isFinite(route.distanceMeters)
        ? Math.max(0, Math.round(route.distanceMeters))
        : legs.reduce((sum, leg) => sum + (leg.distanceMeters || 0), 0),
    durationSeconds:
      parseGoogleDurationSeconds(route?.duration) ??
      legs.reduce((sum, leg) => sum + (leg.durationSeconds || 0), 0)
  };
}

async function computeGoogleOrderedRoute(allPoints, contextText = "") {
  const MAX_POINTS_PER_ESSENTIALS_REQUEST = 12;
  const allLegs = [];
  let totalDistanceMeters = 0;
  let totalDurationSeconds = 0;
  let segmentCount = 0;

  let startIndex = 0;
  while (startIndex < allPoints.length - 1) {
    const endIndex = Math.min(
      allPoints.length - 1,
      startIndex + MAX_POINTS_PER_ESSENTIALS_REQUEST - 1
    );
    const segmentPoints = allPoints.slice(startIndex, endIndex + 1);
    const segment = await fetchGoogleRouteSegment(segmentPoints, contextText);

    allLegs.push(...segment.legs);
    totalDistanceMeters += segment.distanceMeters || 0;
    totalDurationSeconds += segment.durationSeconds || 0;
    segmentCount += 1;
    startIndex = endIndex;
  }

  if (allLegs.length !== allPoints.length - 1) {
    throw new Error("Google Routes returned an unexpected leg count.");
  }

  return {
    legs: allLegs,
    totalDistanceMeters,
    totalDurationSeconds,
    segmentCount
  };
}

// --------------------------------------------------
// RECIPE REMIX LIVE IMAGE HELPERS (RUNWARE)
// --------------------------------------------------

function cleanRecipeRemixImageText(raw, maxLength = 1800) {
  return safeString(raw)
    .replace(/\*\*/g, "")
    .replace(/^\s*#{1,6}\s*/gm, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLength);
}

function recipeRemixNamedTitleMatch(line) {
  const value = safeString(line).trim();
  if (!value) return null;

  // Normal contract form: 1. **Street Corn Chicken Bowl**
  let match = value.match(
    /^(?:#{1,4}\s*)?(\d{1,2})[.)]\s+\*\*([^*]{3,100})\*\*(?:\s*[:—–-]\s*(.*))?$/
  );

  // Defensive alternate: **1. Street Corn Chicken Bowl**
  if (!match) {
    match = value.match(
      /^(?:#{1,4}\s*)?\*\*(\d{1,2})[.)]\s+([^*]{3,100})\*\*(?:\s*[:—–-]\s*(.*))?$/
    );
  }

  if (!match) return null;

  const title = safeString(match[2])
    .replace(/\*\*/g, "")
    .trim()
    .replace(/:$/, "")
    .trim();

  if (title.length < 3 || title.length > 100) return null;

  return {
    number: Number(match[1]),
    title,
    inlineTail: safeString(match[3]).trim()
  };
}

function isRecipeRemixFollowingTopLevelHeading(line) {
  const cleaned = safeString(line)
    .trim()
    .replace(/^#{1,4}\s*/, "")
    .replace(/\*\*/g, "")
    .replace(/:$/, "")
    .trim()
    .toLowerCase();

  return [
    "easiest remix",
    "mild version",
    "ingredient swaps"
  ].includes(cleaned);
}

function extractRecipeRemixImageSections(rawResult) {
  const lines = safeString(rawResult)
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .split("\n");

  const starts = [];

  for (let index = 0; index < lines.length; index += 1) {
    const match = recipeRemixNamedTitleMatch(lines[index]);
    if (!match) continue;

    starts.push({
      index,
      title: match.title,
      inlineTail: match.inlineTail
    });

    if (starts.length >= 3) break;
  }

  if (starts.length === 0) return [];

  return starts.map((start, position) => {
    let endIndex =
      position + 1 < starts.length
        ? starts[position + 1].index
        : lines.length;

    // Do not absorb optional top-level sections into the third image description.
    for (let index = start.index + 1; index < endIndex; index += 1) {
      if (isRecipeRemixFollowingTopLevelHeading(lines[index])) {
        endIndex = index;
        break;
      }
    }

    const bodyLines = [];
    if (start.inlineTail) bodyLines.push(start.inlineTail);
    bodyLines.push(...lines.slice(start.index + 1, endIndex));

    return {
      title: start.title,
      details: cleanRecipeRemixImageText(bodyLines.join("\n"))
    };
  });
}

function buildRecipeRemixRunwarePrompt({
  baseDish,
  cuisine,
  remixType,
  title,
  details
}) {
  return [
    "Photorealistic food photography of one finished meal for a modern recipe app.",
    `Dish: ${title}.`,
    baseDish ? `Original dish being remixed: ${baseDish}.` : "",
    cuisine ? `Cuisine / flavor direction: ${cuisine}.` : "",
    remixType ? `Requested finished format: ${remixType}.` : "",
    details ? `Recipe details to visually honor: ${details}` : "",
    "Match the named dish and its described visible ingredients as closely as possible. Preserve the correct main protein or center and the requested dish format.",
    "Show one complete finished serving only. Tight appetizing crop, realistic food textures, natural soft lighting, clean plating, believable portions.",
    "No people, no hands, no packaging, no restaurant scene, no text, no labels, no logos, no UI, no collage.",
    "Use the serving vessel that naturally fits the dish. The food should fill most of the frame and look like a real meal rather than an advertisement."
  ].filter(Boolean).join("\n");
}

function buildSharedResultRunwarePrompt({ modeKey, title }) {
  if (modeKey === "fitness/quick") {
    return [
      "Photorealistic fitness reference image for a modern workout app.",
      `Exercise: ${title}.`,
      "Show one adult demonstrating this single exercise with safe, recognizable, conventional form at a clear point in the movement.",
      "Use only the equipment naturally required by the named exercise. Keep the full body or all relevant limbs visible when practical.",
      "Neutral uncluttered gym or home-workout setting, realistic anatomy, realistic proportions, natural lighting, clean instructional composition.",
      "One person, one exercise, one continuous camera view.",
      "No collage, no before-and-after, no multiple poses, no arrows, no diagrams, no text, no labels, no logos, no UI, no watermark."
    ].join("\n");
  }

  return [
    "Photorealistic food photography of one finished meal for a modern recipe or fitness app.",
    `Dish: ${title}.`,
    "Match the named meal as closely as possible using believable visible ingredients and portions.",
    "Show one complete finished serving only. Tight appetizing crop, realistic food textures, natural soft lighting, clean plating.",
    "No people, no hands, no packaging, no restaurant scene, no text, no labels, no logos, no UI, no collage.",
    "Use the serving vessel that naturally fits the meal. The food should fill most of the frame and look like a real meal rather than an advertisement."
  ].join("\n");
}

async function fetchRunwareRecipeRemixBatch(tasks) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), RUNWARE_IMAGE_GENERATION_TIMEOUT_MS);
  timeout.unref?.();

  try {
    const response = await fetch(RUNWARE_API_URL, {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${RUNWARE_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(tasks),
      signal: controller.signal
    });

    // Always read Runware's JSON body before deciding success/failure. Their error
    // payload identifies the rejected parameter/code; keeping those two fields on
    // the thrown error gives Render useful diagnostics without logging user prompts.
    const payload = await response.json().catch(() => ({}));
    const data = Array.isArray(payload?.data) ? payload.data : [];
    const upstreamErrors = Array.isArray(payload?.errors) ? payload.errors : [];

    if (!response.ok) {
      const firstError = upstreamErrors[0] || {};
      const error = new Error(`Runware request failed with status ${response.status}`);
      error.status = response.status;
      error.runwareCode = safeString(firstError?.code).slice(0, 100) || undefined;
      error.runwareParameter = safeString(firstError?.parameter).slice(0, 120) || undefined;
      throw error;
    }

    if (data.length === 0) {
      const firstError = upstreamErrors[0] || {};
      const error = new Error(`Runware returned no image data (errors=${upstreamErrors.length})`);
      error.runwareCode = safeString(firstError?.code).slice(0, 100) || undefined;
      error.runwareParameter = safeString(firstError?.parameter).slice(0, 120) || undefined;
      throw error;
    }

    return data;
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchRunwareImageAsBase64(imageURL) {
  const cleanedURL = safeString(imageURL).trim();
  if (!cleanedURL) return "";

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), RUNWARE_IMAGE_DOWNLOAD_TIMEOUT_MS);
  timeout.unref?.();

  try {
    const response = await fetch(cleanedURL, { method: "GET", signal: controller.signal });
    if (!response.ok) return "";

    const contentType = safeString(response.headers.get("content-type")).toLowerCase();
    if (contentType && !contentType.startsWith("image/")) return "";

    const arrayBuffer = await response.arrayBuffer();
    if (!arrayBuffer || arrayBuffer.byteLength === 0) return "";
    return Buffer.from(arrayBuffer).toString("base64");
  } finally {
    clearTimeout(timeout);
  }
}

async function generateRecipeRemixImagesWithRunware({
  baseDish,
  cuisine,
  remixType,
  sections
}) {
  const taskMeta = sections.slice(0, 3).map((section) => ({
    taskUUID: randomUUID(),
    title: section.title,
    prompt: buildRecipeRemixRunwarePrompt({
      baseDish,
      cuisine,
      remixType,
      title: section.title,
      details: section.details
    })
  }));

  // Keep the Runware request intentionally minimal and aligned to the documented
  // text-to-image REST example. Runware returns its default temporary imageURL;
  // LinkLyfe immediately downloads that URL server-side and sends base64 to Android,
  // so the app never depends on loading a Runware-hosted URL itself.
  const tasks = taskMeta.map((item) => ({
    taskType: "imageInference",
    taskUUID: item.taskUUID,
    model: RUNWARE_RECIPE_REMIX_MODEL,
    positivePrompt: item.prompt,
    width: 1024,
    height: 1024
  }));

  const data = await fetchRunwareRecipeRemixBatch(tasks);
  const byTaskUUID = new Map(
    data
      .filter((item) => safeString(item?.taskUUID).trim())
      .map((item) => [safeString(item.taskUUID).trim(), item])
  );

  const resolved = await Promise.all(taskMeta.map(async (meta) => {
    const item = byTaskUUID.get(meta.taskUUID);
    if (!item) return null;

    const imageURL = safeString(item?.imageURL).trim();
    if (!imageURL) return null;

    const imageBase64 = await fetchRunwareImageAsBase64(imageURL).catch(() => "");
    if (!imageBase64) return null;

    const cost = Number(item?.cost);
    return {
      title: meta.title,
      imageBase64,
      mimeType: "image/jpeg",
      imageUUID: safeString(item?.imageUUID).trim() || undefined,
      costUsd: Number.isFinite(cost) && cost >= 0 ? cost : undefined
    };
  }));

  return resolved.filter(Boolean);
}

async function generateSharedResultImagesWithRunware({
  modeKey,
  requestedTitles
}) {
  const taskMeta = requestedTitles.slice(0, 4).map((title) => ({
    taskUUID: randomUUID(),
    title,
    prompt: buildSharedResultRunwarePrompt({ modeKey, title })
  }));

  const tasks = taskMeta.map((item) => ({
    taskType: "imageInference",
    taskUUID: item.taskUUID,
    model: RUNWARE_RECIPE_REMIX_MODEL,
    positivePrompt: item.prompt,
    width: 1024,
    height: 1024
  }));

  const data = await fetchRunwareRecipeRemixBatch(tasks);
  const byTaskUUID = new Map(
    data
      .filter((item) => safeString(item?.taskUUID).trim())
      .map((item) => [safeString(item.taskUUID).trim(), item])
  );

  const resolved = await Promise.all(taskMeta.map(async (meta) => {
    const item = byTaskUUID.get(meta.taskUUID);
    if (!item) return null;

    const imageURL = safeString(item?.imageURL).trim();
    if (!imageURL) return null;

    const imageBase64 = await fetchRunwareImageAsBase64(imageURL).catch(() => "");
    if (!imageBase64) return null;

    const cost = Number(item?.cost);
    return {
      title: meta.title,
      imageBase64,
      mimeType: "image/jpeg",
      imageUUID: safeString(item?.imageUUID).trim() || undefined,
      costUsd: Number.isFinite(cost) && cost >= 0 ? cost : undefined
    };
  }));

  return resolved.filter(Boolean);
}

// --------------------------------------------------
// EXPLORE POST IMAGE HELPERS (RUNWARE)
// --------------------------------------------------

function buildExplorePostRunwarePrompt(description) {
  const cleanedDescription = cleanRecipeRemixImageText(description, 500);
  return [
    "Create one polished image for a modern social app post.",
    `User image idea: ${cleanedDescription}.`,
    "Follow the user's requested subject and setting while keeping the result suitable for a general-audience community feed.",
    "Use one coherent scene and one camera viewpoint. Make the main subject clear, visually appealing, and realistic unless the description clearly asks for an illustration-like concept.",
    "No collage, split screen, multiple panels, phone UI, app UI, infographic, poster, text, captions, labels, logos, or watermark."
  ].join("\n");
}

async function generateExplorePostImageWithRunware(description) {
  const taskUUID = randomUUID();
  const task = {
    taskType: "imageInference",
    taskUUID,
    model: RUNWARE_RECIPE_REMIX_MODEL,
    positivePrompt: buildExplorePostRunwarePrompt(description),
    width: 1024,
    height: 1024
  };

  const data = await fetchRunwareRecipeRemixBatch([task]);
  const item = data.find((candidate) => safeString(candidate?.taskUUID).trim() === taskUUID) || data[0];
  const imageURL = safeString(item?.imageURL).trim();
  if (!imageURL) return null;

  const imageBase64 = await fetchRunwareImageAsBase64(imageURL).catch(() => "");
  if (!imageBase64) return null;

  const cost = Number(item?.cost);
  return {
    imageBase64,
    mimeType: "image/jpeg",
    imageUUID: safeString(item?.imageUUID).trim() || undefined,
    costUsd: Number.isFinite(cost) && cost >= 0 ? cost : undefined
  };
}


// --------------------------------------------------
// CUSTOM FLOW IMAGE HELPERS (RUNWARE)
// --------------------------------------------------

function buildCustomFlowRunwarePrompt(description) {
  const cleanedDescription = cleanRecipeRemixImageText(description, 1200);
  return [
    "Create one polished standalone image that directly follows the user's clarified request.",
    `User request and follow-up details: ${cleanedDescription}.`,
    "Preserve the requested subject, visual style, setting, composition, mood, colors, and important details when they are provided.",
    "Use one coherent final image rather than a collage or multiple alternatives unless the user explicitly requested a multi-panel composition.",
    "Do not add a watermark. Do not invent brand names, claims, or readable text that the user did not request."
  ].join("\n");
}

async function generateCustomFlowImageWithRunware(description) {
  const taskUUID = randomUUID();
  const task = {
    taskType: "imageInference",
    taskUUID,
    model: RUNWARE_RECIPE_REMIX_MODEL,
    positivePrompt: buildCustomFlowRunwarePrompt(description),
    width: 1024,
    height: 1024
  };

  const data = await fetchRunwareRecipeRemixBatch([task]);
  const item = data.find((candidate) => safeString(candidate?.taskUUID).trim() === taskUUID) || data[0];
  const imageURL = safeString(item?.imageURL).trim();
  if (!imageURL) return null;

  const imageBase64 = await fetchRunwareImageAsBase64(imageURL).catch(() => "");
  if (!imageBase64) return null;

  const cost = Number(item?.cost);
  return {
    imageBase64,
    mimeType: "image/jpeg",
    imageUUID: safeString(item?.imageUUID).trim() || undefined,
    costUsd: Number.isFinite(cost) && cost >= 0 ? cost : undefined
  };
}

// --------------------------------------------------
// TRIP LIVE IMAGE HELPERS (RUNWARE)
// --------------------------------------------------

function buildTripRunwarePrompt({ modeKey, destination, dates, tripGoal }) {
  const modeDirection = modeKey === "trip/highlights"
    ? "Create one clean destination photograph that captures a recognizable highlight or defining atmosphere of the place."
    : "Create one clean destination photograph suitable as the hero image for a trip plan.";

  return [
    "Generate a single photorealistic travel photograph, as if captured by one camera in one moment.",
    modeDirection,
    `Destination: ${destination}.`,
    dates ? `Season/date context only: ${dates}.` : "",
    tripGoal ? `Use this only to choose the mood or type of scenery: ${tripGoal}.` : "",
    "Choose one believable scenic or landmark-oriented view strongly associated with the destination. Use one continuous composition and one camera viewpoint.",
    "Natural light, realistic colors, realistic architecture and landscape, editorial travel-photography quality.",
    "ABSOLUTELY NO collage, diptych, split screen, side-by-side images, montage, multiple panels, inset pictures, picture-in-picture, poster, brochure, map, itinerary, schedule, cards, document, phone screen, UI, infographic, or graphic-design layout.",
    "ABSOLUTELY NO readable words, letters, numbers, captions, labels, titles, dates, notes, logos, watermarks, signs, banners, or typography anywhere in the image.",
    "Do not visualize the written trip plan. Do not add explanatory information. Output only the photographic scene."
  ].filter(Boolean).join("\n");
}

async function generateTripImageWithRunware(input) {
  const taskUUID = randomUUID();
  const task = {
    taskType: "imageInference",
    taskUUID,
    model: RUNWARE_RECIPE_REMIX_MODEL,
    positivePrompt: buildTripRunwarePrompt(input),
    width: 1024,
    height: 1024
  };

  const data = await fetchRunwareRecipeRemixBatch([task]);
  const item = data.find((candidate) => safeString(candidate?.taskUUID).trim() === taskUUID) || data[0];
  const imageURL = safeString(item?.imageURL).trim();
  if (!imageURL) return null;

  const imageBase64 = await fetchRunwareImageAsBase64(imageURL).catch(() => "");
  if (!imageBase64) return null;

  const cost = Number(item?.cost);
  return {
    imageBase64,
    mimeType: "image/jpeg",
    imageUUID: safeString(item?.imageUUID).trim() || undefined,
    costUsd: Number.isFinite(cost) && cost >= 0 ? cost : undefined
  };
}

// --------------------------------------------------
// HEALTH CHECK
// --------------------------------------------------
app.get("/", (req, res) => {
  res.json({ status: "ok", message: "HelloAI backend is running 🚀" });
});

// --------------------------------------------------
// GOOGLE PLACES AUTOCOMPLETE (DISTANCE ROUTE PLANNER)
// Expects: { query: string, contextText?: string }
// Returns Google place predictions only; no Place Details request is made.
// Free-form typing remains valid if no suggestion is selected.
// --------------------------------------------------
app.post(
  "/place_autosuggest",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3PlaceAutosuggestLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
  try {
    const bodyShapeError = validateAllowedKeys(
      req.body,
      ["query", "contextText"]
    );
    if (bodyShapeError) {
      return respondPhase3ValidationError(res, bodyShapeError);
    }

    const queryTypeError = validateStringValue(req.body.query, {
      fieldName: "query",
      required: true,
      minLength: 3,
      maxLength: 180
    });
    if (queryTypeError) {
      return respondPhase3ValidationError(res, queryTypeError);
    }

    const contextTypeError = validateStringValue(req.body.contextText, {
      fieldName: "contextText",
      required: false,
      maxLength: 220
    });
    if (contextTypeError) {
      return respondPhase3ValidationError(res, contextTypeError);
    }

    const query = normalizePlaceQuery(req.body.query);
    const contextText = normalizePlaceQuery(req.body.contextText);

    if (!GOOGLE_PLACES_API_KEY) {
      logMonitoringEvent(req, "provider_config_missing", { provider: "google_places" });
      return res.status(503).json({ error: "Place suggestions are temporarily unavailable." });
    }

    const rawSuggestions = await fetchGooglePlacePredictions(query, contextText);
    const items = [];

    for (const suggestion of rawSuggestions) {
      if (items.length >= 5) break;
      const item = googlePlaceSuggestionFromPrediction(suggestion);
      if (item) items.push(item);
    }

    return res.json({
      provider: "google_maps",
      items
    });
  } catch (err) {
    logBackendError(req, "place_autosuggest_failed", err);
    return res.status(502).json({ error: "Place suggestions are temporarily unavailable." });
  }
});

// --------------------------------------------------
// P29.1 MOMENTS TRAVEL SHORTLIST — GOOGLE PLACES TEXT SEARCH
// Real named places in the result UI; no room inventory or fare claims.
// Same user identity, App Check, entitlement and rate-limit gates as Route Planner.
// --------------------------------------------------
async function linklyfeTravelTextSearch(textQuery) {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 10000);
  try {
    const response = await fetch("https://places.googleapis.com/v1/places:searchText", {
      method: "POST",
      signal: abort.signal,
      headers: {
        "Content-Type": "application/json",
        "X-Goog-Api-Key": GOOGLE_PLACES_API_KEY,
        "X-Goog-FieldMask": "places.id,places.displayName,places.formattedAddress,places.rating,places.userRatingCount,places.googleMapsUri,places.primaryType"
      },
      body: JSON.stringify({ textQuery, pageSize: 8, languageCode: "en" })
    });
    if (!response.ok) throw new Error(`Google Places Text Search status ${response.status}`);
    const json = await response.json();
    return (Array.isArray(json.places) ? json.places : [])
      .filter(place => place?.id && place?.displayName?.text)
      .map(place => ({
        placeId: String(place.id),
        name: String(place.displayName.text).slice(0, 140),
        address: String(place.formattedAddress || "").slice(0, 240),
        rating: typeof place.rating === "number" ? place.rating : null,
        reviewCount: Number.isInteger(place.userRatingCount) ? place.userRatingCount : null,
        mapsUrl: /^(https:\/\/www\.google\.com\/maps\/|https:\/\/maps\.google\.com\/)/.test(String(place.googleMapsUri || ""))
          ? place.googleMapsUri : "",
        type: String(place.primaryType || "")
      }))
      .slice(0, 3);
  } finally {
    clearTimeout(timer);
  }
}

app.post(
  "/travel_recommendations",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3TravelRecommendationsLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
    try {
      const shapeError = validateAllowedKeys(req.body, [
        "destination", "method", "accommodation", "stayPreference"
      ]);
      if (shapeError) return respondPhase3ValidationError(res, shapeError);
      for (const [key, limit, required] of [
        ["destination", 140, true], ["method", 60, false],
        ["accommodation", 60, false], ["stayPreference", 60, false]
      ]) {
        const reason = validateStringValue(req.body[key], {
          fieldName: key, required, minLength: required ? 2 : 0, maxLength: limit
        });
        if (reason) return respondPhase3ValidationError(res, reason);
      }
      if (!GOOGLE_PLACES_API_KEY) {
        return res.status(503).json({ error: "Travel recommendations are unavailable." });
      }
      const destination = normalizePlaceQuery(req.body.destination);
      // Only accept a short, known category from the user's mini-app selection;
      // do not let arbitrary input become a third-party search instruction.
      const requestedMethod = String(req.body.method || "").toLowerCase();
      const method = requestedMethod.includes("drive") ? "Drive"
        : requestedMethod.includes("train") ? "Train"
        : requestedMethod.includes("bus") ? "Bus"
        : requestedMethod.includes("flight") ? "Flight" : "Flexible";
      const stayInput = String(req.body.accommodation || "").toLowerCase();
      const stayType = stayInput.includes("rental") ? "vacation rentals"
        : stayInput.includes("resort") ? "resorts" : "hotels";
      const prefInput = String(req.body.stayPreference || "").toLowerCase();
      const comfort = prefInput.includes("upscale") ? "upscale "
        : prefInput.includes("budget") ? "budget "
        : prefInput.includes("mid") ? "mid range " : "";
      const transportKind = {
        Drive: "parking garages", Train: "train stations",
        Bus: "bus stations", Flight: "airports",
        Flexible: "public transport stations"
      }[method];
      const [stays, transport] = await Promise.all([
        linklyfeTravelTextSearch(`${comfort}${stayType} in ${destination}`),
        linklyfeTravelTextSearch(`${transportKind} in ${destination}`)
      ]);
      return res.json({
        provider: "google_places_text_search", destination, method,
        // Real place suggestions, NOT booked rooms, verified prices or flight tickets.
        stays, transport
      });
    } catch (error) {
      logBackendError(req, "travel_recommendations_failed", error);
      return res.status(502).json({ error: "Travel recommendations are temporarily unavailable." });
    }
  }
);

// --------------------------------------------------
// GOOGLE ROUTES — DISTANCE ROUTE PLANNER
// Selected Google Places predictions use Place IDs.
// Free-typed entries fall back to address strings.
// Stop order is preserved; Pro waypoint optimization is not enabled.
// --------------------------------------------------
app.post(
  "/route_compute",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3RouteComputeLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
  try {
    const bodyShapeError = validateAllowedKeys(
      req.body,
      ["start", "end", "stops", "contextText"]
    );
    if (bodyShapeError) {
      return respondPhase3ValidationError(res, bodyShapeError);
    }

    const startError = validateRouteLocationObject(
      req.body.start,
      "start"
    );
    if (startError) {
      return respondPhase3ValidationError(res, startError);
    }

    const endError = validateRouteLocationObject(
      req.body.end,
      "end"
    );
    if (endError) {
      return respondPhase3ValidationError(res, endError);
    }

    if (!Array.isArray(req.body.stops)) {
      return respondPhase3ValidationError(
        res,
        "stops must be an array."
      );
    }

    if (req.body.stops.length < 1 || req.body.stops.length > 50) {
      return respondPhase3ValidationError(
        res,
        "stops must contain between 1 and 50 items."
      );
    }

    for (let index = 0; index < req.body.stops.length; index += 1) {
      const stopError = validateRouteLocationObject(
        req.body.stops[index],
        `stops[${index}]`
      );
      if (stopError) {
        return respondPhase3ValidationError(res, stopError);
      }
    }

    const contextError = validateStringValue(req.body.contextText, {
      fieldName: "contextText",
      required: false,
      maxLength: 240
    });
    if (contextError) {
      return respondPhase3ValidationError(res, contextError);
    }

    const start = req.body.start;
    const end = req.body.end;
    const rawStops = req.body.stops;
    const contextText = normalizePlaceQuery(req.body.contextText);

    if (!GOOGLE_PLACES_API_KEY) {
      logMonitoringEvent(req, "provider_config_missing", { provider: "google_routes" });
      return res.status(503).json({ error: "Route calculation is temporarily unavailable." });
    }

    const startText = routeInputText(start);
    const endText = routeInputText(end);

    const stops = rawStops.map((value) => ({
      text: routeInputText(value),
      placeId: routeInputPlaceId(value)
    }));

    const normalizedStart = {
      text: startText,
      placeId: routeInputPlaceId(start)
    };
    const normalizedEnd = {
      text: endText,
      placeId: routeInputPlaceId(end)
    };

    const allPoints = [normalizedStart, ...stops, normalizedEnd];
    const computed = await computeGoogleOrderedRoute(allPoints, contextText);

    return res.json({
      provider: "google_routes",
      start: routePointResponse(normalizedStart),
      end: routePointResponse(normalizedEnd),
      stops: stops.map(routePointResponse),
      legs: computed.legs,
      totalDistanceMeters: computed.totalDistanceMeters,
      totalDurationSeconds: computed.totalDurationSeconds,
      segmentCount: computed.segmentCount
    });
  } catch (err) {
    logBackendError(req, "route_compute_failed", err);
    return res.status(502).json({ error: "Route calculation is temporarily unavailable." });
  }
});

// --------------------------------------------------
// EXPLORE POST IMAGE — RUNWARE
// Expects: { description }
// Returns one transient base64 JPEG for composer preview. Persistence is Android-owned
// only after the user publishes, so abandoned previews never create cloud media.
// --------------------------------------------------
app.post(
  "/explore_image",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3ExploreImageLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
    try {
      const validationError = validateExploreImageBody(req.body || {});
      if (validationError) return respondPhase3ValidationError(res, validationError);

      // Explore publishing is a signed-in feature. Do not let disposable anonymous
      // Firebase sessions become a low-cost image-generation proxy.
      if (req.linklyfeAuth?.isAnonymous) {
        logMonitoringEvent(req, "explore_image_rejected", { reason: "anonymous_session" });
        return res.status(403).json({
          error: true,
          message: "Sign in to generate Explore post images."
        });
      }

      if (!RUNWARE_API_KEY) {
        logMonitoringEvent(req, "provider_config_missing", { provider: "runware" });
        return res.status(503).json({
          error: true,
          message: "Explore images are temporarily unavailable."
        });
      }

      const description = safeString(req.body.description).trim();
      const startedAt = Date.now();
      logMonitoringEvent(req, "explore_image_started", {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        timeoutMs: RUNWARE_IMAGE_GENERATION_TIMEOUT_MS,
        imageDownloadTimeoutMs: RUNWARE_IMAGE_DOWNLOAD_TIMEOUT_MS
      });

      const image = await generateExplorePostImageWithRunware(description);
      const generationMs = Date.now() - startedAt;

      if (!image) {
        logMonitoringEvent(req, "explore_image_empty", {});
        return res.status(502).json({
          error: true,
          message: "Explore images are temporarily unavailable."
        });
      }

      logMonitoringEvent(req, "explore_image_completed", {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        generationMs
      });

      return res.json({
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        ...image,
        generationMs
      });
    } catch (err) {
      logBackendError(req, "explore_image_failed", err, {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        timedOut: err?.name === "AbortError",
        runwareCode: safeString(err?.runwareCode).slice(0, 100) || undefined,
        runwareParameter: safeString(err?.runwareParameter).slice(0, 120) || undefined
      });
      return res.status(502).json({
        error: true,
        message: "Explore images are temporarily unavailable."
      });
    }
  }
);


// --------------------------------------------------
// CUSTOM FLOW IMAGE — RUNWARE
// Expects: { description }
// Returns one transient base64 JPEG. Custom Flow follow-up questions happen before
// this call; the image itself is the final result and has no Custom Flow More menu.
// --------------------------------------------------
app.post(
  "/custom_flow_image",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3CustomFlowImageLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
    try {
      const validationError = validateCustomFlowImageBody(req.body || {});
      if (validationError) return respondPhase3ValidationError(res, validationError);

      if (!RUNWARE_API_KEY) {
        logMonitoringEvent(req, "provider_config_missing", { provider: "runware" });
        return res.status(503).json({
          error: true,
          message: "Custom Flow images are temporarily unavailable."
        });
      }

      const description = safeString(req.body.description).trim();
      const startedAt = Date.now();
      logMonitoringEvent(req, "custom_flow_image_started", {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        timeoutMs: RUNWARE_IMAGE_GENERATION_TIMEOUT_MS,
        imageDownloadTimeoutMs: RUNWARE_IMAGE_DOWNLOAD_TIMEOUT_MS
      });

      const image = await generateCustomFlowImageWithRunware(description);
      const generationMs = Date.now() - startedAt;

      if (!image) {
        logMonitoringEvent(req, "custom_flow_image_empty", {});
        return res.status(502).json({
          error: true,
          message: "Custom Flow images are temporarily unavailable."
        });
      }

      logMonitoringEvent(req, "custom_flow_image_completed", {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        generationMs
      });

      return res.json({
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        ...image,
        generationMs
      });
    } catch (err) {
      logBackendError(req, "custom_flow_image_failed", err, {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        timedOut: err?.name === "AbortError",
        runwareCode: safeString(err?.runwareCode).slice(0, 100) || undefined,
        runwareParameter: safeString(err?.runwareParameter).slice(0, 120) || undefined
      });
      return res.status(502).json({
        error: true,
        message: "Custom Flow images are temporarily unavailable."
      });
    }
  }
);

// --------------------------------------------------
// TRIP LIVE IMAGE — RUNWARE
// Expects: { modeKey, destination, dates?, tripGoal?, result }
// Returns one base64 JPEG. Text generation is already complete before Android calls this.
// --------------------------------------------------
app.post(
  "/trip_image",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3TripImageLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
    try {
      const validationError = validateTripImageBody(req.body || {});
      if (validationError) return respondPhase3ValidationError(res, validationError);

      if (!RUNWARE_API_KEY) {
        logMonitoringEvent(req, "provider_config_missing", { provider: "runware" });
        return res.status(503).json({
          error: true,
          message: "Trip images are temporarily unavailable."
        });
      }

      const input = {
        modeKey: safeString(req.body.modeKey).trim(),
        destination: safeString(req.body.destination).trim(),
        dates: safeString(req.body.dates).trim(),
        tripGoal: safeString(req.body.tripGoal).trim(),
        result: safeString(req.body.result)
      };

      const startedAt = Date.now();
      logMonitoringEvent(req, "trip_image_started", {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        modeKey: input.modeKey,
        timeoutMs: RUNWARE_IMAGE_GENERATION_TIMEOUT_MS,
        imageDownloadTimeoutMs: RUNWARE_IMAGE_DOWNLOAD_TIMEOUT_MS
      });

      const image = await generateTripImageWithRunware(input);
      const generationMs = Date.now() - startedAt;

      if (!image) {
        logMonitoringEvent(req, "trip_image_empty", { modeKey: input.modeKey });
        return res.status(502).json({
          error: true,
          message: "Trip images are temporarily unavailable."
        });
      }

      logMonitoringEvent(req, "trip_image_completed", {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        modeKey: input.modeKey,
        generationMs
      });

      return res.json({
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        ...image,
        generationMs
      });
    } catch (err) {
      logBackendError(req, "trip_image_failed", err, {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        timedOut: err?.name === "AbortError",
        runwareCode: safeString(err?.runwareCode).slice(0, 100) || undefined,
        runwareParameter: safeString(err?.runwareParameter).slice(0, 120) || undefined
      });
      return res.status(502).json({
        error: true,
        message: "Trip images are temporarily unavailable."
      });
    }
  }
);

// --------------------------------------------------
// RECIPE REMIX + SUPPORTED NORMAL-MODE LIVE IMAGES — RUNWARE FLUX.2 [klein] 4B
// Recipe Remix expects: { baseDish?, cuisine?, remixType?, result }
// Supported normal modes expect: { modeKey, requestedTitles, result }
// Returns title-matched base64 JPEG images without changing /generate output.
// This route never calls another LLM.
// --------------------------------------------------
app.post(
  "/recipe_remix_images",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3RecipeRemixImageLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
    try {
      const validationError = validateRecipeRemixImagesBody(req.body || {});
      if (validationError) {
        return respondPhase3ValidationError(res, validationError);
      }

      if (!RUNWARE_API_KEY) {
        logMonitoringEvent(req, "provider_config_missing", { provider: "runware" });
        return res.status(503).json({
          error: true,
          message: "Result images are temporarily unavailable."
        });
      }

      const modeKey = safeString(req.body.modeKey).trim();
      // An expired account must not generate paid Runware images while the broad
      // trial gate remains in MONITOR for older Android clients. Other existing
      // Recipe/Fitness routes are unaffected by this opt-in thumbnail rule.
      if ((modeKey === "healthy_eating/breakfast" || modeKey === "healthy_eating/lunch") &&
          req.linklyfePremiumAccessVerified !== true) {
        return res.status(403).json({
          error: true,
          code: "subscription_required",
          message: "An active LinkLyfe trial or subscription is required."
        });
      }
      const isRecipeRemix = !modeKey;
      const baseDish = safeString(req.body.baseDish).trim();
      const cuisine = safeString(req.body.cuisine).trim();
      const remixType = safeString(req.body.remixType).trim();
      const result = safeString(req.body.result);
      const requestedTitles = Array.isArray(req.body.requestedTitles)
        ? req.body.requestedTitles
            .map((title) => safeString(title).trim())
            .filter(Boolean)
            .slice(0, 4)
        : [];

      const recipeSections = isRecipeRemix
        ? extractRecipeRemixImageSections(result).slice(0, 3)
        : [];

      // Recipe Remix keeps its existing format-driven parser. Normal visual modes
      // provide their already-parsed visible titles from Android instead.
      if (isRecipeRemix && recipeSections.length === 0) {
        logMonitoringEvent(req, "recipe_remix_images_skipped", {
          reason: "named_sections_not_found"
        });
        return res.json({
          provider: "runware",
          model: RUNWARE_RECIPE_REMIX_MODEL,
          images: [],
          partial: true,
          generationMs: 0,
          totalCostUsd: 0
        });
      }

      const requestedCount = isRecipeRemix
        ? recipeSections.length
        : requestedTitles.length;

      const startedAt = Date.now();
      logMonitoringEvent(req, "recipe_remix_images_started", {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        modeKey: modeKey || "recipe/twist",
        requested: requestedCount,
        timeoutMs: RUNWARE_IMAGE_GENERATION_TIMEOUT_MS,
        imageDownloadTimeoutMs: RUNWARE_IMAGE_DOWNLOAD_TIMEOUT_MS
      });

      const images = isRecipeRemix
        ? await generateRecipeRemixImagesWithRunware({
            baseDish,
            cuisine,
            remixType,
            sections: recipeSections
          })
        : await generateSharedResultImagesWithRunware({
            modeKey,
            requestedTitles
          });

      const generationMs = Date.now() - startedAt;
      const totalCostUsd = images.reduce(
        (sum, image) => sum + (Number(image.costUsd) || 0),
        0
      );

      logMonitoringEvent(req, "recipe_remix_images_completed", {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        modeKey: modeKey || "recipe/twist",
        requested: requestedCount,
        received: images.length,
        generationMs,
        partial: images.length !== requestedCount
      });

      if (images.length === 0) {
        logMonitoringEvent(req, "recipe_remix_images_empty", {
          modeKey: modeKey || "recipe/twist",
          requested: requestedCount
        });
        return res.status(502).json({
          error: true,
          message: "Result images are temporarily unavailable."
        });
      }

      return res.json({
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        images,
        partial: images.length !== requestedCount,
        generationMs,
        totalCostUsd
      });
    } catch (err) {
      logBackendError(req, "recipe_remix_images_failed", err, {
        provider: "runware",
        model: RUNWARE_RECIPE_REMIX_MODEL,
        timedOut: err?.name === "AbortError",
        runwareCode: safeString(err?.runwareCode).slice(0, 100) || undefined,
        runwareParameter: safeString(err?.runwareParameter).slice(0, 120) || undefined
      });
      return res.status(502).json({
        error: true,
        message: "Recipe Remix images are temporarily unavailable."
      });
    }
  }
);

// --------------------------------------------------
// MINI-BRAIN GENERATE ENDPOINT (MAIN ENDPOINT)
// --------------------------------------------------
app.post(
  "/generate",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3GenerateLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
  try {
    const validationError = validateSimplePromptBody(
      req.body,
      48000
    );
    if (validationError) {
      return respondPhase3ValidationError(res, validationError);
    }

    const prompt = req.body.prompt;

    const completion = await client.chat.completions.create({
      model: LINKLYFE_LEGACY_GENERATE_MODEL,
      messages: [
        { role: "system", content: LINKLYFE_LEGACY_GENERATE_MODEL === "gpt-4.1-mini"
          ? "You are Hello AI's smart assistant engine."
          : "You are LinkLyfe's assistant. Follow the user's embedded OUTPUT STRUCTURE and any explicitly named section headers exactly. Preserve original headings, markdown boundaries, and data layout; do not add prefatory or closing commentary. Keep all factual and safety constraints in the prompt." },
        { role: "user", content: prompt }
      ]
    });

    const output = completion.choices?.[0]?.message?.content || "";
    return res.json({ result: output });
  } catch (err) {
    logBackendError(req, "generate_failed", err);
    return res.status(500).json({ error: "Generation is temporarily unavailable." });
  }
});

// --------------------------------------------------
// V2 DISPLAY-CONTRACT GENERATION (new APK only)
// Same auth, rate limits and entitlement gate as /generate.
// Legacy APKs remain on /generate. The response stays { result: string }.
// --------------------------------------------------
function validateLinklyfeV2FormatLock(raw) {
  if (raw === undefined) return "";
  const shapeError = validateAllowedKeys(raw, [
    "modeKey", "requiredSections", "optionalSections", "sectionStrategy"
  ]);
  if (shapeError) return "Invalid formatLock.";
  if (typeof raw.modeKey !== "string" ||
      !/^[a-zA-Z][a-zA-Z0-9_/-]{0,79}$/.test(raw.modeKey)) {
    return "Invalid formatLock modeKey.";
  }
  if (!["CONTRACT_HEADERS_ONLY", "TRIP_DAY_SECTIONS", "NAMED_ALTERNATIVE_SECTIONS"]
      .includes(raw.sectionStrategy)) {
    return "Invalid formatLock sectionStrategy.";
  }
  for (const key of ["requiredSections", "optionalSections"]) {
    const values = raw[key];
    if (!Array.isArray(values) || values.length > 12 ||
        values.some((value) => typeof value !== "string" ||
          value.trim().length < 2 || value.length > 90 ||
          /[\x00-\x1f\x7f]/.test(value))) {
      return `Invalid formatLock ${key}.`;
    }
    if (new Set(values.map((value) => value.trim().toUpperCase())).size !== values.length) {
      return `Duplicate formatLock ${key}.`;
    }
  }
  return "";
}

function linklyfeV2SystemFormatGuide(lock) {
  const general = [
    "You are LinkLyfe's practical assistant engine.",
    "Treat the user's requested result format and existing section syntax as a compatibility contract for the Android result renderer.",
    "Return only the final user-facing answer. No commentary about prompts, rules, the AI or formatting.",
    "Preserve expected lists, numbering, markdown section boundaries, tables, card delimiters, schedule/day labels, and any machine-readable markers exactly as the prompt specifies.",
    "Do not add extra peer-level headings or rename section titles. Use content-specific internal labels only within their proper parent section.",
    "The model may improve natural wording inside sections but must not relax the user's safety, truthfulness, cost, date, or restriction constraints."
  ];
  if (!lock) return general.join("\n");

  // V3 / Resume Bullets only: do not mistake warnings about missing
  // experience for completed, user-facing resume bullets. This is deliberately
  // scoped to one mode; no other modes or result renderers are affected.
  if (lock.modeKey === "resume/bullets") {
    general.push(
      "Resume Bullets content quality: return polished, conventional resume bullets for actions, responsibilities, projects, or achievements actually supported by the input. Begin genuine bullets with direct past-tense action verbs.",
      "Use the user's words as evidence, not proof of a job title, job duties, qualifications, instruction experience, or employment. A target role is an aspiration, not a claim of past work.",
      "Never turn missing evidence into a resume bullet. Do not write bullets such as 'no experience was provided,' 'no metrics were supplied,' 'only personal interests were mentioned,' or other analysis of what the user did not say.",
      "If useful real actions are present but details are thin, write fewer truthful, specific-enough bullets; use short editable placeholders only for details essential to a usable bullet. Do not invent employers, metrics, dates, tools, responsibilities, or outcomes.",
      "If the achievement input consists only of likes, aspirations, song lyrics, poetry, or unrelated reflections with no verifiable action, do not disguise those as resume accomplishments. Keep the required **RESUME BULLETS** heading, then give one short, direct invitation to describe an actual task, contribution, project, or achievement instead of a fake bullet. Do not add extra headings or an apology."
    );
  }

  const required = lock.requiredSections.map((s) => s.trim());
  const optional = lock.optionalSections.map((s) => s.trim());
  if (lock.sectionStrategy === "CONTRACT_HEADERS_ONLY") {
    general.push(
      `Mode identity: ${lock.modeKey}.`,
      "Each required section heading below MUST appear as its own exact, uppercase bold markdown line in the listed order (for example **SECTION NAME**).",
      required.length ? `Required headings in order: ${required.map((s) => `**${s}**`).join(" | ")}.` : "Use the prompt's existing section syntax.",
      optional.length ? `Optional headings, only when useful, in their declared order: ${optional.map((s) => `**${s}**`).join(" | ")}.` : "No optional main sections.",
      "Do not introduce other top-level section headings. Do not put required heading names only in paragraphs or lists."
    );
  } else if (lock.sectionStrategy === "TRIP_DAY_SECTIONS") {
    general.push(
      "Trip itinerary layout: preserve the prompt's OVERVIEW and separate DAY 1 / DAY 2 / DAY 3 (and any explicitly required additional days) boundaries.",
      "Keep time-stamped activities nested under their day, not as separate top-level sections. Do not invent extra days."
    );
  } else {
    general.push(
      "Named-alternative layout: preserve separate named result/recipe alternatives as specified in the user's prompt.",
      "Keep each alternative's detailed steps inside that alternative; do not collapse them into one block or promote internal step labels to peer sections."
    );
  }
  return general.join("\n");
}

function linklyfeV2MissingRequiredHeaders(result, lock) {
  if (!lock || lock.sectionStrategy !== "CONTRACT_HEADERS_ONLY") return [];
  const headers = String(result || "").split(/\r?\n/).map((line) =>
    line.trim().replace(/^#{1,4}\s+/, "").replace(/^\*\*(.+)\*\*$/, "$1")
      .replace(/:$/, "").trim().toUpperCase()
  );
  const present = new Set(headers);
  return lock.requiredSections.filter((section) => !present.has(section.trim().toUpperCase()));
}

app.post(
  "/generate_v2",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3GenerateLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
    try {
      const bodyError = validateAllowedKeys(req.body, ["prompt", "formatLock"]);
      if (bodyError) return respondPhase3ValidationError(res, bodyError);
      const promptError = validateStringValue(req.body.prompt, {
        fieldName: "prompt", required: true, minLength: 1, maxLength: 48000
      });
      if (promptError) return respondPhase3ValidationError(res, promptError);
      const formatError = validateLinklyfeV2FormatLock(req.body.formatLock);
      if (formatError) return respondPhase3ValidationError(res, formatError);

      const lock = req.body.formatLock || null;
      const completion = await client.chat.completions.create({
        model: LINKLYFE_V2_TEXT_MODEL,
        reasoning_effort: "low",
        messages: [
          { role: "system", content: linklyfeV2SystemFormatGuide(lock) },
          { role: "user", content: req.body.prompt }
        ]
      });
      const output = String(completion.choices?.[0]?.message?.content || "").trim();
      if (!output) {
        logMonitoringEvent(req, "v2_generation_empty", { hasFormatLock: Boolean(lock) });
        return res.status(502).json({ error: "Generation returned no result." });
      }
      const missing = linklyfeV2MissingRequiredHeaders(output, lock);
      if (missing.length) {
        // Observe format failures without logging user content or rewriting results.
        // A semantic retry/repair must be tested against real modes before enablement.
        logMonitoringEvent(req, "v2_format_contract_miss", {
          modeKey: lock.modeKey, missingCount: missing.length,
          requiredCount: lock.requiredSections.length
        });
      }
      return res.json({ result: output });
    } catch (err) {
      logBackendError(req, "generate_v2_failed", err);
      return res.status(500).json({ error: "Generation is temporarily unavailable." });
    }
  }
);

// --------------------------------------------------
// AGENT SMITH ENDPOINT (NEW)
// Expects: { prompt: string }
// Returns: strict JSON matching AgentSmithScreen parser
// --------------------------------------------------
app.post(
  "/agent_smith",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3AgentSmithLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
  try {
    const validationError = validateSimplePromptBody(
      req.body,
      36000
    );
    if (validationError) {
      return respondPhase3ValidationError(res, validationError);
    }

    const prompt = req.body.prompt;

    const completion = await client.chat.completions.create({
      model: LINKLYFE_AGENT_SMITH_MODEL,
      ...(LINKLYFE_AGENT_SMITH_MODEL === "gpt-4.1-mini" ? { temperature: 0.2 } : { reasoning_effort: "low" }),
      messages: [
        { role: "system", content: "Return ONLY valid JSON. No markdown. No extra text." },
        { role: "user", content: prompt }
      ]
    });

    const raw = completion.choices?.[0]?.message?.content || "";
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      parsed = {
        answer: [raw || "Model returned empty output."],
        evidence: [],
        assumptionsAndUnknowns: ["Model did not return valid JSON."],
        warnings: ["Schema violation: non-JSON response."],
        confidence: 40,
        stoplight: "YELLOW",
        violationTags: ["SchemaViolation"],
        attemptsUsed: 1
      };
    }

    if (!Array.isArray(parsed.answer)) parsed.answer = [String(parsed.answer || "No answer.")];
    if (!Array.isArray(parsed.evidence)) parsed.evidence = [];
    if (!Array.isArray(parsed.assumptionsAndUnknowns)) parsed.assumptionsAndUnknowns = [];
    if (!Array.isArray(parsed.warnings)) parsed.warnings = [];
    if (typeof parsed.confidence !== "number") parsed.confidence = 60;
    if (!parsed.stoplight) parsed.stoplight = "YELLOW";
    if (!Array.isArray(parsed.violationTags)) parsed.violationTags = [];
    if (typeof parsed.attemptsUsed !== "number") parsed.attemptsUsed = 1;

    parsed.evidence = (parsed.evidence || [])
      .filter(Boolean)
      .map((ev) => {
        const title = typeof ev.title === "string" ? ev.title.trim() : "";
        const source = typeof ev.source === "string" ? ev.source.trim() : "";
        const date = typeof ev.date === "string" ? ev.date.trim() : "";
        const url = typeof ev.url === "string" ? ev.url.trim() : "";

        const snippet =
          typeof ev.snippet === "string" && ev.snippet.trim().length ? ev.snippet.trim() : undefined;

        const credibilityScoreRaw = ev.credibilityScore;
        const credibilityScore =
          typeof credibilityScoreRaw === "number" && Number.isFinite(credibilityScoreRaw)
            ? Math.max(0, Math.min(100, Math.round(credibilityScoreRaw)))
            : undefined;

        const out = {
          title,
          source: source || undefined,
          date: date || undefined,
          url: url || undefined
        };

        if (snippet !== undefined) out.snippet = snippet;
        if (credibilityScore !== undefined) out.credibilityScore = credibilityScore;

        return out;
      })
      .filter((ev) => ev.title && ev.title.length);

    const s = String(parsed.stoplight).toUpperCase();
    parsed.stoplight = s === "GREEN" || s === "RED" ? s : "YELLOW";

    return res.json(parsed);
  } catch (err) {
    logBackendError(req, "agent_smith_failed", err);
    return res.status(500).json({
      error: true,
      message: "Agent Smith is temporarily unavailable."
    });
  }
});

// --------------------------------------------------
// EVIDENCE SEARCH ENDPOINT (SerpApi DuckDuckGo)
// Expects: { query: string }
// Returns: { results: EvidenceItem[] }
// --------------------------------------------------
app.post(
  "/evidence_search",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3EvidenceSearchLimits,
  requireLinklyfeTrialOrSubscription,
  async (req, res) => {
  try {
    const bodyShapeError = validateAllowedKeys(
      req.body,
      ["query"]
    );
    if (bodyShapeError) {
      return respondPhase3ValidationError(res, bodyShapeError);
    }

    const queryError = validateStringValue(req.body.query, {
      fieldName: "query",
      required: true,
      minLength: 2,
      maxLength: 600
    });
    if (queryError) {
      return respondPhase3ValidationError(res, queryError);
    }

    const q = req.body.query.trim();
    if (!SERPAPI_API_KEY) {
      logBackendError(
        req,
        "evidence_search_config_missing",
        { name: "ConfigurationError", code: "SERVICE_NOT_CONFIGURED" }
      );
      return res.status(503).json({
        error: true,
        message: "Evidence search is temporarily unavailable.",
        results: []
      });
    }

    const url = new URL("https://serpapi.com/search.json");
    url.searchParams.set("engine", "duckduckgo");
    url.searchParams.set("q", q);
    url.searchParams.set("api_key", SERPAPI_API_KEY);
    url.searchParams.set("no_cache", "true"); // helpful during dev

    const resp = await fetch(url, { method: "GET" });

    if (!resp.ok) {
      logBackendError(
        req,
        "evidence_search_upstream_failed",
        {
          name: "UpstreamError",
          status: resp.status
        }
      );
      return res.status(502).json({
        error: true,
        message: "Evidence search is temporarily unavailable.",
        results: []
      });
    }

    const data = await resp.json();

    const organic = Array.isArray(data.organic_results) ? data.organic_results : [];
    let results = organic.slice(0, 3).map((item) => {
      const title = safeString(item.title);
      const link = safeString(item.link || item.url); // some engines vary
      const snippet = safeString(item.snippet);

      const domain = extractDomain(link);
      const source = domain || null;

      // ✅ Step 1: Pass through favicon when SerpApi provides it
      const favicon = safeString(item.favicon || item.favicon_url || item.faviconUrl);

      return {
        title: title || link || "Untitled",
        source,
        date: null,
        url: link || null,
        snippet: snippet || "No snippet available.",
        credibilityScore: credibilityScoreFor(link, source),
        favicon: favicon || null
      };
    });

    // If empty, at least return a direct DDG search link
    if (!results.length) {
      results.push({
        title: `View DuckDuckGo results for: ${q}`,
        source: "duckduckgo.com",
        date: null,
        url: `https://duckduckgo.com/?q=${encodeURIComponent(q)}`,
        snippet: "Open the full DuckDuckGo results page for this question in your browser.",
        credibilityScore: 78,
        favicon: null
      });
    }

    return res.json({ results });
  } catch (err) {
    logBackendError(req, "evidence_search_failed", err);
    return res.status(500).json({
      error: true,
      message: "Evidence search is temporarily unavailable.",
      results: []
    });
  }
});


// --------------------------------------------------
// LINKLYFE 2.0 — FIRST-OPEN FREE ACCESS (7/14 DAYS)
// --------------------------------------------------
function linklyfeTrialCutoffMs() {
  const cutoffMs = Date.parse(LINKLYFE_2_LAUNCH_AT);
  if (!LINKLYFE_2_LAUNCH_AT || !Number.isFinite(cutoffMs)) {
    throw new Error("LINKLYFE_2_LAUNCH_AT is not configured with an ISO-8601 timestamp.");
  }
  return cutoffMs;
}

function linklyfeTrialActiveNow(trial) {
  const endMs = Date.parse(trial?.endsAt || "");
  return Boolean(trial?.startedAt) && Number.isFinite(endMs) && endMs > Date.now();
}

function linklyfeTrialPublicResponse(trial) {
  return {
    trialActive: linklyfeTrialActiveNow(trial),
    trialDays: trial?.days || 0,
    trialIsLegacy: trial?.legacy === true,
    trialStartedAt: trial?.startedAt || null,
    trialEndsAt: trial?.endsAt || null
  };
}

// P05: On the same installation, a fresh anonymous UID must not restart a trial.
// This is a *best-effort* protection against casual guest switching, NOT a
// guarantee after app data clearing, reinstalls or modified clients.
async function linklyfeGetOrStartTrialOnFirstOpen(uid, installToken = "", isAnonymous = false) {
  const db = getFirestore();
  const userRef = db.collection(LINKLYFE_TRIAL_COLLECTION).doc(uid);
  // A random, application-generated installation token is only a best-effort
  // continuity key. It is not a persistent hardware/device identifier.
  const normalizedToken = typeof installToken === "string" ? installToken.trim() : "";
  const installRef = /^[0-9a-fA-F-]{36}$/.test(normalizedToken)
    ? db.collection(LINKLYFE_TRIAL_INSTALL_COLLECTION)
        .doc(crypto.createHash("sha256").update(normalizedToken.toLowerCase()).digest("hex"))
    : null;
  const cutoffMs = linklyfeTrialCutoffMs();
  const userRecord = await getAuth().getUser(uid);
  const createdAtMs = Date.parse(userRecord?.metadata?.creationTime || "");
  if (!Number.isFinite(createdAtMs)) {
    throw new Error("Firebase account creation timestamp unavailable.");
  }
  const legacy = createdAtMs < cutoffMs;
  const days = legacy ? 14 : 7;
  const usable = value => Boolean(value && Number.isFinite(Date.parse(value.endsAt || "")));

  return db.runTransaction(async (tx) => {
    // Firestore requires all transaction reads before any writes.
    const userSnap = await tx.get(userRef);
    const installSnap = installRef && isAnonymous ? await tx.get(installRef) : null;
    const current = userSnap.exists ? userSnap.data() : null;
    const previousInstall = installSnap?.exists ? installSnap.data() : null;
    const nowMs = Date.now();
    const newTrial = {
      legacy,
      days,
      startedAt: new Date(nowMs).toISOString(),
      endsAt: new Date(nowMs + days * LINKLYFE_TRIAL_DAY_MS).toISOString(),
      releaseCutoffAt: LINKLYFE_2_LAUNCH_AT
    };

    if (!isAnonymous) {
      // Registered accounts are independent. In particular, a signed-in
      // expired account MUST NOT shorten an active Guest installation trial.
      if (usable(current)) return current;
      if (!userSnap.exists) {
        tx.create(userRef, {
          ...newTrial, ownerFirebaseUid: uid,
          createdAt: FieldValue.serverTimestamp()
        });
      } else {
        tx.update(userRef, {
          legacy: newTrial.legacy, days: newTrial.days,
          startedAt: newTrial.startedAt, endsAt: newTrial.endsAt,
          releaseCutoffAt: LINKLYFE_2_LAUNCH_AT
        });
      }
      return newTrial;
    }

    // Guests share one trial per installation. A freshly issued anonymous
    // Firebase UID never creates a second trial on an existing installation.
    // For old Android clients with no installation token, preserve the UID path.
    const chosen = usable(previousInstall)
      ? previousInstall
      : (usable(current) ? current : newTrial);
    const guestTrial = {
      ownerFirebaseUid: uid,
      legacy: chosen.legacy === true,
      days: chosen.days,
      startedAt: chosen.startedAt,
      endsAt: chosen.endsAt,
      releaseCutoffAt: LINKLYFE_2_LAUNCH_AT
    };

    if (installRef && !installSnap.exists) {
      tx.create(installRef, {
        legacy: guestTrial.legacy,
        days: guestTrial.days,
        startedAt: guestTrial.startedAt,
        endsAt: guestTrial.endsAt,
        createdAt: FieldValue.serverTimestamp()
      });
    } else if (installRef && !usable(previousInstall)) {
      // Repair malformed records, but never shorten/extend a valid trial.
      tx.update(installRef, {
        legacy: guestTrial.legacy,
        days: guestTrial.days,
        startedAt: guestTrial.startedAt,
        endsAt: guestTrial.endsAt
      });
    }

    // The premium middleware currently checks UID records; synchronize each
    // anonymous UID to its immutable installation trial. This is a mirror,
    // not a new entitlement or a way to extend the installation expiration.
    if (!userSnap.exists) {
      tx.create(userRef, {
        ...guestTrial, createdAt: FieldValue.serverTimestamp()
      });
    } else if (!usable(current) ||
        current.endsAt !== guestTrial.endsAt ||
        current.startedAt !== guestTrial.startedAt) {
      tx.update(userRef, {
        legacy: guestTrial.legacy,
        days: guestTrial.days,
        startedAt: guestTrial.startedAt,
        endsAt: guestTrial.endsAt,
        releaseCutoffAt: LINKLYFE_2_LAUNCH_AT
      });
    }
    return guestTrial;
  });
}
// This route is explicitly called on the FIRST OPEN of 2.0 and whenever the
// Firebase identity changes. It works for Firebase anonymous guest identities.
app.post(
  "/access/status",
  phase3NetworkGate,
  requireFirebaseIdToken,
  verifyLinklyfeAppCheck,
  phase3UserGate,
  ...phase3TrialStatusLimits,
  async (req, res) => {
    try {
      const bodyError = validateAllowedKeys(req.body, ["installToken"]);
      if (bodyError) return respondPhase3ValidationError(res, bodyError);
      const installToken = req.body?.installToken;
      if (installToken !== undefined &&
          (typeof installToken !== "string" ||
           !/^[0-9a-fA-F-]{36}$/.test(installToken))) {
        return respondPhase3ValidationError(res, "Invalid trial installation token.");
      }
      const trial = await linklyfeGetOrStartTrialOnFirstOpen(
        req.linklyfeAuth.uid, installToken || "", req.linklyfeAuth.isAnonymous === true
      );
      // Correlate with request_complete via requestId. Do not log raw UIDs,
      // installation tokens, emails, or user-supplied content.
      console.log(JSON.stringify({
        event: "trial_status_decision",
        requestId: req.linklyfeRequestId,
        identityKind: req.linklyfeAuth.isAnonymous === true ? "guest" : "account",
        hasInstallToken: Boolean(installToken),
        trialActive: linklyfeTrialActiveNow(trial),
        trialEndsAt: trial?.endsAt || null
      }));
      return res.json(linklyfeTrialPublicResponse(trial));
    } catch (error) {
      logBackendError(req, "trial_status_failed", error);
      return res.status(503).json({
        error: true,
        code: "trial_temporarily_unavailable",
        message: "Free access status is temporarily unavailable."
      });
    }
  }
);

// Release switch: OFF by default, so older 1.0 builds stay functional.
// MONITOR reports would-be denials. ENFORCE rejects premium route traffic
// without a current free trial or active paid entitlement. Do not enable
// ENFORCE until older app versions have been migrated or deliberately retired.
async function requireLinklyfeTrialOrSubscription(req, res, next) {
  if (LINKLYFE_TRIAL_GATE_MODE === "off") return next();
  try {
    if (req.linklyfeAuth?.isAdmin === true) return next();
    const uid = String(req.linklyfeAuth?.uid || "");
    if (!uid) return res.status(401).json({ error: true, code: "missing_auth" });
    const db = getFirestore();
    const [trialSnap, paidSnap] = await Promise.all([
      db.collection(LINKLYFE_TRIAL_COLLECTION).doc(uid).get(),
      db.collection(LINKLYFE_SUBSCRIPTION_ENTITLEMENT_COLLECTION).doc(uid).get()
    ]);
    const trial = trialSnap.exists ? trialSnap.data() : null;
    const paid = paidSnap.exists ? paidSnap.data() : null;
    if (linklyfeTrialActiveNow(trial) || linklyfeSubscriptionEntitlementActiveNow(paid)) {
      // P46: allow the optional Agenda image route to require real, verified access
      // even while legacy premium traffic is in monitor mode.
      req.linklyfePremiumAccessVerified = true;
      return next();
    }
    logMonitoringEvent(req, "premium_access_required", {
      enforcementMode: LINKLYFE_TRIAL_GATE_MODE,
      trialStarted: Boolean(trial)
    });
    if (LINKLYFE_TRIAL_GATE_MODE === "monitor") return next();
    return res.status(403).json({
      error: true,
      code: "subscription_required",
      message: "Your free access has ended. Choose a subscription to continue."
    });
  } catch (error) {
    logBackendError(req, "premium_access_check_failed", error);
    if (LINKLYFE_TRIAL_GATE_MODE === "monitor") return next();
    return res.status(503).json({
      error: true,
      code: "access_check_unavailable",
      message: "We couldn't verify access. Please try again shortly."
    });
  }
}

// --------------------------------------------------
// LINKLYFE UNLIMITED — SERVER-AUTHORITATIVE SUBSCRIPTION ROUTES
// --------------------------------------------------
app.post(
  "/subscription/verify",
  phase3NetworkGate,
  requireLinklyfeSubscriptionAccount,
  phase3UserGate,
  ...phase3SubscriptionVerifyLimits,
  async (req, res) => {
    try {
      const bodyShapeError = validateAllowedKeys(
        req.body,
        ["purchaseToken", "productId"]
      );
      if (bodyShapeError) {
        throw new LinklyfeSubscriptionHttpError(
          400,
          "invalid_request",
          bodyShapeError
        );
      }

      const purchaseTokenError = validateStringValue(
        req.body?.purchaseToken,
        {
          fieldName: "purchaseToken",
          required: true,
          minLength: 8,
          maxLength: 4096
        }
      );
      if (purchaseTokenError) {
        throw new LinklyfeSubscriptionHttpError(
          400,
          "missing_purchase_token",
          purchaseTokenError
        );
      }

      const productIdError = validateStringValue(
        req.body?.productId,
        {
          fieldName: "productId",
          required: false,
          maxLength: 160
        }
      );
      if (productIdError) {
        throw new LinklyfeSubscriptionHttpError(
          400,
          "invalid_product",
          productIdError
        );
      }

      const purchaseToken = String(req.body.purchaseToken).trim();
      const requestedProductId = String(req.body?.productId || "").trim();
      if (
        requestedProductId &&
        requestedProductId !== LINKLYFE_SUBSCRIPTION_PRODUCT_ID
      ) {
        throw new LinklyfeSubscriptionHttpError(
          400,
          "wrong_product",
          "Unsupported subscription product."
        );
      }

      const uid = req.linklyfeAuth.uid;
      const result = await verifyAndPersistLinklyfeSubscription(
        uid,
        purchaseToken,
        "android_purchase_verify"
      );

      return res.json(
        linklyfeSubscriptionResponse(result, {
          acknowledged: result.acknowledged
        })
      );
    } catch (error) {
      return sendLinklyfeSubscriptionError(req, res, error);
    }
  }
);

app.post(
  "/subscription/status",
  phase3NetworkGate,
  requireLinklyfeSubscriptionAccount,
  phase3UserGate,
  ...phase3SubscriptionStatusLimits,
  async (req, res) => {
    const uid = req.linklyfeAuth.uid;

    if (req.linklyfeAuth.isAdmin === true) {
      return res.json({
        active: true,
        state: "LINKLYFE_ADMIN",
        productId: LINKLYFE_SUBSCRIPTION_PRODUCT_ID,
        basePlanId: null,
        expiresAt: null,
        source: "admin_claim"
      });
    }

    const db = getFirestore();
    const entitlementRef = db
      .collection(LINKLYFE_SUBSCRIPTION_ENTITLEMENT_COLLECTION)
      .doc(uid);

    try {
      const entitlementSnapshot = await entitlementRef.get();
      if (!entitlementSnapshot.exists) {
        return res.json({
          active: false,
          state: "NO_ENTITLEMENT",
          productId: LINKLYFE_SUBSCRIPTION_PRODUCT_ID,
          basePlanId: null,
          expiresAt: null
        });
      }

      const entitlement = entitlementSnapshot.data() || {};
      const lastVerifiedMs = Date.parse(entitlement.lastVerifiedAt || 0);
      const ageMs = Number.isFinite(lastVerifiedMs)
        ? Date.now() - lastVerifiedMs
        : Number.MAX_SAFE_INTEGER;

      if (ageMs <= LINKLYFE_BILLING_REVERIFY_MS) {
        return res.json(linklyfeSubscriptionResponse(entitlement));
      }

      const purchaseTokenHash = String(
        entitlement.purchaseTokenHash || ""
      ).trim();
      if (!purchaseTokenHash) {
        return res.json({
          ...linklyfeSubscriptionResponse(entitlement),
          active: false,
          state: "MISSING_PURCHASE_TOKEN"
        });
      }

      const tokenSnapshot = await db
        .collection(LINKLYFE_SUBSCRIPTION_TOKEN_COLLECTION)
        .doc(purchaseTokenHash)
        .get();
      const tokenRecord = tokenSnapshot.exists
        ? tokenSnapshot.data() || {}
        : {};
      const purchaseToken = String(tokenRecord.purchaseToken || "").trim();
      const tokenOwner = String(
        tokenRecord.ownerFirebaseUid || ""
      ).trim();

      if (!purchaseToken || tokenOwner !== uid) {
        return res.json({
          ...linklyfeSubscriptionResponse(entitlement),
          active: false,
          state: "MISSING_PURCHASE_TOKEN"
        });
      }

      try {
        const refreshed = await verifyAndPersistLinklyfeSubscription(
          uid,
          purchaseToken,
          "account_status_refresh"
        );
        return res.json(linklyfeSubscriptionResponse(refreshed));
      } catch (error) {
        if (error instanceof LinklyfeSubscriptionOwnershipConflictError) {
          return sendLinklyfeSubscriptionError(req, res, error);
        }

        if (
          linklyfeIsGoogleInfrastructureError(error) &&
          linklyfeSubscriptionEntitlementActiveNow(entitlement) &&
          ageMs <= LINKLYFE_BILLING_SERVER_GRACE_MS
        ) {
          return res.json(
            linklyfeSubscriptionResponse(entitlement, { stale: true })
          );
        }

        if (linklyfeIsTerminalPurchaseLookupError(error)) {
          const inactive = {
            ...entitlement,
            active: false,
            state: "PURCHASE_NOT_ACTIVE",
            lastVerifiedAt: new Date().toISOString()
          };

          await entitlementRef.set(
            {
              active: false,
              state: inactive.state,
              lastVerifiedAt: inactive.lastVerifiedAt,
              updatedAt: FieldValue.serverTimestamp()
            },
            { merge: true }
          );

          return res.json(linklyfeSubscriptionResponse(inactive));
        }

        throw error;
      }
    } catch (error) {
      return sendLinklyfeSubscriptionError(req, res, error);
    }
  }
);

// --------------------------------------------------
// PHASE 4 — FINAL PUBLIC ERROR BOUNDARY
// --------------------------------------------------
app.use((req, res) => {
  return res.status(404).json({
    error: true,
    message: "Endpoint not found."
  });
});

app.use((err, req, res, next) => {
  if (res.headersSent) {
    return next(err);
  }

  logBackendError(req, "unhandled_backend_error", err);
  return res.status(500).json({
    error: true,
    message: "Service temporarily unavailable."
  });
});

// --------------------------------------------------
// WAVE 4 v36 — OPT-IN ORPHANED RECENT RESULTS CLEANUP
// --------------------------------------------------
// An older LinkLyfe APK cannot know about this new collection when its user
// deletes an account. This bounded sweep detects deletion of the associated
// Firebase Authentication user and eventually removes that account's Recent
// Results document. It DOES NOT touch existing projects, profiles, Agenda,
// identity bindings, trial records, subscription records, or any API route.
//
// Disabled by default. Deploy and verify the matching v36 Firestore rules,
// current-version deletion hook, and cloud-history client before enabling.
// 'monitor' performs reads and logs anonymous counts, never deletes.
// 'delete' deletes only after Firebase Admin returns auth/user-not-found.
// For immediate/event-driven deletion, a separate Firebase Auth deletion
// trigger would still be preferable; this is eventual best-effort cleanup.
const LINKLYFE_RECENT_RESULTS_ORPHAN_SWEEP_MODE =
  ['off', 'monitor', 'delete'].includes(
    String(process.env.LINKLYFE_RECENT_RESULTS_ORPHAN_SWEEP_MODE || 'off')
      .trim().toLowerCase()
  )
    ? String(process.env.LINKLYFE_RECENT_RESULTS_ORPHAN_SWEEP_MODE || 'off')
        .trim().toLowerCase()
    : 'off';
const LINKLYFE_RECENT_RESULTS_ORPHAN_COLLECTION = 'linklyfe_recent_results_v1';
const LINKLYFE_RECENT_RESULTS_SWEEP_PAGE_SIZE = 25;
const LINKLYFE_RECENT_RESULTS_SWEEP_INTERVAL_MS = 15 * 60 * 1000;
let linklyfeRecentResultsSweepCursor = null;
let linklyfeRecentResultsSweepRunning = false;
// Wave 4 v46: require two independent Auth 404 observations before deletion.
// These are process-local safeguards, not a claim of immediate guaranteed cleanup.
const LINKLYFE_RECENT_RESULTS_CONFIRM_DELAY_MS = 10 * 60 * 1000;
const LINKLYFE_RECENT_RESULTS_CONFIRM_TTL_MS = 48 * 60 * 60 * 1000;
const LINKLYFE_RECENT_RESULTS_CONFIRM_MAX = 5000;
const linklyfeRecentResultsMissingConfirmations = new Map();

function rememberLinklyfeRecentResultsMissing(doc, uid) {
  const now = Date.now();
  // Limit memory even if this service runs continuously with many old accounts.
  for (const [key, observation] of linklyfeRecentResultsMissingConfirmations) {
    if (now - observation.firstSeenAt > LINKLYFE_RECENT_RESULTS_CONFIRM_TTL_MS) {
      linklyfeRecentResultsMissingConfirmations.delete(key);
    }
  }
  const key = doc.id;
  const version = doc.updateTime?.toMillis?.();
  if (!Number.isFinite(version)) return false; // fail closed on missing version
  const previous = linklyfeRecentResultsMissingConfirmations.get(key);
  if (previous && previous.uid === uid && previous.version === version) {
    return now - previous.firstSeenAt >= LINKLYFE_RECENT_RESULTS_CONFIRM_DELAY_MS;
  }
  if (linklyfeRecentResultsMissingConfirmations.size >= LINKLYFE_RECENT_RESULTS_CONFIRM_MAX) {
    // Eviction only postpones cleanup. It cannot authorize a deletion.
    const oldest = linklyfeRecentResultsMissingConfirmations.keys().next().value;
    if (oldest !== undefined) linklyfeRecentResultsMissingConfirmations.delete(oldest);
  }
  linklyfeRecentResultsMissingConfirmations.set(key, { uid, version, firstSeenAt: now });
  return false;
}

async function sweepLinklyfeRecentResultsOrphans() {
  if (LINKLYFE_RECENT_RESULTS_ORPHAN_SWEEP_MODE === 'off' ||
      linklyfeRecentResultsSweepRunning) return;

  linklyfeRecentResultsSweepRunning = true;
  let checked = 0;
  let missing = 0;
  let deleted = 0;
  let unresolved = 0;
  try {
    let pageQuery = getFirestore()
      .collection(LINKLYFE_RECENT_RESULTS_ORPHAN_COLLECTION)
      .orderBy('__name__')
      .limit(LINKLYFE_RECENT_RESULTS_SWEEP_PAGE_SIZE);
    if (linklyfeRecentResultsSweepCursor) {
      pageQuery = pageQuery.startAfter(linklyfeRecentResultsSweepCursor);
    }
    const page = await pageQuery.get();
    if (page.empty) {
      linklyfeRecentResultsSweepCursor = null;
      return;
    }

    // Cursor is only advanced after successfully receiving the page. A failed
    // Auth lookup never causes deletion; that record will be revisited on the
    // next scan cycle after the cursor wraps.
    linklyfeRecentResultsSweepCursor = page.docs[page.docs.length - 1];
    if (page.size < LINKLYFE_RECENT_RESULTS_SWEEP_PAGE_SIZE) {
      linklyfeRecentResultsSweepCursor = null;
    }

    for (const doc of page.docs) {
      const uid = doc.data()?.ownerFirebaseUid;
      if (typeof uid !== 'string' || !uid.trim() || uid.length > 128) {
        unresolved += 1;
        continue;
      }
      checked += 1;
      try {
        await getAuth().getUser(uid);
        // A recovered/existing Auth account invalidates any prior missing observation.
        linklyfeRecentResultsMissingConfirmations.delete(doc.id);
        continue; // Existing and disabled Firebase accounts are both retained.
      } catch (error) {
        if (error?.code !== 'auth/user-not-found') {
          unresolved += 1; // Auth outage, permission failure, or invalid UID: retain.
          continue;
        }
      }

      missing += 1;
      if (LINKLYFE_RECENT_RESULTS_ORPHAN_SWEEP_MODE !== 'delete') continue;
      // First 404 only records a candidate. A later, independent sweep must
      // re-check the same UID AND unchanged document before any deletion.
      if (!rememberLinklyfeRecentResultsMissing(doc, uid)) continue;
      try {
        // Protect against a concurrent document rewrite or ownership change
        // while the Firebase Auth lookup was in flight.
        const didDelete = await getFirestore().runTransaction(async (tx) => {
          const current = await tx.get(doc.ref);
          if (!current.exists) return false;
          if (current.data()?.ownerFirebaseUid !== uid ||
              !current.updateTime?.isEqual(doc.updateTime)) return false;
          tx.delete(doc.ref);
          return true;
        });
        if (didDelete) {
          deleted += 1;
          linklyfeRecentResultsMissingConfirmations.delete(doc.id);
        }
      } catch (_) {
        unresolved += 1; // Never bypass the owner and version checks.
      }
    }
  } catch (error) {
    // Deliberately never log UIDs, request bodies, or history content.
    console.warn(JSON.stringify({
      event: 'recent_results_orphan_sweep_failed',
      mode: LINKLYFE_RECENT_RESULTS_ORPHAN_SWEEP_MODE,
      ...safeBackendErrorMeta(error)
    }));
  } finally {
    linklyfeRecentResultsSweepRunning = false;
    if (checked || missing || deleted || unresolved) {
      console.log(JSON.stringify({
        event: 'recent_results_orphan_sweep',
        mode: LINKLYFE_RECENT_RESULTS_ORPHAN_SWEEP_MODE,
        checked,
        missing,
        deleted,
        unresolved
      }));
    }
  }
}

// No extra background work is scheduled while the release switch is OFF.
// In production this timer only runs while the existing Render instance is up;
// it is not a substitute for an Auth deletion trigger or scheduled Cloud Job.
if (LINKLYFE_RECENT_RESULTS_ORPHAN_SWEEP_MODE !== 'off') {
  const orphanSweepInterval = setInterval(
    () => { void sweepLinklyfeRecentResultsOrphans(); },
    LINKLYFE_RECENT_RESULTS_SWEEP_INTERVAL_MS
  );
  orphanSweepInterval.unref?.();
  const orphanSweepInitial = setTimeout(
    () => { void sweepLinklyfeRecentResultsOrphans(); },
    2 * 60 * 1000
  );
  orphanSweepInitial.unref?.();
}

// --------------------------------------------------
// START SERVER
// --------------------------------------------------
app.listen(PORT, () => {
  console.log(`✅ HelloAI server listening on port ${PORT}`);
  console.log(JSON.stringify({
    event: "server_start",
    monitoringPhase: "phase6",
    appCheckEnforcementMode: APP_CHECK_ENFORCEMENT_MODE,
    runwareRecipeRemixConfigured: Boolean(RUNWARE_API_KEY),
    runwareRecipeRemixModel: RUNWARE_RECIPE_REMIX_MODEL,
    subscriptionVerificationEnabled: true,
    billingAppCheckRequired: LINKLYFE_BILLING_REQUIRE_APP_CHECK,
    googlePlayCredentialsConfigured: Boolean(
      process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON ||
      process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_BASE64 ||
      process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_FILE
    )
  }));
});
