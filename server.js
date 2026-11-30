require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const express = require('express');
const bcrypt = require('bcryptjs');
const { Server } = require('socket.io');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: true, limit: '20kb' }));
const smallJson = express.json({ limit: '20kb' });
const photoJson = express.json({ limit: '900kb' });   // only the pictures (driver registration and profile, passenger ID) may be larger
const PICTURE_PATHS = new Set(['/driver/profile', '/driver-register', '/passenger/profile']);
app.use((req, res, next) => (PICTURE_PATHS.has(req.path) ? photoJson : smallJson)(req, res, next));

app.use((req, res, next) => {
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('X-Frame-Options', 'DENY');
    res.set('Referrer-Policy', 'no-referrer');
    next();
});

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' }, maxHttpBufferSize: 20000 });

const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY);

// ---------------------------------------------------------------------------
// Settings (set these in the Render dashboard, never in the code)
// ---------------------------------------------------------------------------
const JWT_SECRET = process.env.JWT_SECRET || '';
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const BREVO_API_KEY = process.env.BREVO_API_KEY || '';
const MAIL_FROM = process.env.MAIL_FROM || '';
const MAIL_FROM_NAME = process.env.MAIL_FROM_NAME || 'Isabel-Xpress';

if (JWT_SECRET.length < 32) {
    console.error('WARNING: JWT_SECRET is missing or shorter than 32 characters. Logins are disabled until it is set.');
}

const TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;   // 30 days (saved login)
const RESET_CODE_MINUTES = 10;
const RESET_MAX_ATTEMPTS = 5;
const PENDING_EXPIRY_MINUTES = 15;

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------
const PASSWORD_MESSAGE =
    'Password must be at least 12 characters long and include a number, capital letter, and special character (@#$%^&+=!_).';

const isValidPassword = (password) => {
    const regex = /^(?=.*\d)(?=.*[A-Z])(?=.*[@#$%^&+=!_]).{12,}$/;
    return typeof password === 'string' && regex.test(password);
};

const hashPassword = (plain) => bcrypt.hash(plain, 10);

async function verifyPassword(table, row, plain) {
    const stored = row.password || '';
    if (stored.startsWith('$2')) {
        return bcrypt.compare(plain, stored);
    }
    if (stored === plain) {
        const upgraded = await hashPassword(plain);
        await supabase.from(table).update({ password: upgraded }).eq('id', row.id);
        return true;
    }
    return false;
}

const stripPassword = (row) => {
    if (!row) return row;
    const { password, ...safe } = row;
    return safe;
};

const normalizeEmail = (e) => String(e || '').trim().toLowerCase();
const isEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254;

// Philippine mobile number. Accepts 09171234567, +639171234567, 639171234567 or 9171234567
// (spaces, dashes and brackets are ignored). Returns the 09XXXXXXXXX form, or null when it is not valid.
const normalizePhone = (p) => {
    let d = String(p === undefined || p === null ? '' : p).replace(/[\s\-().]/g, '');
    if (d.startsWith('+')) d = d.slice(1);
    if (/^63\d{10}$/.test(d)) d = '0' + d.slice(2);
    else if (/^9\d{9}$/.test(d)) d = '0' + d;
    return /^09\d{9}$/.test(d) ? d : null;
};
const PHONE_MESSAGE = 'Please enter a valid mobile number, for example 09171234567.';

// ---------------------------------------------------------------------------
// Tokens (HS256 JWT built with Node's crypto, so no extra package is needed)
// ---------------------------------------------------------------------------
const b64url = (buf) => Buffer.from(buf).toString('base64url');

function signToken(payload, ttlSeconds = TOKEN_TTL_SECONDS) {
    const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const now = Math.floor(Date.now() / 1000);
    const body = b64url(JSON.stringify({ ...payload, iat: now, exp: now + ttlSeconds }));
    const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
    return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
    if (JWT_SECRET.length < 32 || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;

    const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${parts[0]}.${parts[1]}`).digest();
    let given;
    try { given = Buffer.from(parts[2], 'base64url'); } catch (e) { return null; }
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;

    try {
        const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
        if (header.alg !== 'HS256') return null;
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
        if (!payload.sub || !payload.role || !payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
        return payload;
    } catch (e) {
        return null;
    }
}

// Ids of accounts that were deleted. A login token lasts 30 days and would still pass the signature
// check, so every request and socket that carries one of these ids is refused. The list is filled from
// the database when the server starts (loadRevokedIds below), so a restart does not forget it.
// A key is the role and the id ("passenger:23"), because in a database that numbers its accounts passenger 5 and driver 5
// are different people: deleting one must not lock the other out.
const revokedIds = new Set();
const revokedKey = (role, id) => role + ':' + String(id);
const DELETED_EMAIL_DOMAIN = 'deleted.invalid';

function requireAuth(role) {
    return (req, res, next) => {
        const header = req.get('authorization') || '';
        const token = header.startsWith('Bearer ') ? header.slice(7) : '';
        const payload = verifyToken(token);

        if (!payload || !['passenger', 'driver'].includes(payload.role)) {
            return res.status(401).json({ success: false, message: 'Please log in again.' });
        }
        if (revokedIds.has(revokedKey(payload.role, payload.sub))) {
            return res.status(401).json({ success: false, deleted: true, message: 'This account was deleted.' });
        }
        if (role && payload.role !== role) {
            return res.status(403).json({ success: false, message: 'This action is not allowed for your account type.' });
        }
        req.auth = payload;
        next();
    };
}

// ---------------------------------------------------------------------------
// Rate limiting (in memory; fine for one Render instance)
// ---------------------------------------------------------------------------
const hits = new Map();

function rateLimit(name, max, windowMs) {
    return (req, res, next) => {
        const key = `${name}:${req.ip}`;
        const now = Date.now();
        const rec = hits.get(key);

        if (!rec || rec.reset < now) {
            hits.set(key, { count: 1, reset: now + windowMs });
            return next();
        }
        rec.count += 1;
        if (rec.count > max) {
            return res.status(429).json({ success: false, message: 'Too many attempts. Please wait a few minutes and try again.' });
        }
        next();
    };
}

setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
}, 10 * 60 * 1000).unref();

// The same limit, counted for each signed-in account (use it after requireAuth). People who share one Wi-Fi
// or one mobile-data address then do not use up each other's limit.
function rateLimitUser(name, max, windowMs) {
    return (req, res, next) => {
        const key = `${name}:user:${req.auth ? req.auth.sub : req.ip}`;
        const now = Date.now();
        const rec = hits.get(key);

        if (!rec || rec.reset < now) {
            hits.set(key, { count: 1, reset: now + windowMs });
            return next();
        }
        rec.count += 1;
        if (rec.count > max) {
            return res.status(429).json({ success: false, message: 'Too many messages. Please wait a moment and try again.' });
        }
        next();
    };
}

// ---------------------------------------------------------------------------
// Admin protection
// ---------------------------------------------------------------------------
const adminFails = new Map();

function requireAdmin(req, res, next) {
    const ip = req.ip;
    const rec = adminFails.get(ip) || { count: 0, until: 0 };

    if (rec.until > Date.now()) {
        return res.status(429).json({ success: false, message: 'Too many attempts. Try again later.' });
    }

    const provided = Buffer.from(req.get('x-admin-key') || '');
    const expected = Buffer.from(ADMIN_KEY);
    const ok = ADMIN_KEY.length > 0 &&
        provided.length === expected.length &&
        crypto.timingSafeEqual(provided, expected);

    if (!ok) {
        rec.count += 1;
        if (rec.count >= 10) {
            rec.until = Date.now() + 15 * 60 * 1000;
            rec.count = 0;
        }
        adminFails.set(ip, rec);
        return res.status(401).json({ success: false, message: 'Invalid admin key.' });
    }

    adminFails.delete(ip);
    next();
}

// ---------------------------------------------------------------------------
// Settings and fare (the server is the only place that decides the price)
// ---------------------------------------------------------------------------
// The built-in numbers. They are used until the administrator saves other ones in the Fare matrix tab of the admin page
// (kept in the app_settings table, supabase_batch9.sql). The Help chatbot reads the numbers from the same place.
const FARE_BASE = 15.0;       // pesos for the first kilometre
const FARE_PER_KM = 8.0;      // pesos for each kilometre after the first
const FARE_DISCOUNT = 0.2;    // 20% off for students, senior citizens and PWDs (set by law, so the administrator cannot change it)
const SCHEMA_MESSAGE_9 = 'The server database needs its latest update (supabase_batch9.sql). Please tell the administrator.';

// Every setting the administrator can change, with the range that is accepted
const SETTING_RULES = {
    fare_base:           { type: 'number',  min: 0,   max: 500,  fallback: FARE_BASE,    label: 'Base fare' },
    fare_per_km:         { type: 'number',  min: 0,   max: 200,  fallback: FARE_PER_KM,  label: 'Fare for each extra kilometre' },
    fare_minimum:        { type: 'number',  min: 0,   max: 1000, fallback: 0,            label: 'Minimum fare' },
    fare_fuel_percent:   { type: 'number',  min: -50, max: 200,  fallback: 0,            label: 'Fuel adjustment' },
    fare_round:          { type: 'boolean',                       fallback: false,        label: 'Round fares up' },
    fare_note:           { type: 'text',    max: 120,             fallback: '',           label: 'Fuel note' },
    require_id_approval: { type: 'boolean',                       fallback: true,         label: 'Check passenger IDs before booking' },
    suspension_days:     { type: 'int',     min: 0,   max: 365,  fallback: 3,            label: 'Days of suspension' }
};

// Reads one stored or sent value. Returns undefined when it is not valid for this setting.
function parseSetting(key, raw) {
    const rule = SETTING_RULES[key];
    if (!rule || raw === null || raw === undefined) return undefined;
    if (rule.type === 'boolean') {
        if (raw === true || raw === 'true') return true;
        if (raw === false || raw === 'false') return false;
        return undefined;
    }
    if (rule.type === 'text') {
        const t = String(raw).replace(/\s+/g, ' ').trim();
        return t.length <= rule.max ? t : undefined;
    }
    if (typeof raw === 'boolean' || (typeof raw === 'string' && raw.trim() === '')) return undefined;   // Number('') and Number(true) are not numbers here
    const n = Number(raw);
    if (!Number.isFinite(n) || n < rule.min || n > rule.max) return undefined;
    if (rule.type === 'int') return Number.isInteger(n) ? n : undefined;
    return Math.round(n * 100) / 100;
}

function settingProblem(key) {
    const rule = SETTING_RULES[key];
    if (rule.type === 'boolean') return rule.label + ': choose yes or no.';
    if (rule.type === 'text') return rule.label + ' can be ' + rule.max + ' characters at most.';
    return rule.label + ' must be ' + (rule.type === 'int' ? 'a whole number' : 'a number') + ' from ' + rule.min + ' to ' + rule.max + '.';
}

const settingDefaults = () => Object.fromEntries(Object.entries(SETTING_RULES).map(([key, rule]) => [key, rule.fallback]));

// The settings are read from the database at most every 30 seconds. Saving them clears the kept copy, so a change
// reaches every new fare at once. When the table does not exist yet (the SQL update was not run) the built-in numbers are used.
const SETTINGS_TTL_MS = 30 * 1000;
let settingsCache = null;       // { values, ready, missing, until }

async function loadSettings(force) {
    const now = Date.now();
    if (!force && settingsCache && settingsCache.until > now) return settingsCache;

    const { data, error } = await supabase.from('app_settings').select('key, value');
    if (error) {
        const missing = isMissingSchema(error);
        if (!missing) console.error('SETTINGS LOAD ERROR:', error.message);
        // A short database problem keeps the numbers that were loaded before, so a fare never jumps back to the built-in ones
        if (!missing && settingsCache && settingsCache.ready) { settingsCache.until = now + 10 * 1000; return settingsCache; }
        settingsCache = { values: settingDefaults(), ready: false, missing, until: now + (missing ? 60 * 1000 : 3 * 1000) };
        return settingsCache;
    }

    const values = settingDefaults();
    for (const row of data || []) {
        const v = parseSetting(row.key, row.value);
        if (v !== undefined) values[row.key] = v;
    }
    settingsCache = { values, ready: true, missing: false, until: now + SETTINGS_TTL_MS };
    return settingsCache;
}

// changes: { setting: value }. Returns { error } (a message for the administrator) or { before, after, changed }.
async function saveSettings(changes) {
    const clean = {};
    for (const [key, raw] of Object.entries(changes || {})) {
        if (!SETTING_RULES[key]) continue;                 // unknown names are ignored
        const v = parseSetting(key, raw);
        if (v === undefined) return { error: settingProblem(key) };
        clean[key] = v;
    }
    if (Object.keys(clean).length === 0) return { error: 'Nothing to save.' };

    const before = { ...(await loadSettings(true)).values };
    const rows = Object.entries(clean).map(([key, v]) => ({ key, value: String(v), updated_at: new Date().toISOString() }));
    const { error } = await supabase.from('app_settings').upsert(rows, { onConflict: 'key' });
    if (error) {
        console.error('SETTINGS SAVE ERROR:', error.message);
        return { error: isMissingSchema(error) ? SCHEMA_MESSAGE_9 : 'Could not save the settings.', schema: isMissingSchema(error) };
    }
    settingsCache = null;
    const after = { ...before, ...clean };
    const changed = Object.keys(clean).filter((key) => clean[key] !== before[key]);
    return { before, after, changed };
}

// The fare rules that are in force now
async function currentFareRules() {
    const v = (await loadSettings()).values;
    return { base: v.fare_base, perKm: v.fare_per_km, minimum: v.fare_minimum, fuelPercent: v.fare_fuel_percent, round: v.fare_round };
}

// The fare matrix: fixed fares for single routes, kept in memory for 30 seconds like the settings
const normName = (s) => String(s || '').trim().toLowerCase().replace(/\s+/g, ' ');
const routeKey = (from, to) => normName(from) + '|' + normName(to);
let routesCache = null;         // { rows, map, ready, missing, until }

async function loadRoutes(force) {
    const now = Date.now();
    if (!force && routesCache && routesCache.until > now) return routesCache;

    const { data, error } = await supabase
        .from('fare_routes').select('id, origin_name, destination_name, fare, two_way, updated_at')
        .order('origin_name', { ascending: true });
    if (error) {
        const missing = isMissingSchema(error);
        if (!missing) console.error('FARE ROUTES LOAD ERROR:', error.message);
        if (!missing && routesCache && routesCache.ready) { routesCache.until = now + 10 * 1000; return routesCache; }
        routesCache = { rows: [], map: new Map(), ready: false, missing, until: now + (missing ? 60 * 1000 : 3 * 1000) };
        return routesCache;
    }

    const rows = (data || []).map((r) => ({ ...r, fare: Number(r.fare), two_way: r.two_way !== false }));
    const map = new Map();
    for (const r of rows) if (r.two_way) map.set(routeKey(r.destination_name, r.origin_name), r.fare);   // the way back
    for (const r of rows) map.set(routeKey(r.origin_name, r.destination_name), r.fare);                  // a route that is listed itself wins
    routesCache = { rows, map, ready: true, missing: false, until: now + SETTINGS_TTL_MS };
    return routesCache;
}

const forgetFareData = () => { settingsCache = null; routesCache = null; };

// Straight-line distance in kilometres between two landmarks
function distanceBetween(origin, destination) {
    const R = 6371;
    const toRad = (deg) => deg * (Math.PI / 180);
    const dLat = toRad(destination.latitude - origin.latitude);
    const dLon = toRad(destination.longitude - origin.longitude);
    const a =
        Math.sin(dLat / 2) * Math.sin(dLat / 2) +
        Math.cos(toRad(origin.latitude)) * Math.cos(toRad(destination.latitude)) *
        Math.sin(dLon / 2) * Math.sin(dLon / 2);
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

const FARE_DEFAULT_RULES = { base: FARE_BASE, perKm: FARE_PER_KM, minimum: 0, fuelPercent: 0, round: false, routeFare: null };

const roundUpPeso = (fare) => Math.ceil(parseFloat(fare.toFixed(2)));

// The fare of a trip of this length from the distance (before the discount): base fare for the first kilometre, the fare for each
// extra kilometre, the fuel adjustment, and not less than the minimum fare
function fareForDistance(km, r) {
    let fare = r.base;
    if (km > 1.0) fare += (km - 1.0) * r.perKm;
    fare *= 1 + r.fuelPercent / 100;
    if (fare < r.minimum) fare = r.minimum;
    return r.round ? roundUpPeso(fare) : fare;
}

// The fare that passengers pay on a route that has a fixed fare (before the discount): the fixed fare with the fuel adjustment
function fareForRoute(fixedFare, r) {
    const fare = fixedFare * (1 + r.fuelPercent / 100);
    return r.round ? roundUpPeso(fare) : fare;
}

// The price of one trip.
//   routeFare set     -> the fixed fare of that route (the fare matrix)
//   routeFare is null -> base fare for the first kilometre, plus the fare for each extra kilometre, and not less than the minimum fare
// Then the fuel adjustment (a percent that the administrator changes when the price of fuel changes) is added to either,
// the fare can be rounded up to a whole peso, and the 20% discount (set by law) is taken off at the very end.
function computeFare(origin, destination, discounted, rules) {
    const r = rules || FARE_DEFAULT_RULES;
    const distanceKm = distanceBetween(origin, destination);

    const fixed = typeof r.routeFare === 'number' && r.routeFare > 0;
    const source = fixed ? 'route' : 'distance';
    const fare = fixed ? fareForRoute(r.routeFare, r) : fareForDistance(distanceKm, r);

    const totalFare = discounted ? fare * (1 - FARE_DISCOUNT) : fare;

    return {
        distanceKm: parseFloat(distanceKm.toFixed(2)),
        baseFare: parseFloat(fare.toFixed(2)),
        totalFare: parseFloat(totalFare.toFixed(2)),
        isDiscounted: discounted,
        fareSource: source,
        fuelPercent: r.fuelPercent
    };
}

// computeFare with the numbers and the fixed fares that the administrator saved
async function quoteFare(origin, destination, discounted, options) {
    const [rules, routes] = await Promise.all([currentFareRules(), loadRoutes()]);
    const fixed = options && options.ignoreRoute ? undefined : routes.map.get(routeKey(origin.name, destination.name));
    return computeFare(origin, destination, discounted, { ...rules, routeFare: typeof fixed === 'number' && fixed > 0 ? fixed : null });
}

// ---------------------------------------------------------------------------
// Email (Brevo HTTPS API, because Render's free tier blocks SMTP)
// ---------------------------------------------------------------------------
async function sendResetEmail(toEmail, code, purpose = 'reset') {
    if (!BREVO_API_KEY || !MAIL_FROM) {
        console.error('EMAIL NOT CONFIGURED: set BREVO_API_KEY and MAIL_FROM on Render.');
        return false;
    }

    try {
        const res = await fetch('https://api.brevo.com/v3/smtp/email', {
            method: 'POST',
            headers: { 'api-key': BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
            body: JSON.stringify({
                sender: { name: MAIL_FROM_NAME, email: MAIL_FROM },
                to: [{ email: toEmail }],
                subject: purpose === 'verify' ? 'Verify your Isabel-Xpress email' : 'Your Isabel-Xpress password reset code',
                htmlContent:
                    `<p>${purpose === 'verify' ? 'Welcome to Isabel-Xpress! Your email verification code is:' : 'Your Isabel-Xpress password reset code is:'}</p>` +
                    `<p style="font-size:28px;font-weight:bold;letter-spacing:6px">${code}</p>` +
                    `<p>It expires in ${RESET_CODE_MINUTES} minutes. If you did not ask for this, ignore this email.</p>`
            })
        });

        if (!res.ok) {
            console.error('BREVO ERROR:', res.status, (await res.text()).slice(0, 300));
            return false;
        }
        return true;
    } catch (err) {
        console.error('BREVO FETCH ERROR:', err.message);
        return false;
    }
}

const escapeHtml = (s) => String(s === undefined || s === null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// A plain notice email (for example "your request was received"). Each paragraph is plain text and is
// escaped here. It never throws: it returns true when Brevo accepted the email and false otherwise.
async function sendNoticeEmail(toEmail, subject, paragraphs) {
    if (!BREVO_API_KEY || !MAIL_FROM || !toEmail) {
        console.error('NOTICE EMAIL NOT SENT: Brevo is not configured or there is no address.');
        return false;
    }

    try {
        const res = await fetch('https://api.brevo.com/v3/smtp/email', {
            method: 'POST',
            headers: { 'api-key': BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
            body: JSON.stringify({
                sender: { name: MAIL_FROM_NAME, email: MAIL_FROM },
                to: [{ email: toEmail }],
                subject,
                htmlContent: paragraphs.map((p) => `<p>${escapeHtml(p)}</p>`).join('') + '<p>Isabel-Xpress</p>'
            })
        });

        if (!res.ok) {
            console.error('BREVO NOTICE ERROR:', res.status, (await res.text()).slice(0, 300));
            return false;
        }
        return true;
    } catch (err) {
        console.error('BREVO NOTICE FETCH ERROR:', err.message);
        return false;
    }
}

const tableFor = (role) => (role === 'driver' ? 'drivers' : 'passengers');

// Creates a one-time 6-digit code (stored hashed) and returns it, or null if it could not be saved
async function issueCode(email, role, purpose) {
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');

    await supabase.from('password_resets').update({ used: true })
        .eq('email', email).eq('role', role).eq('purpose', purpose).eq('used', false);

    const { error } = await supabase.from('password_resets').insert([{
        role,
        email,
        purpose,
        code_hash: await bcrypt.hash(code, 8),
        expires_at: new Date(Date.now() + RESET_CODE_MINUTES * 60 * 1000).toISOString()
    }]);

    if (error) {
        console.error('CODE INSERT ERROR:', error);
        return null;
    }
    return code;
}

// Returns true only when the code is right, unused, unexpired and not over the attempt limit
async function consumeCode(email, role, purpose, code) {
    const { data: rows } = await supabase
        .from('password_resets').select('*')
        .eq('email', email).eq('role', role).eq('purpose', purpose).eq('used', false)
        .order('created_at', { ascending: false }).limit(1);

    const row = rows && rows[0];
    if (!row || new Date(row.expires_at).getTime() < Date.now() || row.attempts >= RESET_MAX_ATTEMPTS) return false;

    if (!(await bcrypt.compare(code, row.code_hash))) {
        await supabase.from('password_resets').update({ attempts: row.attempts + 1 }).eq('id', row.id);
        return false;
    }

    await supabase.from('password_resets').update({ used: true }).eq('id', row.id);
    return true;
}

function logAdmin(action, detail) {
    supabase.from('admin_logs').insert([{ action, detail: String(detail || '').slice(0, 300) }])
        .then(({ error }) => { if (error) console.error('ADMIN LOG ERROR:', error.message); });
}

// ---------------------------------------------------------------------------
// Public routes
// ---------------------------------------------------------------------------
app.get('/', (req, res) => {
    res.status(200).json({ success: true, message: 'Isabel-Xpress backend is running' });
});

app.post('/register', rateLimit('register', 10, 60 * 60 * 1000), async (req, res) => {
    try {
        const { full_name, fullName, password } = req.body;
        const email = normalizeEmail(req.body.email);
        const nameToSave = String(fullName || full_name || '').trim();

        if (!nameToSave || !email || !password || !String(req.body.phone || '').trim()) {
            return res.status(400).json({ success: false, message: 'All fields are required.' });
        }
        if (!isEmail(email)) {
            return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
        }
        const phone = normalizePhone(req.body.phone);
        if (!phone) {
            return res.status(400).json({ success: false, message: PHONE_MESSAGE });
        }
        if (nameToSave.length > 100) {
            return res.status(400).json({ success: false, message: 'Name is too long.' });
        }
        if (!isValidPassword(password)) {
            return res.status(400).json({ success: false, message: PASSWORD_MESSAGE });
        }

        const { error } = await supabase
            .from('passengers')
            .insert([{ full_name: nameToSave, email, phone, password: await hashPassword(password), email_verified: false }]);

        if (error) {
            console.error('PASSENGER INSERT ERROR:', error);
            return res.status(400).json({ success: false, message: 'Could not register. This email may already be in use.' });
        }

        const code = await issueCode(email, 'passenger', 'verify');
        const sent = code ? await sendResetEmail(email, code, 'verify') : false;
        res.status(200).json({
            success: true,
            needsVerification: true,
            message: sent
                ? 'Registered! We sent a 6-digit code to your email.'
                : 'Registered, but the code email could not be sent. Tap "Resend code" on the next screen.'
        });
    } catch (err) {
        console.error('PASSENGER REGISTER ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/login', rateLimit('login', 20, 15 * 60 * 1000), async (req, res) => {
    try {
        const email = normalizeEmail(req.body.email);
        const { password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ success: false, message: 'Email and password are required.' });
        }
        if (JWT_SECRET.length < 32) {
            return res.status(500).json({ success: false, message: 'Server is not configured. Please contact the administrator.' });
        }

        const { data, error } = await supabase.from('passengers').select('*').eq('email', email).maybeSingle();

        if (error) {
            console.error('PASSENGER LOGIN ERROR:', error);
            return res.status(500).json({ success: false, message: 'Server error.' });
        }

        if (!data || !(await verifyPassword('passengers', data, password))) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }

        if (data.email_verified === false) {
            return res.status(403).json({
                success: false,
                needsVerification: true,
                message: 'Please verify your email first. Enter the 6-digit code we sent you.'
            });
        }

        const token = signToken({ sub: data.id, role: 'passenger', name: data.full_name });
        res.status(200).json({ success: true, message: 'Login successful', token, user: stripPassword(data) });
    } catch (err) {
        console.error('PASSENGER LOGIN CRASH:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Suspensions. A passenger who cancels a booking after a driver accepted it, and a driver who cancels a trip after
// accepting it, cannot book (passenger) or accept bookings and go online (driver) for a number of days (3 by default,
// the administrator can change it, and 0 switches suspensions off). The account can still log in. There is no
// compensation: the app does not handle money. The administrator can lift a suspension, or suspend someone by hand.
// ---------------------------------------------------------------------------
const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// A date and time in Philippine time (UTC+8, no daylight saving), for example "Dec 2, 2026 11:36 PM"
function phTime(iso) {
    const d = new Date(new Date(iso).getTime() + 8 * 60 * 60 * 1000);
    let hour = d.getUTCHours();
    const ampm = hour >= 12 ? 'PM' : 'AM';
    hour = hour % 12 || 12;
    return `${MONTH_NAMES[d.getUTCMonth()]} ${d.getUTCDate()}, ${d.getUTCFullYear()} ${hour}:${String(d.getUTCMinutes()).padStart(2, '0')} ${ampm}`;
}

// The suspension that is in force for this account (or for the ID that this passenger uses), or null.
// When the table does not exist yet (supabase_batch9.sql was not run) nobody is suspended.
async function activeSuspension(userId, idKey) {
    const nowIso = new Date().toISOString();
    const look = async (column, value) => {
        const { data, error } = await supabase
            .from('suspensions').select('id, user_id, role, reason, ends_at')
            .eq(column, value).is('lifted_at', null).gt('ends_at', nowIso)
            .order('ends_at', { ascending: false }).limit(1);
        if (error) {
            if (isIdTypeProblem(error)) console.error('SUSPENSION LOOKUP ERROR: the id column has the wrong type. Run supabase_batch9.sql again.', error.message);
            if (needsSqlUpdate(error)) return null;
            throw new Error(error.message);
        }
        return data && data.length ? data[0] : null;
    };
    return (await look('user_id', userId)) || (idKey ? await look('id_key', idKey) : null);
}

// The refusal that a suspended passenger or driver gets
function suspensionReply(row, role) {
    const reason = row.reason ? ' ' + String(row.reason).trim() : '';
    return {
        success: false,
        code: 'ACCOUNT_SUSPENDED',
        until: row.ends_at,
        message: (role === 'driver' ? 'You cannot accept bookings until ' : 'You cannot book until ') + phTime(row.ends_at) + '.' + reason
    };
}

// Starts a suspension. Returns the new row, or null when suspensions are switched off (0 days) or could not be saved.
async function addSuspension({ userId, role, bookingId, reason, idKey, days }) {
    const length = days !== undefined ? days : (await loadSettings()).values.suspension_days;
    if (!length) return null;
    const endsAt = new Date(Date.now() + length * 24 * 60 * 60 * 1000).toISOString();
    const { data, error } = await supabase.from('suspensions').insert([{
        user_id: userId, role, booking_id: bookingId || null, reason: reason || null, id_key: idKey || null, ends_at: endsAt
    }]).select().single();
    if (error) {
        console.error('SUSPENSION INSERT ERROR:', error.message);
        return null;
    }
    return data;
}

// The penalty for cancelling a trip that was already on the way
async function suspendForCancel(role, userId, bookingId) {
    let idKey = null;
    if (role === 'passenger') {
        const { data } = await supabase.from('passenger_profiles').select('id_key').eq('passenger_id', userId).maybeSingle();
        idKey = data ? data.id_key : null;
    }
    return addSuspension({
        userId, role, bookingId, idKey,
        reason: role === 'driver' ? 'You cancelled a trip after accepting it.' : 'You cancelled a booking after a driver accepted it.'
    });
}

// Marks a booking as cancelled and says who did it. The cancelled_by column comes from supabase_batch9.sql. When it does not
// exist yet the booking is still cancelled, only without the name of who did it.
// build(patch) must return the finished query (with select()).
async function markCancelled(build, by) {
    const stamp = new Date().toISOString();
    let result = await build({ status: 'CANCELLED', cancelled_at: stamp, cancelled_by: by });
    if (result.error && isMissingSchema(result.error)) result = await build({ status: 'CANCELLED', cancelled_at: stamp });
    return result;
}

// ---------------------------------------------------------------------------
// Passenger details. Before the first booking a passenger gives a home address and a valid ID: the kind of ID, its number,
// the name that is written on it and a photo of it. The name on the ID must be the same as the name of the account, so every
// booking belongs to a real, identified person. The administrator checks the photo (this can be switched off in the settings).
// One ID can be used on one account only. The picture is kept in its own table and only the administrator ever sees it.
// ---------------------------------------------------------------------------
const ID_TYPES = [
    'PhilSys National ID', "Driver's License", 'Passport', 'UMID', 'SSS ID', 'Postal ID', "Voter's ID", 'PRC ID',
    'Senior Citizen ID', 'PWD ID', 'Student ID', 'Barangay ID', 'Other government ID'
];
const NAME_SUFFIXES = new Set(['jr', 'sr', 'ii', 'iii', 'iv']);
const PASSENGER_PROFILE_COLUMNS = 'passenger_id, address, id_type, id_number, id_key, id_name, id_status, id_note, submitted_at, reviewed_at';

const idTypeKey = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const idTypeOf = (s) => ID_TYPES.find((t) => idTypeKey(t) === idTypeKey(s)) || null;
const cleanIdNumber = (s) => String(s === undefined || s === null ? '' : s).toUpperCase().replace(/\s+/g, ' ').trim();
const idNumberProblem = (v) => !/^[A-Z0-9][A-Z0-9 \-/.]{2,29}$/.test(v) || v.replace(/[^A-Z0-9]/g, '').length < 4;

// A fingerprint of the ID type and number. The same ID always gives the same fingerprint, but the number cannot be read from it.
const idFingerprint = (type, number) =>
    crypto.createHash('sha256').update('isabel-id|' + idTypeKey(type) + '|' + String(number).toUpperCase().replace(/[^A-Z0-9]/g, '')).digest('hex');

// The words of a name, without capitals, accents, punctuation or Jr/Sr: "ROCHE, JOHN KENNETH A." gives roche john kenneth a
function nameWords(value) {
    return String(value || '')
        .normalize('NFD').replace(/[̀-ͯ]/g, '')
        .toLowerCase().replace(/[^a-z0-9]+/g, ' ')
        .split(' ').filter((w) => w && !NAME_SUFFIXES.has(w));
}

// Every word of the small name is in the big one. A one-letter word (a middle initial) matches any word that starts with it.
const coversWords = (big, small) => small.every((w) => (w.length === 1 ? big.some((x) => x[0] === w) : big.includes(w)));

// Two spellings of the same person's name: every word of the shorter one is in the longer one. The order does not matter
// ("ROCHE, JOHN" matches "John Roche") and a middle name may be missing on one side.
function namesMatch(a, b) {
    const x = nameWords(a);
    const y = nameWords(b);
    if (x.length === 0 || y.length === 0) return false;
    // Initials alone are not a name: each side needs at least one whole word ("K R" matches nobody)
    if (!x.some((w) => w.length > 1) || !y.some((w) => w.length > 1)) return false;
    return coversWords(x, y) || coversWords(y, x);
}

// A name that a person types from an ID or a license: at least two whole words (first name and surname). A middle initial is fine.
const hasFullName = (value) => nameWords(value).filter((w) => w.length > 1).length >= 2;

// What the passenger still has to do before booking.
//   p: the row of passenger_profiles (or null)   hasPhoto: a picture of the ID is stored
//   fullName: the name of the account            approval: the administrator must approve the ID first
// waiting is true when only the administrator's approval is missing.
function passengerRequirements(p, hasPhoto, fullName, approval) {
    const has = (v) => typeof v === 'string' && v.trim().length > 0;
    const status = p && p.id_status ? p.id_status : 'NONE';
    const text = (key, label, ok) => ({ key, label, ok, state: ok ? 'DONE' : 'MISSING', note: null });

    let photoState = 'MISSING';
    if (hasPhoto) photoState = status === 'APPROVED' ? 'APPROVED' : status === 'REJECTED' ? 'REJECTED' : 'PENDING';
    const photoOk = photoState === 'APPROVED' || (photoState === 'PENDING' && !approval);
    const photo = {
        key: 'id_photo',
        label: photoState === 'PENDING' && !photoOk ? 'Approval of your ID by the administrator' : 'Photo of your valid ID',
        ok: photoOk,
        state: photoState,
        note: photoState === 'REJECTED' && p && p.id_note ? p.id_note : null
    };

    const items = [
        text('address', 'Home address', has(p && p.address)),
        text('id_type', 'Type of valid ID', !!(p && idTypeOf(p.id_type))),
        text('id_number', 'ID number', has(p && p.id_number)),
        text('id_name', 'Name on the ID', has(p && p.id_name) && namesMatch(p.id_name, fullName)),
        photo
    ];
    const missing = items.filter((i) => !i.ok).map((i) => i.label);
    const waiting = !photoOk && photoState === 'PENDING' && items.every((i) => i === photo || i.ok);
    // The account is the first step, then each of the five items adds one step
    const percent = Math.round(((1 + items.length - missing.length) / (1 + items.length)) * 100);
    return { complete: missing.length === 0, waiting, percent, items, missing };
}

// One passenger's row and whether an ID picture is stored. Returns { row, hasPhoto } or { error }.
async function loadPassengerProfile(passengerId) {
    const { data: row, error } = await supabase
        .from('passenger_profiles').select(PASSENGER_PROFILE_COLUMNS).eq('passenger_id', passengerId).maybeSingle();
    if (error) return { error };
    let hasPhoto = false;
    if (row) {
        const { data: pic, error: picError } = await supabase
            .from('passenger_profiles').select('passenger_id').eq('passenger_id', passengerId).not('id_photo', 'is', null).limit(1);
        if (picError) return { error: picError };
        hasPhoto = !!(pic && pic.length);
    }
    return { row: row || null, hasPhoto };
}

const passengerIncompleteReply = (need) => need.waiting
    ? {
        success: false,
        code: 'ID_PENDING_REVIEW',
        percent: need.percent,
        missing: need.missing,
        message: 'Your ID is waiting for the administrator to check it. You can book as soon as it is approved.'
    }
    : {
        success: false,
        code: 'PROFILE_INCOMPLETE',
        percent: need.percent,
        missing: need.missing,
        message: 'Complete your profile before booking. Your profile is ' + need.percent + '% complete. Still needed: ' + need.missing.join(', ') + '.'
    };

// Sends the refusal and returns false when this passenger may not book: suspended, or the details and the ID are not complete.
// When the database update (supabase_batch9.sql) was not run the answer is 503, so the ID rule is never skipped by accident.
async function passengerMayBook(passengerId, fullName, res) {
    const prof = await loadPassengerProfile(passengerId);
    if (prof.error) {
        console.error('PASSENGER PROFILE ERROR:', prof.error.message);
        const schema = needsSqlUpdate(prof.error);
        res.status(schema ? 503 : 500).json({ success: false, message: schema ? SCHEMA_MESSAGE_9 : 'Server error.' });
        return false;
    }
    const suspended = await activeSuspension(passengerId, prof.row && prof.row.id_key);
    if (suspended) {
        res.status(403).json(suspensionReply(suspended, 'passenger'));
        return false;
    }
    const settings = (await loadSettings()).values;
    const need = passengerRequirements(prof.row, prof.hasPhoto, fullName, settings.require_id_approval);
    if (!need.complete) {
        res.status(403).json(passengerIncompleteReply(need));
        return false;
    }
    return true;
}

const passengerProfileFailure = (res, error) => {
    console.error('PASSENGER PROFILE ERROR:', error && error.message);
    const schema = needsSqlUpdate(error);
    res.status(schema ? 503 : 500).json({ success: false, message: schema ? SCHEMA_MESSAGE_9 : 'Server error.' });
};

// The passenger's own details, what is still missing, and any suspension
app.get('/passenger/me', requireAuth('passenger'), async (req, res) => {
    try {
        const { data: acc } = await supabase
            .from('passengers').select('id, full_name, email, phone').eq('id', req.auth.sub).maybeSingle();
        if (!acc) return res.status(401).json({ success: false, message: 'Please log in again.' });

        const prof = await loadPassengerProfile(req.auth.sub);
        if (prof.error) return passengerProfileFailure(res, prof.error);

        const settings = (await loadSettings()).values;
        const need = passengerRequirements(prof.row, prof.hasPhoto, acc.full_name, settings.require_id_approval);
        const suspended = await activeSuspension(req.auth.sub, prof.row && prof.row.id_key);
        const p = prof.row || {};

        res.status(200).json({
            success: true,
            account: { full_name: acc.full_name, email: acc.email, phone: acc.phone },
            profile: {
                address: p.address || null,
                id_type: p.id_type || null,
                id_number: p.id_number || null,
                id_name: p.id_name || null,
                id_status: p.id_status || 'NONE',
                id_note: p.id_status === 'REJECTED' ? (p.id_note || null) : null
            },
            requirements: { complete: need.complete, waiting: need.waiting, percent: need.percent, items: need.items, missing: need.missing },
            can_book: need.complete && !suspended,
            suspension: suspended ? { until: suspended.ends_at, reason: suspended.reason || null } : null,
            rules: { suspension_days: settings.suspension_days, id_approval: settings.require_id_approval }
        });
    } catch (err) {
        console.error('PASSENGER ME ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// Saves the typed details and, when one is sent, the picture of the ID. Only what was sent is changed.
// A change to the ID (type, number, name or picture) goes back to the administrator for a new check.
app.post('/passenger/profile', requireAuth('passenger'), rateLimit('passengerprofile', 20, 60 * 60 * 1000), async (req, res) => {
    try {
        const passengerId = req.auth.sub;
        const body = req.body || {};
        const { data: acc } = await supabase.from('passengers').select('id, full_name').eq('id', passengerId).maybeSingle();
        if (!acc) return res.status(401).json({ success: false, message: 'Please log in again.' });

        const prof = await loadPassengerProfile(passengerId);
        if (prof.error) return passengerProfileFailure(res, prof.error);
        const old = prof.row || {};
        const bad = (message, code) => res.status(400).json({ success: false, message, ...(code ? { code } : {}) });

        const next = {};
        if (body.address !== undefined) {
            const v = cleanText(body.address, 200);
            if (v.length < 5) return bad('Enter your complete home address.');
            next.address = v;
        }
        if (body.id_type !== undefined) {
            const t = idTypeOf(body.id_type);
            if (!t) return bad('Choose the type of your valid ID.');
            next.id_type = t;
        }
        if (body.id_number !== undefined) {
            const v = cleanIdNumber(body.id_number);
            if (idNumberProblem(v)) return bad('Enter the ID number exactly as it is written on your ID.');
            next.id_number = v;
        }
        if (body.id_name !== undefined) {
            const v = cleanText(body.id_name, 100);
            if (!hasFullName(v)) return bad('Enter your full name exactly as it is written on your ID.');
            if (!namesMatch(v, acc.full_name)) {
                return bad('The name on your ID must be the same as the name of your account (' + acc.full_name +
                    '). If your account name is wrong, tell the administrator through Help & support.', 'NAME_MISMATCH');
            }
            next.id_name = v;
        }
        let newPhoto = null;
        if (body.id_photo) {
            const problem = jpegProblem(body.id_photo);
            if (problem) return bad(jpegMessage(problem, 'ID photo'));
            newPhoto = String(body.id_photo);
        }
        if (Object.keys(next).length === 0 && !newPhoto) return bad('Nothing to save.');

        const merged = { ...old, ...next };
        const hasPhoto = prof.hasPhoto || newPhoto !== null;
        const idChanged = newPhoto !== null || ['id_type', 'id_number', 'id_name'].some((k) => next[k] !== undefined && next[k] !== old[k]);
        const idComplete = !!(merged.id_type && merged.id_number && merged.id_name && hasPhoto);

        // One ID, one account
        const key = merged.id_type && merged.id_number ? idFingerprint(merged.id_type, merged.id_number) : null;
        if (key && key !== old.id_key) {
            const { data: used, error: usedError } = await supabase
                .from('passenger_profiles').select('passenger_id').eq('id_key', key).neq('passenger_id', passengerId).limit(1);
            if (usedError) return passengerProfileFailure(res, usedError);
            if (used && used.length > 0) {
                return res.status(409).json({
                    success: false, code: 'ID_IN_USE',
                    message: 'This ID is already registered to another account. One ID can be used on one account only. If it is your ID, tell the administrator through Help & support.'
                });
            }
        }

        const now = new Date().toISOString();
        const values = { ...next, id_key: key, updated_at: now };
        if (newPhoto) values.id_photo = newPhoto;
        let status = old.id_status || 'NONE';
        if (idChanged) {
            status = idComplete ? 'PENDING' : 'NONE';
            values.id_note = null;
            values.reviewed_at = null;
            values.submitted_at = idComplete ? now : null;
        }
        values.id_status = status;

        const saved = prof.row
            ? await supabase.from('passenger_profiles').update(values).eq('passenger_id', passengerId)
            : await supabase.from('passenger_profiles').insert([{ passenger_id: passengerId, ...values }]);
        if (saved.error) {
            if (saved.error.code === '23505') {
                return res.status(409).json({ success: false, code: 'ID_IN_USE', message: 'This ID is already registered to another account. One ID can be used on one account only.' });
            }
            return passengerProfileFailure(res, saved.error);
        }

        const settings = (await loadSettings()).values;
        const after = { ...merged, id_status: status, id_note: idChanged ? null : old.id_note };
        const need = passengerRequirements(after, hasPhoto, acc.full_name, settings.require_id_approval);
        let message;
        if (need.complete) message = 'Saved. Your profile is complete. You can book a ride now.';
        else if (need.waiting) message = 'Saved. The administrator will check your ID. You can book as soon as it is approved.';
        else if (status === 'REJECTED') message = 'Saved. Your ID was rejected' + (old.id_note ? ': ' + old.id_note : '.') + ' Change the details or send a new photo of the ID.';
        else message = 'Saved. Your profile is ' + need.percent + '% complete. Still needed: ' + need.missing.join(', ') + '.';

        res.status(200).json({
            success: true,
            message,
            complete: need.complete,
            waiting: need.waiting,
            percent: need.percent,
            missing: need.missing,
            status,
            pictures: newPhoto ? ['id_photo'] : []
        });
    } catch (err) {
        console.error('PASSENGER PROFILE SAVE ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Driver requirements. Before a driver can accept a booking, the profile must be complete:
// own photo, vehicle photo, LGU license photo, LGU license number, owner or renting, kind of vehicle,
// vehicle color, plate number and home address. The administrator can reject a picture; it then counts as missing again.
// A driver whose profile is not complete can still log in, go online and look at the waiting bookings, but is not
// shown to passengers, and the Accept button answers "Complete your profile before accepting a booking".
// The profile has a percentage, like a wallet app: the account is the first 10%, each of the nine items adds 10%.
// ---------------------------------------------------------------------------
const VEHICLE_TYPES = ['E-Racal', 'Tricycle', 'Pedicab', 'Motorcycle', 'Van', 'Car', 'Other'];
const OWNERSHIP_TYPES = ['OWNER', 'RENTING'];
const PHOTO_MAX_CHARS = 200000;
const SCHEMA_MESSAGE = 'The server database needs its latest update (supabase_batch6.sql). Please tell the administrator.';
// The error names the column or the table that does not exist, which tells which SQL file was not run
const schemaMessageFor = (error) =>
    /lgu_license_name|cancelled_by|passenger_profiles|app_settings|fare_routes|suspensions/.test(String(error && error.message)) ? SCHEMA_MESSAGE_9 : SCHEMA_MESSAGE;

// A missing column or table means that the SQL update was not run yet
const isMissingSchema = (error) => !!error && ['42703', '42P01', 'PGRST204', 'PGRST205'].includes(String(error.code));
// 22P02: the database refused an id because the column has the wrong type, for example a UUID column that must hold the
// passenger id 23. That is what the first batch 9 SQL file did, and running the corrected supabase_batch9.sql fixes it.
// The ids come from the login token, never from what a person types, so this is not a mistake of the person.
const isIdTypeProblem = (error) => !!error && String(error.code) === '22P02';
const needsSqlUpdate = (error) => isMissingSchema(error) || isIdTypeProblem(error);

// null when the text is a real JPEG picture of a small size, otherwise 'big' or 'invalid'
function jpegProblem(value) {
    const photo = String(value || '');
    const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(photo);
    if (!m || photo.length > PHOTO_MAX_CHARS) return 'big';
    const bytes = Buffer.from(m[1], 'base64');
    if (bytes.length < 1000 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return 'invalid';
    return null;
}
const jpegMessage = (problem, label) =>
    problem === 'big' ? `The ${label} must be a small JPEG image.` : `That file is not a valid JPEG ${label}.`;

// The app sends the license picture as license_photo. Older notes called it lgu_license_photo, so both names are
// accepted. (The server once listened only for the second name, so a license picture sent by the app was dropped.)
function normalizePictureNames(body) {
    if (body && !body.lgu_license_photo && body.license_photo) body.lgu_license_photo = body.license_photo;
    return body;
}

// The typed details of the vehicle and the driver. Only the fields that were sent are read.
// strict: a field that was sent may not be empty (used at registration, where the app asks for all of them).
// registeredName: the name the driver registered with. The name written on the LGU license must be the same.
// Returns { update } with the cleaned values, or { error } with a message for the driver.
function readVehicleDetails(body, strict, registeredName) {
    const update = {};
    const fail = (message) => ({ error: message });

    if (body.vehicle_ownership !== undefined) {
        const v = String(body.vehicle_ownership || '').trim().toUpperCase();
        if (!OWNERSHIP_TYPES.includes(v)) return fail('Choose if you own the vehicle or are renting it.');
        update.vehicle_ownership = v;
    }
    if (body.vehicle_type !== undefined) {
        const wanted = String(body.vehicle_type || '').trim().toLowerCase();
        const v = VEHICLE_TYPES.find((t) => t.toLowerCase() === wanted);
        if (!v) return fail('Choose the kind of vehicle you drive.');
        update.vehicle_type = v;
    }
    if (body.vehicle_color !== undefined) {
        const v = cleanText(body.vehicle_color, 30);
        if (!v) return fail('Enter the color of your vehicle.');
        update.vehicle_color = v;
    }
    if (body.address !== undefined) {
        const v = cleanText(body.address, 200);
        if (v.length < 5) return fail('Enter your complete home address.');
        update.address = v;
    }
    if (body.lgu_license_no !== undefined) {
        const v = cleanText(body.lgu_license_no, 40).toUpperCase();
        if (!v) return fail('Enter your LGU license number.');
        update.lgu_license_no = v;
    }
    if (body.lgu_license_name !== undefined) {
        const v = cleanText(body.lgu_license_name, 100);
        if (!hasFullName(v)) return fail('Enter your full name exactly as it is written on your LGU license.');
        if (registeredName && !namesMatch(v, registeredName)) {
            return fail('The name on your LGU license must be the same as the name you registered with (' + registeredName +
                '). If your registered name is wrong, tell the administrator through Help & support.');
        }
        update.lgu_license_name = v;
    }
    if (body.plate_number !== undefined) {
        const v = cleanText(body.plate_number, 12).toUpperCase();
        if (strict && !v) return fail('Enter the plate number of your vehicle.');
        update.plate_number = v || null;
    }
    return { update };
}

// The list of requirements and which of them are done. d is the driver row, docs is its row in driver_documents.
// A picture counts when it was sent and the administrator did not reject it.
function driverRequirements(d, docs) {
    const has = (v) => typeof v === 'string' && v.trim().length > 0;
    const pic = (key, label, status, note) => {
        const state = status && status !== 'NONE' ? status : 'MISSING';
        return { key, label, ok: state === 'PENDING' || state === 'APPROVED', state, note: state === 'REJECTED' && note ? note : null };
    };
    const text = (key, label, ok) => ({ key, label, ok, state: ok ? 'DONE' : 'MISSING', note: null });
    // The name written on the LGU license must be the same as the registered name. undefined means the license name column
    // does not exist yet (supabase_batch9.sql was not run), and then the name is not checked.
    const licenseNameOk = d.lgu_license_name === undefined ? true : (has(d.lgu_license_name) && namesMatch(d.lgu_license_name, d.full_name));

    const items = [
        pic('photo', 'Your photo', d.photo_status, null),
        pic('vehicle_photo', 'Photo of your vehicle', docs && docs.vehicle_photo_status, docs && docs.vehicle_photo_note),
        pic('license_photo', 'LGU license photo', docs && docs.license_photo_status, docs && docs.license_photo_note),
        text('lgu_license_no', 'LGU license number and name', has(d.lgu_license_no) && licenseNameOk),
        text('vehicle_ownership', 'Owner or renting', OWNERSHIP_TYPES.includes(d.vehicle_ownership)),
        text('vehicle_type', 'Kind of vehicle', VEHICLE_TYPES.includes(d.vehicle_type)),
        text('vehicle_color', 'Vehicle color', has(d.vehicle_color)),
        text('plate_number', 'Plate number', has(d.plate_number)),
        text('address', 'Home address', has(d.address))
    ];
    const missing = items.filter((i) => !i.ok).map((i) => i.label);
    // The account itself (registered, email checked, TODA body number checked by the administrator) is the first 10%.
    // Each of the nine items adds 10%, so a profile with everything in is 100%: fully verified.
    const percent = Math.round(((1 + items.length - missing.length) / (1 + items.length)) * 100);
    return { complete: missing.length === 0, percent, items, missing };
}

const REQUIREMENT_COLUMNS = 'id, photo_status, plate_number, vehicle_ownership, vehicle_type, vehicle_color, address, lgu_license_no';
const DOCUMENT_STATUS_COLUMNS = 'vehicle_photo_status, vehicle_photo_note, license_photo_status, license_photo_note';

// A drivers query that also asks for the registered name and the name written on the LGU license. When that column does not
// exist yet (supabase_batch9.sql was not run) the same query runs again without it, and the license name is not checked until
// the update is done, so drivers are never locked out by a forgotten SQL step.
// build(query) adds the filters, for example (q) => q.eq('id', driverId).maybeSingle().
async function driversQuery(columns, build) {
    let result = await build(supabase.from('drivers').select(columns + ', full_name, lgu_license_name'));
    if (result.error && isMissingSchema(result.error)) result = await build(supabase.from('drivers').select(columns + ', full_name'));
    return result;
}

// One driver's requirements, from the database. Returns { complete, items, missing } or { error } or { notFound }.
async function loadRequirements(driverId) {
    const { data: d, error } = await driversQuery(REQUIREMENT_COLUMNS, (q) => q.eq('id', driverId).maybeSingle());
    if (error) return { error };
    if (!d) return { notFound: true };
    const { data: docs, error: docsError } = await supabase
        .from('driver_documents').select(DOCUMENT_STATUS_COLUMNS).eq('driver_id', driverId).maybeSingle();
    if (docsError) return { error: docsError };
    return driverRequirements(d, docs);
}

const incompleteReply = (need) => ({
    success: false,
    code: 'PROFILE_INCOMPLETE',
    percent: need.percent,
    missing: need.missing,
    message: 'Complete your profile before accepting a booking. Your profile is ' + need.percent + '% complete. Still needed: ' + need.missing.join(', ') + '.'
});

// Sends the refusal and returns false when this driver may not accept bookings yet (profile not complete).
async function driverProfileAllows(driverId, res) {
    const need = await loadRequirements(driverId);
    if (need.error) {
        console.error('REQUIREMENTS ERROR:', need.error);
        const schema = isMissingSchema(need.error);
        res.status(schema ? 503 : 500).json({ success: false, message: schema ? SCHEMA_MESSAGE : 'Server error.' });
        return false;
    }
    if (need.notFound) {
        res.status(404).json({ success: false, message: 'Driver not found.' });
        return false;
    }
    if (!need.complete) {
        res.status(403).json(incompleteReply(need));
        return false;
    }
    return true;
}

// A Map that treats the id 5 and the text "5" as the same key (an id is a number in some databases, text in others,
// and the id in a web address is always text)
class IdMap extends Map {
    get(key) { return super.get(String(key)); }
    set(key, value) { return super.set(String(key), value); }
    has(key) { return super.has(String(key)); }
    delete(key) { return super.delete(String(key)); }
}

// Which of these drivers have a complete profile. The answer is a Set of ids as text: ask it with .has(String(id)).
// It is kept for 20 seconds, so the passengers' map does not ask the database every time.
// When the database cannot answer, nobody counts as complete (and nothing is kept).
const completeCache = new IdMap();    // driver id -> { ok, until }
const forgetRequirements = (driverId) => completeCache.delete(String(driverId));

async function completeProfileIds(ids) {
    const now = Date.now();
    const result = new Set();
    const ask = [];
    for (const id of ids) {
        const kept = completeCache.get(id);
        if (kept && kept.until > now) { if (kept.ok) result.add(String(id)); }
        else ask.push(id);
    }
    if (ask.length === 0) return result;

    const { data: rows, error } = await driversQuery(REQUIREMENT_COLUMNS, (q) => q.in('id', ask));
    const { data: docs, error: docsError } = await supabase
        .from('driver_documents').select('driver_id, ' + DOCUMENT_STATUS_COLUMNS).in('driver_id', ask);
    if (error || docsError) {
        console.error('COMPLETE PROFILES ERROR:', error || docsError);
        return result;
    }
    const docMap = Object.fromEntries((docs || []).map((x) => [x.driver_id, x]));
    for (const row of rows || []) {
        const ok = driverRequirements(row, docMap[row.id]).complete;
        completeCache.set(row.id, { ok, until: now + 20 * 1000 });
        if (ok) result.add(String(row.id));
    }
    return result;
}

app.post('/driver-register', rateLimit('driver-register', 10, 60 * 60 * 1000), async (req, res) => {
    try {
        const { full_name, fullName, password, toda_body_number, bodyNumber } = req.body;
        const email = normalizeEmail(req.body.email);
        const nameToSave = String(fullName || full_name || '').trim();
        const bodyToSave = String(bodyNumber || toda_body_number || '').trim();

        if (!nameToSave || !email || !password || !bodyToSave || !String(req.body.phone || '').trim()) {
            return res.status(400).json({ success: false, message: 'All fields are required.' });
        }
        if (!isEmail(email)) {
            return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
        }
        const phone = normalizePhone(req.body.phone);
        if (!phone) {
            return res.status(400).json({ success: false, message: PHONE_MESSAGE });
        }
        if (nameToSave.length > 100 || bodyToSave.length > 20) {
            return res.status(400).json({ success: false, message: 'Name or body number is too long.' });
        }
        if (!isValidPassword(password)) {
            return res.status(400).json({ success: false, message: PASSWORD_MESSAGE });
        }

        // Vehicle and address details, and the three pictures (the app asks for all of them; an older app sends none,
        // and then the driver has to complete the profile before accepting bookings)
        normalizePictureNames(req.body);
        const details = readVehicleDetails(req.body, true, nameToSave);
        if (details.error) return res.status(400).json({ success: false, message: details.error });

        const pictures = {};
        for (const [field, label] of [['photo', 'photo'], ['vehicle_photo', 'vehicle photo'], ['lgu_license_photo', 'license photo']]) {
            if (req.body[field]) {
                const problem = jpegProblem(req.body[field]);
                if (problem) return res.status(400).json({ success: false, message: jpegMessage(problem, label) });
                pictures[field] = String(req.body[field]);
            }
        }

        const row = {
            full_name: nameToSave,
            email,
            phone,
            password: await hashPassword(password),
            toda_body_number: bodyToSave,
            is_online: false,
            is_verified: false,
            email_verified: false,
            ...details.update
        };
        if (pictures.photo) {
            row.photo = pictures.photo;
            row.photo_status = 'PENDING';
        }

        const { data, error } = await supabase.from('drivers').insert([row]).select();

        if (error) {
            console.error('DRIVER INSERT ERROR:', error);
            if (isMissingSchema(error)) return res.status(503).json({ success: false, message: schemaMessageFor(error) });
            return res.status(400).json({ success: false, message: 'Could not register. This email may already be in use.' });
        }

        if (pictures.vehicle_photo || pictures.lgu_license_photo) {
            const docs = { driver_id: data[0].id, updated_at: new Date().toISOString() };
            if (pictures.vehicle_photo) { docs.vehicle_photo = pictures.vehicle_photo; docs.vehicle_photo_status = 'PENDING'; }
            if (pictures.lgu_license_photo) { docs.license_photo = pictures.lgu_license_photo; docs.license_photo_status = 'PENDING'; }

            const { error: docsError } = await supabase.from('driver_documents').insert([docs]);
            if (docsError) {
                // Do not leave a half-registered driver behind
                console.error('DRIVER DOCUMENTS INSERT ERROR:', docsError);
                await supabase.from('drivers').delete().eq('id', data[0].id);
                const schema = isMissingSchema(docsError);
                return res.status(schema ? 503 : 400).json({
                    success: false,
                    message: schema ? SCHEMA_MESSAGE : 'Could not save your pictures. Please try again.'
                });
            }
        }

        const code = await issueCode(email, 'driver', 'verify');
        const sent = code ? await sendResetEmail(email, code, 'verify') : false;
        res.status(200).json({
            success: true,
            needsVerification: true,
            message: (sent
                ? 'Registered! We sent a 6-digit code to your email. '
                : 'Registered, but the code email could not be sent. Tap "Resend code" on the next screen. ') +
                'You can log in after you verify your email and the administrator verifies your TODA details.',
            user: (({ photo, ...rest }) => rest)(stripPassword(data[0]))
        });
    } catch (err) {
        console.error('DRIVER REGISTER ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/driver-login', rateLimit('driver-login', 20, 15 * 60 * 1000), async (req, res) => {
    try {
        const email = normalizeEmail(req.body.email);
        const { password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ success: false, message: 'Email and password are required.' });
        }
        if (JWT_SECRET.length < 32) {
            return res.status(500).json({ success: false, message: 'Server is not configured. Please contact the administrator.' });
        }

        const { data, error } = await supabase.from('drivers').select('*').eq('email', email).maybeSingle();

        if (error) {
            console.error('DRIVER LOGIN ERROR:', error);
            return res.status(500).json({ success: false, message: 'Server error.' });
        }

        if (!data || !(await verifyPassword('drivers', data, password))) {
            return res.status(401).json({ success: false, message: 'Invalid driver credentials' });
        }

        if (data.email_verified === false) {
            return res.status(403).json({
                success: false,
                needsVerification: true,
                message: 'Please verify your email first. Enter the 6-digit code we sent you.'
            });
        }

        if (!data.is_verified) {
            return res.status(403).json({
                success: false,
                message: 'Your account is waiting for verification by the administrator. Please try again later.'
            });
        }

        const token = signToken({ sub: data.id, role: 'driver', name: data.full_name });
        res.status(200).json({
            success: true, message: 'Login successful', token,
            user: (({ photo, ...rest }) => rest)(stripPassword(data))
        });
    } catch (err) {
        console.error('DRIVER LOGIN CRASH:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Password reset with an emailed 6-digit code ----

app.post('/forgot-password', rateLimit('forgot', 5, 15 * 60 * 1000), async (req, res) => {
    // The reply is always the same, so nobody can use this to find out which emails are registered
    const generic = { success: true, message: 'If this email is registered, a 6-digit code has been sent to it.' };

    try {
        const email = normalizeEmail(req.body.email);
        const role = req.body.role === 'driver' ? 'driver' : 'passenger';

        if (!isEmail(email)) {
            return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
        }

        const { data: user } = await supabase.from(tableFor(role)).select('id').eq('email', email).maybeSingle();
        if (!user) return res.status(200).json(generic);

        // One code per email at a time: wait 60 seconds before another is sent
        const { data: recent } = await supabase
            .from('password_resets')
            .select('created_at')
            .eq('email', email)
            .eq('role', role)
            .eq('purpose', 'reset')
            .order('created_at', { ascending: false })
            .limit(1);

        if (recent && recent.length && Date.now() - new Date(recent[0].created_at).getTime() < 60 * 1000) {
            return res.status(200).json(generic);
        }

        const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');

        await supabase.from('password_resets').update({ used: true }).eq('email', email).eq('role', role).eq('purpose', 'reset').eq('used', false);

        const { error } = await supabase.from('password_resets').insert([{
            role,
            email,
            purpose: 'reset',
            code_hash: await bcrypt.hash(code, 8),
            expires_at: new Date(Date.now() + RESET_CODE_MINUTES * 60 * 1000).toISOString()
        }]);

        if (error) {
            console.error('RESET INSERT ERROR:', error);
            return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
        }

        const sent = await sendResetEmail(email, code);
        if (!sent) {
            return res.status(500).json({ success: false, message: 'Could not send the email right now. Please try again later.' });
        }

        res.status(200).json(generic);
    } catch (err) {
        console.error('FORGOT ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/reset-password', rateLimit('reset', 15, 15 * 60 * 1000), async (req, res) => {
    const bad = { success: false, message: 'The code is wrong or has expired. Request a new one.' };

    try {
        const email = normalizeEmail(req.body.email);
        const role = req.body.role === 'driver' ? 'driver' : 'passenger';
        const code = String(req.body.code || '').trim();
        const { newPassword } = req.body;

        if (!isEmail(email) || !/^\d{6}$/.test(code) || !newPassword) {
            return res.status(400).json({ success: false, message: 'Email, 6-digit code and new password are required.' });
        }
        if (!isValidPassword(newPassword)) {
            return res.status(400).json({ success: false, message: PASSWORD_MESSAGE });
        }

        const { data: rows } = await supabase
            .from('password_resets')
            .select('*')
            .eq('email', email)
            .eq('role', role)
            .eq('purpose', 'reset')
            .eq('used', false)
            .order('created_at', { ascending: false })
            .limit(1);

        const row = rows && rows[0];
        if (!row || new Date(row.expires_at).getTime() < Date.now() || row.attempts >= RESET_MAX_ATTEMPTS) {
            return res.status(400).json(bad);
        }

        if (!(await bcrypt.compare(code, row.code_hash))) {
            await supabase.from('password_resets').update({ attempts: row.attempts + 1 }).eq('id', row.id);
            return res.status(400).json(bad);
        }

        const { data: user } = await supabase.from(tableFor(role)).select('id').eq('email', email).maybeSingle();
        if (!user) return res.status(400).json(bad);

        const { error } = await supabase
            .from(tableFor(role))
            .update({ password: await hashPassword(newPassword) })
            .eq('id', user.id);

        if (error) {
            return res.status(400).json({ success: false, message: 'Failed to update password.' });
        }

        await supabase.from('password_resets').update({ used: true }).eq('id', row.id);
        res.status(200).json({ success: true, message: 'Password updated. You can now log in.' });
    } catch (err) {
        console.error('RESET ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Email verification after registration ----

app.post('/send-verification', rateLimit('sendverify', 5, 15 * 60 * 1000), async (req, res) => {
    const generic = { success: true, message: 'If this email needs verification, a new code has been sent.' };
    try {
        const email = normalizeEmail(req.body.email);
        const role = req.body.role === 'driver' ? 'driver' : 'passenger';
        if (!isEmail(email)) {
            return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
        }

        const { data: user } = await supabase.from(tableFor(role)).select('id, email_verified').eq('email', email).maybeSingle();
        if (!user || user.email_verified !== false) return res.status(200).json(generic);

        const { data: recent } = await supabase
            .from('password_resets').select('created_at')
            .eq('email', email).eq('role', role).eq('purpose', 'verify')
            .order('created_at', { ascending: false }).limit(1);
        if (recent && recent.length && Date.now() - new Date(recent[0].created_at).getTime() < 60 * 1000) {
            return res.status(200).json(generic);
        }

        const code = await issueCode(email, role, 'verify');
        if (!code || !(await sendResetEmail(email, code, 'verify'))) {
            return res.status(500).json({ success: false, message: 'Could not send the email right now. Please try again later.' });
        }
        res.status(200).json(generic);
    } catch (err) {
        console.error('SEND VERIFY ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/verify-email', rateLimit('verifyemail', 15, 15 * 60 * 1000), async (req, res) => {
    try {
        const email = normalizeEmail(req.body.email);
        const role = req.body.role === 'driver' ? 'driver' : 'passenger';
        const code = String(req.body.code || '').trim();

        if (!isEmail(email) || !/^\d{6}$/.test(code)) {
            return res.status(400).json({ success: false, message: 'Enter your email and the 6-digit code.' });
        }

        if (!(await consumeCode(email, role, 'verify', code))) {
            return res.status(400).json({ success: false, message: 'The code is wrong or has expired. Request a new one.' });
        }

        const { error } = await supabase.from(tableFor(role)).update({ email_verified: true }).eq('email', email);
        if (error) return res.status(500).json({ success: false, message: 'Could not verify. Please try again.' });

        res.status(200).json({ success: true, message: 'Email verified. You can now log in.' });
    } catch (err) {
        console.error('VERIFY EMAIL ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// The old reset endpoints let anyone change anyone's password, so they are gone
const gone = (req, res) => res.status(410).json({ success: false, message: 'Please update the app.' });
app.post('/reset-password-direct', gone);
app.post('/driver-reset-password', gone);

app.get('/landmarks', async (req, res) => {
    try {
        const { data, error } = await supabase.from('landmarks').select('*');
        if (error) return res.status(400).json({ success: false, message: error.message });
        res.status(200).json(data);
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/calculate-fare', rateLimit('fare', 120, 15 * 60 * 1000), async (req, res) => {
    try {
        const { originLandmarkId, destinationLandmarkId, isDiscounted } = req.body;

        if (!originLandmarkId || !destinationLandmarkId) {
            return res.status(400).json({ success: false, message: 'Origin and destination are required.' });
        }
        if (String(originLandmarkId) === String(destinationLandmarkId)) {
            return res.status(400).json({ success: false, message: 'Pickup and destination cannot be the same location.' });
        }

        const { data: landmarks, error } = await supabase
            .from('landmarks')
            .select('*')
            .in('id', [originLandmarkId, destinationLandmarkId]);

        if (error || !landmarks || landmarks.length < 2) {
            return res.status(400).json({ success: false, message: 'Invalid landmarks specified.' });
        }

        const origin = landmarks.find((l) => String(l.id) === String(originLandmarkId));
        const destination = landmarks.find((l) => String(l.id) === String(destinationLandmarkId));
        if (!origin || !destination) {
            return res.status(400).json({ success: false, message: 'Invalid landmarks specified.' });
        }

        res.status(200).json(await quoteFare(origin, destination, isDiscounted === true || isDiscounted === 'true'));
    } catch (err) {
        console.error('FARE ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Logged-in routes
// ---------------------------------------------------------------------------

// Drivers never see a passenger's email
const viewFor = (role, booking) => {
    if (!booking) return booking;
    if (role === 'driver') {
        const { passenger_email, ...rest } = booking;
        return rest;
    }
    return booking;
};

const isParticipant = (auth, b) =>
    (auth.role === 'passenger' && b.passenger_id === auth.sub) ||
    (auth.role === 'driver' && b.driver_id === auth.sub);

app.post('/driver-status', requireAuth('driver'), async (req, res) => {
    try {
        const driverId = req.auth.sub;
        const { isOnline } = req.body;

        if (typeof isOnline !== 'boolean') {
            return res.status(400).json({ success: false, message: 'isOnline (true/false) is required.' });
        }

        if (isOnline) {
            const { data: driver } = await supabase.from('drivers').select('id, is_verified').eq('id', driverId).maybeSingle();
            if (!driver) return res.status(404).json({ success: false, message: 'Driver not found.' });
            if (!driver.is_verified) {
                return res.status(403).json({ success: false, message: 'Your account is not verified yet.' });
            }
            // A driver whose profile is not complete may go online and look at the bookings. Accepting needs the
            // complete profile, and passengers do not see the driver on the map until then.
            const suspended = await activeSuspension(driverId);
            if (suspended) return res.status(403).json(suspensionReply(suspended, 'driver'));
        }

        const { error } = await supabase.from('drivers').update({ is_online: isOnline }).eq('id', driverId);
        if (error) return res.status(400).json({ success: false, message: error.message });
        res.status(200).json({ success: true, message: 'Status updated successfully' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/available-drivers', requireAuth(), async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('drivers')
            .select('id, full_name, toda_body_number, is_online, current_latitude, current_longitude, location_updated_at')
            .eq('is_online', true)
            .eq('is_verified', true);

        if (error) return res.status(400).json({ success: false, message: error.message });

        const now = Date.now();
        const allowed = await completeProfileIds((data || []).map((d) => d.id));
        const drivers = (data || []).filter((d) => allowed.has(String(d.id))).map((d) => ({
            ...d,
            location_age_seconds: d.location_updated_at
                ? Math.round((now - new Date(d.location_updated_at).getTime()) / 1000)
                : null
        }));

        res.status(200).json({ success: true, drivers });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/bookings', requireAuth('passenger'), rateLimit('booking', 30, 60 * 60 * 1000), async (req, res) => {
    try {
        const passengerId = req.auth.sub;
        const { pickupName, destinationName, isDiscounted } = req.body;

        if (!pickupName || !destinationName) {
            return res.status(400).json({ success: false, message: 'Missing booking details.' });
        }
        if (pickupName === destinationName) {
            return res.status(400).json({ success: false, message: 'Pickup and destination cannot be the same location.' });
        }

        const { data: passenger } = await supabase
            .from('passengers').select('id, full_name, email').eq('id', passengerId).maybeSingle();
        if (!passenger) {
            return res.status(401).json({ success: false, message: 'Please log in again.' });
        }

        // Fake bookings are stopped here: the passenger must not be suspended, and the details and the valid ID must be complete
        if (!(await passengerMayBook(passengerId, passenger.full_name, res))) return;

        // The price is computed here from the landmark coordinates; whatever the phone sends is ignored
        const { data: landmarks } = await supabase
            .from('landmarks').select('*').in('name', [pickupName, destinationName]);

        const origin = (landmarks || []).find((l) => l.name === pickupName);
        const destination = (landmarks || []).find((l) => l.name === destinationName);
        if (!origin || !destination) {
            return res.status(400).json({ success: false, message: 'Invalid pickup or destination.' });
        }

        const fare = await quoteFare(origin, destination, isDiscounted === true);

        const { data: existing } = await supabase
            .from('bookings')
            .select('id')
            .eq('passenger_id', passengerId)
            .in('status', ['PENDING', 'ACCEPTED'])
            .limit(1);

        if (existing && existing.length > 0) {
            return res.status(409).json({ success: false, message: 'You already have an active booking.' });
        }

        const { data, error } = await supabase
            .from('bookings')
            .insert([{
                passenger_id: passengerId,
                passenger_name: passenger.full_name,
                passenger_email: passenger.email,
                pickup_name: origin.name,
                destination_name: destination.name,
                distance_km: fare.distanceKm,
                fare: fare.totalFare,
                is_discounted: fare.isDiscounted,
                status: 'PENDING'
            }])
            .select()
            .single();

        if (error) {
            console.error('BOOKING INSERT ERROR:', error);
            return res.status(400).json({ success: false, message: 'Could not create the booking.' });
        }

        io.to('drivers').emit('new_booking', viewFor('driver', data));
        res.status(200).json({ success: true, message: 'Booking created', booking: data });
    } catch (err) {
        console.error('BOOKING CREATE ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/bookings/available', requireAuth('driver'), async (req, res) => {
    try {
        const { data: driver } = await supabase.from('drivers').select('is_verified').eq('id', req.auth.sub).maybeSingle();
        if (!driver || !driver.is_verified) {
            return res.status(403).json({ success: false, message: 'Your account is not verified.' });
        }

        const { data, error } = await supabase
            .from('bookings')
            .select('*')
            .eq('status', 'PENDING')
            .order('created_at', { ascending: true });

        if (error) return res.status(400).json({ success: false, message: error.message });
        res.status(200).json({ success: true, bookings: (data || []).map((b) => viewFor('driver', b)) });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// Who you are comes from the token, so the old ?passengerId= and ?driverId= values are ignored
app.get('/bookings/active', requireAuth(), async (req, res) => {
    try {
        let query = supabase.from('bookings').select('*');

        if (req.auth.role === 'passenger') {
            query = query.eq('passenger_id', req.auth.sub).in('status', ['PENDING', 'ACCEPTED']);
        } else {
            query = query.eq('driver_id', req.auth.sub).eq('status', 'ACCEPTED');
        }

        const { data, error } = await query.order('created_at', { ascending: false }).limit(1);
        if (error) return res.status(400).json({ success: false, message: error.message });

        res.status(200).json({
            success: true,
            booking: data && data.length ? viewFor(req.auth.role, data[0]) : null
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/my/bookings', requireAuth(), async (req, res) => {
    try {
        const column = req.auth.role === 'driver' ? 'driver_id' : 'passenger_id';

        const { data, error } = await supabase
            .from('bookings')
            .select('*')
            .eq(column, req.auth.sub)
            .in('status', ['COMPLETED', 'CANCELLED'])
            .order('created_at', { ascending: false })
            .limit(50);

        if (error) return res.status(400).json({ success: false, message: error.message });
        res.status(200).json({ success: true, bookings: (data || []).map((b) => viewFor(req.auth.role, b)) });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/bookings/:id', requireAuth(), async (req, res) => {
    try {
        const { data, error } = await supabase.from('bookings').select('*').eq('id', req.params.id).maybeSingle();

        if (error) return res.status(400).json({ success: false, message: 'Booking not found.' });
        if (!data || !isParticipant(req.auth, data)) {
            return res.status(404).json({ success: false, message: 'Booking not found.' });
        }

        res.status(200).json({ success: true, booking: viewFor(req.auth.role, data) });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/bookings/:id/accept', requireAuth('driver'), async (req, res) => {
    try {
        const driverId = req.auth.sub;

        const { data: driver } = await supabase
            .from('drivers')
            .select('id, full_name, toda_body_number, is_verified')
            .eq('id', driverId)
            .maybeSingle();

        if (!driver) return res.status(404).json({ success: false, message: 'Driver not found.' });
        if (!driver.is_verified) {
            return res.status(403).json({ success: false, message: 'Your account is not verified yet.' });
        }
        if (!(await driverProfileAllows(driverId, res))) return;

        // A driver who cancelled a trip that was already on the way cannot accept bookings for a few days
        const suspended = await activeSuspension(driverId);
        if (suspended) return res.status(403).json(suspensionReply(suspended, 'driver'));

        const { data: busy } = await supabase
            .from('bookings').select('id').eq('driver_id', driverId).eq('status', 'ACCEPTED').limit(1);

        if (busy && busy.length > 0) {
            return res.status(409).json({ success: false, message: 'Finish your current trip first.' });
        }

        const { data, error } = await supabase
            .from('bookings')
            .update({
                status: 'ACCEPTED',
                driver_id: driver.id,
                driver_name: driver.full_name,
                driver_body_number: driver.toda_body_number,
                accepted_at: new Date().toISOString()
            })
            .eq('id', req.params.id)
            .eq('status', 'PENDING')
            .select();

        if (error) return res.status(400).json({ success: false, message: 'Could not accept this booking.' });
        if (!data || data.length === 0) {
            return res.status(409).json({ success: false, message: 'This booking was already taken.' });
        }

        const booking = data[0];
        io.to(`passenger:${booking.passenger_id}`).emit('booking_accepted', booking);
        io.to('drivers').emit('booking_taken', { id: booking.id });

        res.status(200).json({ success: true, message: 'Booking accepted', booking: viewFor('driver', booking) });
    } catch (err) {
        console.error('BOOKING ACCEPT ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/bookings/:id/complete', requireAuth('driver'), async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('bookings')
            .update({ status: 'COMPLETED', completed_at: new Date().toISOString() })
            .eq('id', req.params.id)
            .eq('driver_id', req.auth.sub)
            .eq('status', 'ACCEPTED')
            .select();

        if (error) return res.status(400).json({ success: false, message: 'Could not complete the trip.' });
        if (!data || data.length === 0) {
            return res.status(409).json({ success: false, message: 'No active trip to complete.' });
        }

        const booking = data[0];
        io.to(`passenger:${booking.passenger_id}`).emit('booking_completed', booking);

        res.status(200).json({ success: true, message: 'Trip completed', booking: viewFor('driver', booking) });
    } catch (err) {
        console.error('BOOKING COMPLETE ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// A passenger can cancel while waiting or after a driver accepted.
// Cancelling a booking that a driver already accepted (the driver is on the way) suspends the passenger from booking for a
// number of days (3 by default). Cancelling while the booking is still waiting costs nothing. There is no compensation.
app.post('/bookings/:id/cancel', requireAuth('passenger'), async (req, res) => {
    try {
        let booking = null;
        let wasAccepted = false;

        // The status is read first, because it decides about the penalty. The change itself only happens while the
        // status is still the same, so a driver who accepts at the same moment cannot slip through unnoticed (it is tried again).
        for (let attempt = 0; attempt < 3 && !booking; attempt++) {
            const { data: current, error: findError } = await supabase
                .from('bookings').select('id, status')
                .eq('id', req.params.id).eq('passenger_id', req.auth.sub).maybeSingle();
            if (findError) return res.status(400).json({ success: false, message: 'Could not cancel the booking.' });
            if (!current || !['PENDING', 'ACCEPTED'].includes(current.status)) break;

            const { data, error } = await markCancelled((patch) => supabase
                .from('bookings').update(patch)
                .eq('id', req.params.id).eq('passenger_id', req.auth.sub).eq('status', current.status).select(), 'PASSENGER');
            if (error) return res.status(400).json({ success: false, message: 'Could not cancel the booking.' });
            if (data && data.length > 0) {
                booking = data[0];
                wasAccepted = current.status === 'ACCEPTED';
            }
        }
        if (!booking) {
            return res.status(409).json({ success: false, message: 'This booking can no longer be cancelled.' });
        }

        io.to(`booking:${booking.id}`).emit('booking_cancelled', { id: booking.id, by: 'PASSENGER' });
        io.to('drivers').emit('booking_taken', { id: booking.id });   // removes it from every driver's list

        const penalty = wasAccepted ? await suspendForCancel('passenger', req.auth.sub, booking.id) : null;
        if (penalty) logAdmin('PASSENGER_SUSPENDED', (booking.passenger_name || req.auth.sub) + ' cancelled an accepted booking, until ' + penalty.ends_at);

        res.status(200).json({
            success: true,
            message: penalty
                ? 'Booking cancelled. Because a driver was already on the way, you cannot book until ' + phTime(penalty.ends_at) + '.'
                : 'Booking cancelled',
            booking,
            penalized: !!penalty,
            suspended_until: penalty ? penalty.ends_at : null
        });
    } catch (err) {
        console.error('BOOKING CANCEL ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// A driver can cancel a trip that he or she accepted. The passenger is told, and can book again at once.
// The driver cannot accept bookings or go online for a number of days (3 by default). There is no compensation.
app.post('/bookings/:id/driver-cancel', requireAuth('driver'), async (req, res) => {
    try {
        const { data, error } = await markCancelled((patch) => supabase
            .from('bookings').update(patch)
            .eq('id', req.params.id).eq('driver_id', req.auth.sub).eq('status', 'ACCEPTED').select(), 'DRIVER');
        if (error) return res.status(400).json({ success: false, message: 'Could not cancel the trip.' });
        if (!data || data.length === 0) {
            return res.status(409).json({ success: false, message: 'There is no active trip to cancel.' });
        }
        const booking = data[0];

        io.to(`booking:${booking.id}`).to(`passenger:${booking.passenger_id}`).emit('booking_cancelled', { id: booking.id, by: 'DRIVER' });

        const penalty = await suspendForCancel('driver', req.auth.sub, booking.id);
        if (penalty) {
            // A suspended driver is taken off the map right away
            await supabase.from('drivers').update({ is_online: false }).eq('id', req.auth.sub);
            io.emit('driver_offline', { driverId: req.auth.sub });
            logAdmin('DRIVER_SUSPENDED_FOR_CANCEL', (booking.driver_name || req.auth.sub) + ' cancelled an accepted trip, until ' + penalty.ends_at);
        }

        res.status(200).json({
            success: true,
            message: penalty
                ? 'Trip cancelled. You cannot accept bookings until ' + phTime(penalty.ends_at) + '.'
                : 'Trip cancelled',
            booking: viewFor('driver', booking),
            penalized: !!penalty,
            suspended_until: penalty ? penalty.ends_at : null
        });
    } catch (err) {
        console.error('DRIVER CANCEL ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// Passenger rates the driver once, after the trip
app.post('/bookings/:id/rate', requireAuth('passenger'), async (req, res) => {
    try {
        const rating = Number(req.body.rating);
        const comment = String(req.body.comment || '').trim().slice(0, 300);

        if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
            return res.status(400).json({ success: false, message: 'Rating must be from 1 to 5.' });
        }

        // Satisfied or not satisfied. An older app does not send it, so 4 or 5 stars count as satisfied.
        const satisfied = typeof req.body.satisfied === 'boolean' ? req.body.satisfied : rating >= 4;

        const { data, error } = await supabase
            .from('bookings')
            .update({ rating, rating_comment: comment || null, rating_satisfied: satisfied, rated_at: new Date().toISOString() })
            .eq('id', req.params.id)
            .eq('passenger_id', req.auth.sub)
            .eq('status', 'COMPLETED')
            .is('rating', null)
            .select();

        if (error) return res.status(400).json({ success: false, message: 'Could not save the rating.' });
        if (!data || data.length === 0) {
            return res.status(409).json({ success: false, message: 'This trip cannot be rated (already rated or not completed).' });
        }

        // The driver sees the rating right away if the app is open (the passenger's name is not sent)
        const driverSocketId = data[0].driver_id && driverSockets.get(data[0].driver_id);
        if (driverSocketId) {
            io.to(driverSocketId).emit('rating_received', {
                bookingId: data[0].id, rating, satisfied, comment: comment || null
            });
        }

        res.status(200).json({ success: true, message: 'Thank you for your feedback!' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Chat between the passenger and the driver of an accepted booking.
// The messages stay in the server's memory (the last 200 of each booking) while the trip is active and are NOT saved
// in the database. The app sends with POST, and gets new messages by a push over the socket and by asking again every
// few seconds, so a message is not lost when one phone reconnects. The chat closes when the trip is completed or cancelled.
// ---------------------------------------------------------------------------
const TRIP_CHAT_MAX = 200;
const tripChats = new Map();          // booking id -> { messages: [...], touched: milliseconds }

function tripChatMessages(bookingId) {
    let chat = tripChats.get(bookingId);
    if (!chat) {
        chat = { messages: [], touched: Date.now() };
        tripChats.set(bookingId, chat);
    }
    chat.touched = Date.now();
    return chat.messages;
}

// The booking, if this person is its passenger or its driver and the trip is still accepted
async function openTripChat(auth, bookingId) {
    if (!isUuid(bookingId)) return { error: 'Booking not found.', status: 404 };

    const { data: b, error } = await supabase
        .from('bookings').select('id, passenger_id, driver_id, status').eq('id', bookingId).maybeSingle();
    if (error) return { error: 'Could not open the chat.', status: 400 };
    if (!b || !isParticipant(auth, b)) return { error: 'Booking not found.', status: 404 };

    if (b.status !== 'ACCEPTED') {
        tripChats.delete(b.id);
        return { error: 'This chat is closed because the trip is no longer active.', status: 409, closed: true };
    }
    return { booking: b };
}

// Keeps the message and pushes it to the passenger and the driver of the booking
function addTripMessage(auth, booking, text, exceptSocketId) {
    const msg = {
        id: crypto.randomUUID(),
        role: auth.role,
        sender: `${cleanText(auth.name, 60) || 'User'} (${auth.role === 'driver' ? 'Driver' : 'Passenger'})`,
        message: text,
        created_at: new Date().toISOString()
    };

    const list = tripChatMessages(booking.id);
    list.push(msg);
    if (list.length > TRIP_CHAT_MAX) list.shift();

    // The booking room, plus each person's own connection, in case one of them missed the join after reconnecting.
    // One push reaches a phone once, even if it is in several of these rooms.
    let target = io.to(`booking:${booking.id}`).to(`passenger:${booking.passenger_id}`);
    const driverSocketId = booking.driver_id && driverSockets.get(booking.driver_id);
    if (driverSocketId) target = target.to(driverSocketId);
    if (exceptSocketId) target = target.except(exceptSocketId);
    target.emit('chat_message', { bookingId: booking.id, ...msg });
    return msg;
}

app.get('/bookings/:id/chat', requireAuth(), rateLimitUser('tripchatget', 600, 10 * 60 * 1000), async (req, res) => {
    try {
        const open = await openTripChat(req.auth, req.params.id);
        if (open.error) return res.status(open.status).json({ success: false, closed: !!open.closed, message: open.error });

        const list = tripChatMessages(open.booking.id);
        const after = typeof req.query.after === 'string' ? req.query.after : '';
        const index = after ? list.findIndex((m) => m.id === after) : -1;
        res.status(200).json({ success: true, messages: index >= 0 ? list.slice(index + 1) : list });
    } catch (err) {
        console.error('TRIP CHAT LOAD ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/bookings/:id/chat', requireAuth(), rateLimitUser('tripchat', 100, 10 * 60 * 1000), async (req, res) => {
    try {
        const text = cleanText(req.body.message, 500);
        if (!text) return res.status(400).json({ success: false, message: 'Type a message first.' });

        const open = await openTripChat(req.auth, req.params.id);
        if (open.error) return res.status(open.status).json({ success: false, closed: !!open.closed, message: open.error });

        const item = addTripMessage(req.auth, open.booking, text);
        res.status(200).json({ success: true, message: 'Sent', item });
    } catch (err) {
        console.error('TRIP CHAT SEND ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// Forget the chats of trips that were never read again (memory only)
setInterval(() => {
    const cutoff = Date.now() - 3 * 60 * 60 * 1000;
    for (const [bookingId, chat] of tripChats) {
        if (chat.touched < cutoff) tripChats.delete(bookingId);
    }
}, 10 * 60 * 1000).unref();

// A passenger can report the driver of a trip, and a driver can report the passenger of a trip.
// Only the administrator ever sees a report. The person who is reported is never told, and no route gives reports to
// passengers or drivers, so nobody can be targeted for reporting someone.
const REPORT_REASONS = [
    'Overcharged / wrong fare',
    'Rude or unsafe driving',
    'Driver did not match registered details',
    'Other'
];
const DRIVER_REPORT_REASONS = [
    'Rude or abusive behavior',
    'Refused to pay the fare',
    'Harassment or unsafe behavior',
    'Damaged the vehicle',
    'Fake booking or did not show up',
    'Other'
];

app.post('/reports', requireAuth(), rateLimit('report', 10, 60 * 60 * 1000), async (req, res) => {
    try {
        const byDriver = req.auth.role === 'driver';
        const reporterRole = byDriver ? 'DRIVER' : 'PASSENGER';
        const { bookingId } = req.body;
        const reason = String(req.body.reason || '').trim();
        const details = String(req.body.details || '').trim().slice(0, 500);

        if (!bookingId || !(byDriver ? DRIVER_REPORT_REASONS : REPORT_REASONS).includes(reason)) {
            return res.status(400).json({ success: false, message: 'Choose a reason for the report.' });
        }

        const { data: booking } = await supabase
            .from('bookings').select('id, passenger_id, driver_id').eq('id', bookingId).maybeSingle();

        // Both people of the trip must be known, and the reporter must be one of them
        if (!booking || !booking.driver_id || !booking.passenger_id || !isParticipant(req.auth, booking)) {
            return res.status(404).json({ success: false, message: 'Trip not found.' });
        }

        const { data: dup } = await supabase
            .from('reports').select('id').eq('booking_id', booking.id).eq('reporter_role', reporterRole).limit(1);
        if (dup && dup.length > 0) {
            return res.status(409).json({ success: false, message: 'You already reported this trip.' });
        }

        // driver_id and passenger_id always hold the two people of the trip; reporter_role says who made the report
        const { error } = await supabase.from('reports').insert([{
            booking_id: booking.id,
            driver_id: booking.driver_id,
            passenger_id: booking.passenger_id,
            reporter_role: reporterRole,
            reason,
            details: details || null,
            status: 'OPEN'
        }]);

        if (error) {
            console.error('REPORT INSERT ERROR:', error);
            return res.status(400).json({ success: false, message: 'Could not save the report.' });
        }

        res.status(200).json({
            success: true,
            message: 'Report sent. Only the administrator can see it. The ' + (byDriver ? 'passenger' : 'driver') + ' will not be told.'
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Driver profile, photo, QR code ----

// What a passenger may know about a driver. The photo is shown only after the administrator approved it.
async function driverPublicProfile(driverId) {
    const { data: d, error } = await supabase
        .from('drivers')
        .select('id, full_name, toda_body_number, vehicle_model, vehicle_type, vehicle_color, plate_number, photo, photo_status, is_verified')
        .eq('id', driverId).maybeSingle();
    if (error) {
        const failure = new Error(error.message);
        failure.schema = isMissingSchema(error);
        throw failure;
    }
    if (!d) return null;

    // The picture of the vehicle is shown only after the administrator approved it, like the photo of the driver
    const { data: docs } = await supabase
        .from('driver_documents').select('vehicle_photo, vehicle_photo_status').eq('driver_id', driverId).maybeSingle();

    const { data: rated } = await supabase
        .from('bookings').select('rating').eq('driver_id', driverId).not('rating', 'is', null);
    const { count } = await supabase
        .from('bookings').select('id', { count: 'exact', head: true }).eq('driver_id', driverId).eq('status', 'COMPLETED');

    const n = (rated || []).length;
    const total = (rated || []).reduce((sum, r) => sum + r.rating, 0);

    return {
        id: d.id,
        full_name: d.full_name,
        toda_body_number: d.toda_body_number,
        vehicle_model: d.vehicle_model,
        vehicle_type: d.vehicle_type || null,
        vehicle_color: d.vehicle_color || null,
        plate_number: d.plate_number,
        is_verified: d.is_verified === true,
        photo_status: d.photo_status,
        photo: d.photo_status === 'APPROVED' ? d.photo : null,
        vehicle_photo: docs && docs.vehicle_photo_status === 'APPROVED' ? docs.vehicle_photo : null,
        avg_rating: n ? parseFloat((total / n).toFixed(2)) : null,
        rating_count: n,
        trips: count || 0
    };
}

const profileFailure = (res, err) =>
    res.status(err && err.schema ? 503 : 500).json({ success: false, message: err && err.schema ? SCHEMA_MESSAGE : 'Server error.' });

app.get('/drivers/:id/profile', requireAuth('passenger'), async (req, res) => {
    try {
        const profile = await driverPublicProfile(req.params.id);
        if (!profile) return res.status(404).json({ success: false, message: 'Driver not found.' });
        res.status(200).json({ success: true, driver: profile });
    } catch (err) {
        profileFailure(res, err);
    }
});

// The driver's own profile, including their photo even while it waits for approval, and the list of requirements
app.get('/driver/me', requireAuth('driver'), async (req, res) => {
    try {
        const profile = await driverPublicProfile(req.auth.sub);
        if (!profile) return res.status(404).json({ success: false, message: 'Driver not found.' });

        const { data: own } = await driversQuery('photo, vehicle_ownership, address, lgu_license_no', (q) => q.eq('id', req.auth.sub).maybeSingle());
        const need = await loadRequirements(req.auth.sub);
        if (need.error) throw Object.assign(new Error(need.error.message), { schema: isMissingSchema(need.error) });

        res.status(200).json({
            success: true,
            driver: {
                ...profile,
                photo: own ? own.photo : null,
                vehicle_ownership: own ? own.vehicle_ownership : null,
                address: own ? own.address : null,
                lgu_license_no: own ? own.lgu_license_no : null,
                lgu_license_name: own ? (own.lgu_license_name || null) : null
            },
            requirements: { complete: need.complete, percent: need.percent, items: need.items, missing: need.missing }
        });
    } catch (err) {
        profileFailure(res, err);
    }
});

// The driver's own vehicle photo and LGU license photo (kept apart from /driver/me because they are large)
app.get('/driver/documents', requireAuth('driver'), async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('driver_documents')
            .select('vehicle_photo, vehicle_photo_status, vehicle_photo_note, license_photo, license_photo_status, license_photo_note')
            .eq('driver_id', req.auth.sub).maybeSingle();
        if (error) throw Object.assign(new Error(error.message), { schema: isMissingSchema(error) });

        res.status(200).json({
            success: true,
            documents: data || {
                vehicle_photo: null, vehicle_photo_status: 'NONE', vehicle_photo_note: null,
                license_photo: null, license_photo_status: 'NONE', license_photo_note: null
            }
        });
    } catch (err) {
        profileFailure(res, err);
    }
});

// Stars and "satisfied" counts of one driver, from every rating the passengers gave
const isSatisfied = (r) => (typeof r.rating_satisfied === 'boolean' ? r.rating_satisfied : r.rating >= 4);

async function ratingSummary(driverId) {
    const { data, error } = await supabase
        .from('bookings').select('rating, rating_satisfied').eq('driver_id', driverId).not('rating', 'is', null);
    if (error) throw Object.assign(new Error(error.message), { schema: isMissingSchema(error) });

    const list = data || [];
    const total = list.reduce((sum, r) => sum + r.rating, 0);
    const satisfied = list.filter(isSatisfied).length;
    return {
        avg_rating: list.length ? parseFloat((total / list.length).toFixed(2)) : null,
        rating_count: list.length,
        satisfied,
        not_satisfied: list.length - satisfied
    };
}

// A light summary for the driver's home screen: what is still missing, and how passengers rated the driver
app.get('/driver/overview', requireAuth('driver'), async (req, res) => {
    try {
        const need = await loadRequirements(req.auth.sub);
        if (need.error) throw Object.assign(new Error(need.error.message), { schema: isMissingSchema(need.error) });
        if (need.notFound) return res.status(404).json({ success: false, message: 'Driver not found.' });

        const suspended = await activeSuspension(req.auth.sub);
        res.status(200).json({
            success: true,
            requirements: { complete: need.complete, percent: need.percent, items: need.items, missing: need.missing },
            ratings: await ratingSummary(req.auth.sub),
            suspension: suspended ? { until: suspended.ends_at, reason: suspended.reason || null } : null,
            // So the app can say how many days a driver is suspended for when a trip is cancelled
            rules: { suspension_days: (await loadSettings()).values.suspension_days }
        });
    } catch (err) {
        profileFailure(res, err);
    }
});

// The ratings the passengers gave this driver. The passenger's name is not part of it.
app.get('/driver/ratings', requireAuth('driver'), async (req, res) => {
    try {
        const summary = await ratingSummary(req.auth.sub);
        const { data, error } = await supabase
            .from('bookings')
            .select('id, rating, rating_comment, rating_satisfied, rated_at, pickup_name, destination_name')
            .eq('driver_id', req.auth.sub).not('rating', 'is', null)
            .order('rated_at', { ascending: false }).limit(50);
        if (error) throw Object.assign(new Error(error.message), { schema: isMissingSchema(error) });

        res.status(200).json({
            success: true,
            summary,
            ratings: (data || []).map((r) => ({
                id: r.id,
                rating: r.rating,
                satisfied: isSatisfied(r),
                comment: r.rating_comment || null,
                rated_at: r.rated_at,
                pickup_name: r.pickup_name,
                destination_name: r.destination_name
            }))
        });
    } catch (err) {
        profileFailure(res, err);
    }
});

// Saves the typed details and any new pictures. A new picture waits for the administrator, and a rejected one is replaced.
async function saveDriverDocuments(driverId, docs) {
    const values = { ...docs, updated_at: new Date().toISOString() };
    const { data: existing, error } = await supabase
        .from('driver_documents').select('driver_id').eq('driver_id', driverId).maybeSingle();
    if (error) return { error };
    if (existing) return supabase.from('driver_documents').update(values).eq('driver_id', driverId);
    return supabase.from('driver_documents').insert([{ driver_id: driverId, ...values }]);
}

app.post('/driver/profile', requireAuth('driver'), rateLimit('driverprofile', 20, 60 * 60 * 1000), async (req, res) => {
    try {
        normalizePictureNames(req.body);
        const { data: me } = await supabase.from('drivers').select('full_name').eq('id', req.auth.sub).maybeSingle();
        const typed = readVehicleDetails(req.body, false, me ? me.full_name : '');
        if (typed.error) return res.status(400).json({ success: false, message: typed.error });
        const update = typed.update;
        const docs = {};

        if (req.body.photo) {
            const problem = jpegProblem(req.body.photo);
            if (problem) return res.status(400).json({ success: false, message: jpegMessage(problem, 'photo') });
            update.photo = String(req.body.photo);
            update.photo_status = 'PENDING';
        }
        if (req.body.vehicle_photo) {
            const problem = jpegProblem(req.body.vehicle_photo);
            if (problem) return res.status(400).json({ success: false, message: jpegMessage(problem, 'vehicle photo') });
            docs.vehicle_photo = String(req.body.vehicle_photo);
            docs.vehicle_photo_status = 'PENDING';
            docs.vehicle_photo_note = null;
        }
        if (req.body.lgu_license_photo) {
            const problem = jpegProblem(req.body.lgu_license_photo);
            if (problem) return res.status(400).json({ success: false, message: jpegMessage(problem, 'license photo') });
            docs.license_photo = String(req.body.lgu_license_photo);
            docs.license_photo_status = 'PENDING';
            docs.license_photo_note = null;
        }

        if (Object.keys(update).length === 0 && Object.keys(docs).length === 0) {
            return res.status(400).json({ success: false, message: 'Nothing to save.' });
        }

        if (Object.keys(update).length > 0) {
            const { error } = await supabase.from('drivers').update(update).eq('id', req.auth.sub);
            if (error) {
                console.error('DRIVER PROFILE SAVE ERROR:', error);
                if (isMissingSchema(error)) return res.status(503).json({ success: false, message: schemaMessageFor(error) });
                return res.status(400).json({ success: false, message: 'Could not save your profile.' });
            }
        }
        if (Object.keys(docs).length > 0) {
            const { error } = await saveDriverDocuments(req.auth.sub, docs);
            if (error) {
                console.error('DRIVER DOCUMENTS SAVE ERROR:', error);
                if (isMissingSchema(error)) return res.status(503).json({ success: false, message: schemaMessageFor(error) });
                return res.status(400).json({ success: false, message: 'Could not save your pictures.' });
            }
        }

        forgetRequirements(req.auth.sub);
        const need = await loadRequirements(req.auth.sub);
        const newPicture = !!(update.photo || docs.vehicle_photo || docs.license_photo);
        const savedPictures = [];
        if (update.photo) savedPictures.push('photo');
        if (docs.vehicle_photo) savedPictures.push('vehicle_photo');
        if (docs.license_photo) savedPictures.push('license_photo');

        res.status(200).json({
            success: true,
            pictures: savedPictures,
            message: (newPicture ? 'Saved. Your new picture is waiting for administrator approval.' : 'Saved.') +
                (need.complete ? ' Your profile is 100% complete. You are fully verified and can accept bookings.'
                    : ' Your profile is ' + need.percent + '% complete.'),
            complete: need.complete === true,
            percent: need.percent,
            missing: need.missing || []
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// A QR code that lasts 5 minutes. A passenger scans it to confirm who the driver really is.
app.get('/driver/qr', requireAuth('driver'), async (req, res) => {
    try {
        const { data: driver } = await supabase.from('drivers').select('is_verified').eq('id', req.auth.sub).maybeSingle();
        if (!driver || !driver.is_verified) {
            return res.status(403).json({ success: false, message: 'Your account is not verified.' });
        }
        const token = signToken({ sub: req.auth.sub, role: 'qr' }, 300);
        res.status(200).json({ success: true, code: 'ISABEL:' + token, expires_in: 300 });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/verify-driver', requireAuth('passenger'), rateLimit('verifyqr', 60, 60 * 60 * 1000), async (req, res) => {
    try {
        const raw = String(req.body.code || '');
        if (!raw.startsWith('ISABEL:')) {
            return res.status(400).json({ success: false, message: 'This is not an Isabel-Xpress driver QR code.' });
        }

        const payload = verifyToken(raw.slice(7));
        if (!payload || payload.role !== 'qr') {
            return res.status(400).json({ success: false, message: 'This QR code is invalid or expired. Ask the driver to refresh it.' });
        }

        const profile = await driverPublicProfile(payload.sub);
        if (!profile) return res.status(404).json({ success: false, message: 'Driver not found.' });

        res.status(200).json({ success: true, driver: profile });
    } catch (err) {
        profileFailure(res, err);
    }
});

// ---- Driver earnings (cash trips, Philippine time) ----

app.get('/my/earnings', requireAuth('driver'), async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('bookings').select('fare, completed_at')
            .eq('driver_id', req.auth.sub).eq('status', 'COMPLETED').limit(5000);
        if (error) return res.status(400).json({ success: false, message: 'Could not load earnings.' });

        const offset = 8 * 60 * 60 * 1000;                        // UTC+8
        const nowPh = new Date(Date.now() + offset);
        const dayStart = Date.UTC(nowPh.getUTCFullYear(), nowPh.getUTCMonth(), nowPh.getUTCDate()) - offset;
        const weekStart = dayStart - ((nowPh.getUTCDay() + 6) % 7) * 24 * 60 * 60 * 1000;   // Monday

        const out = { today_trips: 0, today_total: 0, week_trips: 0, week_total: 0, all_trips: 0, all_total: 0 };
        for (const b of data || []) {
            const fare = Number(b.fare) || 0;
            const t = b.completed_at ? new Date(b.completed_at).getTime() : 0;
            out.all_trips += 1; out.all_total += fare;
            if (t >= weekStart) { out.week_trips += 1; out.week_total += fare; }
            if (t >= dayStart) { out.today_trips += 1; out.today_total += fare; }
        }
        for (const k of ['today_total', 'week_total', 'all_total']) out[k] = parseFloat(out[k].toFixed(2));

        res.status(200).json({ success: true, earnings: out });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Announcements ----

app.get('/announcements/latest', requireAuth(), async (req, res) => {
    try {
        const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();
        const { data } = await supabase
            .from('announcements').select('id, message, created_at')
            .gte('created_at', since).order('created_at', { ascending: false }).limit(1);
        res.status(200).json({ success: true, announcement: data && data.length ? data[0] : null });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Deleting an account: the user asks, the administrator reviews, the user gets a notice
// ---------------------------------------------------------------------------
const isUuid = (s) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(s || ''));
// The id of a passenger or a driver: a UUID, or a whole number (some databases number the accounts 1, 2, 3 ... 23)
const isAccountId = (s) => isUuid(s) || /^[1-9][0-9]{0,17}$/.test(String(s === undefined || s === null ? '' : s));
const REQUEST_FIELDS = 'id, status, reason, admin_note, created_at, decided_at, seen_by_user';

// A passenger with a waiting or running booking, or a driver on a trip, cannot leave in the middle of it
async function hasActiveTrip(role, id) {
    const base = supabase.from('bookings').select('id');
    const { data } = role === 'driver'
        ? await base.eq('driver_id', id).eq('status', 'ACCEPTED').limit(1)
        : await base.eq('passenger_id', id).in('status', ['PENDING', 'ACCEPTED']).limit(1);
    return !!(data && data.length);
}

// Erases the personal details of an account but keeps the row, because trips and reports point to it.
// The name, email, mobile number, photo and plate are removed, the password becomes a random one that
// nobody knows, and the old login tokens stop working. Returns false when the account does not exist.
async function eraseAccount(role, id) {
    const table = tableFor(role);
    const { data: acc, error: findError } = await supabase.from(table).select('id, email').eq('id', id).maybeSingle();
    if (findError) throw new Error(findError.message);
    if (!acc) return false;

    const tag = String(id).replace(/-/g, '').slice(0, 10);
    const placeholderEmail = `deleted-${tag}@${DELETED_EMAIL_DOMAIN}`;
    const update = {
        full_name: role === 'driver' ? 'Deleted driver' : 'Deleted user',
        email: placeholderEmail,
        phone: null,
        password: await hashPassword(crypto.randomBytes(24).toString('hex')),
        email_verified: false
    };
    if (role === 'driver') {
        Object.assign(update, {
            toda_body_number: 'DEL-' + tag.slice(0, 6),
            plate_number: null,
            vehicle_model: null,
            vehicle_ownership: null,
            vehicle_type: null,
            vehicle_color: null,
            address: null,
            lgu_license_no: null,
            photo: null,
            photo_status: 'NONE',
            is_online: false,
            is_verified: false,
            verified_at: null,
            current_latitude: null,
            current_longitude: null,
            location_updated_at: null
        });
    }

    const { error } = await supabase.from(table).update(update).eq('id', id);
    if (error) throw new Error(error.message);

    // Trip records stay (the TODA needs them and reports point to them), but without the person's name
    const scrub = role === 'driver'
        ? await supabase.from('bookings').update({ driver_name: 'Deleted driver', driver_body_number: null }).eq('driver_id', id)
        : await supabase.from('bookings').update({ passenger_name: 'Deleted user', passenger_email: placeholderEmail }).eq('passenger_id', id);
    if (scrub.error) console.error('ERASE BOOKINGS ERROR:', scrub.error.message);

    await supabase.from('support_messages').delete().eq('user_id', id);
    await supabase.from('password_resets').delete().eq('email', acc.email).eq('role', role);
    if (role === 'driver') {
        await supabase.from('driver_documents').delete().eq('driver_id', id);
        await supabase.from('drivers').update({ lgu_license_name: null }).eq('id', id);   // only works after supabase_batch9.sql; the error is ignored
        forgetRequirements(id);
    } else {
        // The ID details and the ID picture are erased too. Suspension records stay (they hold only a fingerprint of the ID),
        // so deleting the account and registering again does not get around a suspension.
        await supabase.from('passenger_profiles').delete().eq('passenger_id', id);
    }

    // Old login tokens and open connections stop working right away
    revokedIds.add(revokedKey(role, id));
    if (role === 'driver') {
        const socketId = driverSockets.get(id);
        driverSockets.delete(id);
        lastLocationWrite.delete(id);
        io.emit('driver_offline', { driverId: id });
        const live = socketId && io.sockets.sockets.get(socketId);
        if (live) live.disconnect(true);
    } else {
        io.in(`passenger:${id}`).disconnectSockets(true);
    }
    return true;
}

// Called once when the server starts, so a restart does not forget who was deleted
async function loadRevokedIds() {
    try {
        const { data, error } = await supabase
            .from('deletion_requests').select('user_id, role').eq('status', 'APPROVED').limit(5000);
        if (error) {
            console.error('LOAD DELETED ACCOUNTS ERROR (did you run supabase_batch5.sql?):', error.message);
            return;
        }
        for (const r of data || []) revokedIds.add(revokedKey(r.role, r.user_id));
        console.log('Deleted accounts loaded:', revokedIds.size);
    } catch (err) {
        console.error('LOAD DELETED ACCOUNTS CRASH:', err.message);
    }
}

// The newest request of the person who is logged in (the app shows its status as a notice)
app.get('/account/delete-request', requireAuth(), async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('deletion_requests').select(REQUEST_FIELDS)
            .eq('user_id', req.auth.sub).order('created_at', { ascending: false }).limit(1);
        if (error) return res.status(400).json({ success: false, message: 'Could not load your request.' });
        res.status(200).json({ success: true, request: data && data.length ? data[0] : null });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/account/delete-request', requireAuth(), rateLimit('delreq', 10, 60 * 60 * 1000), async (req, res) => {
    try {
        const role = req.auth.role;
        const table = tableFor(role);
        const password = String(req.body.password || '');
        const reason = cleanText(req.body.reason, 300);

        if (!password) {
            return res.status(400).json({ success: false, message: 'Enter your password to confirm.' });
        }

        const { data: user } = await supabase.from(table).select('*').eq('id', req.auth.sub).maybeSingle();
        if (!user) return res.status(401).json({ success: false, message: 'Please log in again.' });

        // 403 and not 401, because the app logs the user out when it gets a 401
        if (!(await verifyPassword(table, user, password))) {
            return res.status(403).json({ success: false, message: 'That password is not correct.' });
        }

        if (await hasActiveTrip(role, user.id)) {
            return res.status(409).json({
                success: false,
                message: role === 'driver'
                    ? 'Finish your current trip first, then send the request.'
                    : 'Finish or cancel your current booking first, then send the request.'
            });
        }

        const { data, error } = await supabase.from('deletion_requests').insert([{
            role,
            user_id: user.id,
            user_name: user.full_name,
            user_email: user.email,
            user_phone: user.phone || null,
            reason: reason || null
        }]).select(REQUEST_FIELDS).single();

        if (error) {
            // The database allows only one waiting request for each account
            if (error.code === '23505') {
                return res.status(409).json({ success: false, message: 'You already have a request waiting for review.' });
            }
            console.error('DELETION REQUEST INSERT ERROR:', error);
            return res.status(400).json({ success: false, message: 'Could not send your request. Please try again.' });
        }

        // The email is a notice only; the request is already saved, so the user does not wait for it
        sendNoticeEmail(user.email, 'We received your account deletion request', [
            `Hello ${user.full_name},`,
            'We received your request to delete your Isabel-Xpress account. The administrator will review it, and we will email you the decision.',
            'Until then your account stays active. You can cancel the request from Profile in the app.',
            'If you did not send this request, change your password and tell the administrator through Help & support.'
        ]);

        res.status(200).json({
            success: true,
            message: 'Request sent. The administrator will review it and you will get a notice.',
            request: data
        });
    } catch (err) {
        console.error('DELETION REQUEST ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/account/delete-request/cancel', requireAuth(), async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('deletion_requests')
            .update({ status: 'CANCELLED', decided_at: new Date().toISOString(), seen_by_user: true })
            .eq('user_id', req.auth.sub).eq('status', 'PENDING').select(REQUEST_FIELDS);
        if (error) return res.status(400).json({ success: false, message: 'Could not cancel the request.' });
        if (!data || data.length === 0) {
            return res.status(409).json({ success: false, message: 'There is no waiting request to cancel.' });
        }
        res.status(200).json({ success: true, message: 'Request cancelled. Your account stays active.', request: data[0] });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// The user has read the decision, so the notice is not shown again
app.post('/account/delete-request/ack', requireAuth(), async (req, res) => {
    try {
        await supabase.from('deletion_requests').update({ seen_by_user: true })
            .eq('user_id', req.auth.sub).neq('status', 'PENDING');
        res.status(200).json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Chat with the administrator (support messages). The app reads new replies by asking again every few seconds.
// ---------------------------------------------------------------------------
app.get('/support/messages', requireAuth(), async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('support_messages').select('id, sender, message, created_at')
            .eq('user_id', req.auth.sub).order('created_at', { ascending: false }).limit(100);
        if (error) return res.status(400).json({ success: false, message: 'Could not load the chat.' });

        // The user is looking at the chat, so the administrator's replies count as read
        supabase.from('support_messages').update({ read_by_user: true })
            .eq('user_id', req.auth.sub).eq('sender', 'ADMIN').eq('read_by_user', false)
            .then(({ error: markError }) => { if (markError) console.error('SUPPORT MARK READ ERROR:', markError.message); });

        res.status(200).json({ success: true, messages: (data || []).reverse() });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/support/unread', requireAuth(), async (req, res) => {
    try {
        const { count, error } = await supabase
            .from('support_messages').select('id', { count: 'exact', head: true })
            .eq('user_id', req.auth.sub).eq('sender', 'ADMIN').eq('read_by_user', false);
        if (error) return res.status(400).json({ success: false, message: 'Could not check messages.' });
        res.status(200).json({ success: true, unread: count || 0 });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/support/messages', requireAuth(), rateLimit('support', 40, 60 * 60 * 1000), async (req, res) => {
    try {
        const message = cleanText(req.body.message, 500);
        if (!message) return res.status(400).json({ success: false, message: 'Type a message first.' });

        const { data, error } = await supabase.from('support_messages').insert([{
            role: req.auth.role,
            user_id: req.auth.sub,
            user_name: cleanText(req.auth.name, 100) || null,
            sender: 'USER',
            message,
            read_by_admin: false,
            read_by_user: true
        }]).select('id, sender, message, created_at').single();

        if (error) {
            console.error('SUPPORT INSERT ERROR:', error);
            return res.status(400).json({ success: false, message: 'Could not send your message.' });
        }
        res.status(200).json({ success: true, message: 'Sent', item: data });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Help chatbot. It answers from a fixed list of topics (no outside AI service), so the answers
// always match how the system really works. Fare numbers come from the same constants as computeFare.
// ---------------------------------------------------------------------------
const peso = (n) => '₱' + n.toFixed(2);
// The fare of a trip of this many kilometres, with the fare rules that are in force (the same formula as computeFare)
const sampleFare = (km, discounted, rules) => {
    const base = fareForDistance(km, rules || FARE_DEFAULT_RULES);
    return discounted ? base * (1 - FARE_DISCOUNT) : base;
};
const DISCOUNT_PERCENT = Math.round(FARE_DISCOUNT * 100);

// The numbers that the answers below depend on. An answer can be a text, or a function that builds the text from these.
async function faqFacts() {
    const s = (await loadSettings()).values;
    return { rules: await currentFareRules(), days: s.suspension_days, approval: s.require_id_approval, fuelNote: s.fare_note, discountPercent: DISCOUNT_PERCENT };
}
const answerOf = async (f) => (typeof f.answer === 'function' ? f.answer(await faqFacts()) : f.answer);
const BOTH = ['passenger', 'driver'];

// How a question is matched to a topic (see matchFaq below):
//   keywords  = weak words, 1 point each (2 for a phrase)      strong = clear intent words, 3 points each
//   patterns  = regular expressions for things a word list cannot say, 5 points each
// A word of 3 letters or fewer must match a whole word; a longer word matches the start of a word.
// When two topics tie, the one listed first wins.
const FAQ = [
    {
        id: 'book', roles: ['passenger'], title: 'How do I book a ride?',
        strong: ['book a ride', 'how to book', 'how do i book', 'make a booking'],
        keywords: ['book', 'ride', 'pickup', 'pick up', 'order', 'reserve', 'request a ride', 'how to use', 'sakay', 'magpa'],
        answer: () => `Choose your pickup and your destination, then tap Calculate fare. Check the fare and tap Confirm booking. Then wait for a driver to accept. You can have one active booking at a time, and a booking that nobody accepts is cancelled after ${PENDING_EXPIRY_MINUTES} minutes. Before your first booking you must complete your profile: your home address and a valid ID (Profile, then My details & valid ID).`
    },
    {
        id: 'fare', roles: ['passenger', 'driver'], title: 'How is the fare computed?',
        strong: ['fare', 'how much', 'magkano', 'tagpira', 'pila', 'presyo'],
        keywords: ['price', 'cost', 'rate', 'charge', 'kilometer', 'kilometre', 'km', 'distance', 'expensive'],
        answer: (f) => {
            const r = f.rules;
            const minimum = r.minimum > 0 ? ` No trip costs less than ${peso(r.minimum)}.` : '';
            const fuel = r.fuelPercent !== 0
                ? ` The fares include a fuel adjustment of ${r.fuelPercent > 0 ? '+' : ''}${r.fuelPercent}%${f.fuelNote ? ' (' + f.fuelNote + ')' : ''}.`
                : '';
            return `The fare is ${peso(r.base)} for the first kilometre plus ${peso(r.perKm)} for each extra kilometre.${minimum}${fuel} ` +
                `Some routes have a fixed fare that the administrator set. The distance is measured in a straight line between the pickup and the destination. ` +
                `Example: 3 km costs ${peso(sampleFare(3, false, r))}. The server calculates the fare, so the app cannot change it. ` +
                `When the price of fuel changes, the administrator updates the fares, and every new booking uses the new fare.`;
        }
    },
    {
        id: 'discount', roles: ['passenger'], title: 'Who gets the discount?',
        strong: ['discount', 'student', 'senior', 'pwd', 'diskwento', 'bawas'],
        keywords: ['disabled', 'id'],
        answer: (f) => `Students, senior citizens and PWDs get ${f.discountPercent}% off. Tick the discount box before you tap Calculate fare. Example: 3 km costs ${peso(sampleFare(3, true, f.rules))} with the discount. The app does not check if your ID is a student, senior citizen or PWD ID, so tick the box only if you qualify, and keep that ID with you.`
    },
    {
        id: 'cancel', roles: ['passenger'], title: 'Can I cancel my booking?',
        strong: ['cancel', 'kansela'],
        keywords: ['undo', 'wrong booking', 'mistake', 'stop booking'],
        patterns: [/\b(delete|remove)\b.*\b(booking|ride|trip)\b/],
        answer: (f) => `Yes. While your booking is waiting, or after a driver accepted it, tap Cancel booking. ` +
            (f.days > 0
                ? `Cancelling while the booking is still waiting costs nothing. But once a driver accepted and is on the way, your account cannot book for ${f.days} days, so cancel only if you really have to. `
                : '') +
            `A booking that nobody accepts is cancelled automatically after ${PENDING_EXPIRY_MINUTES} minutes.`
    },
    {
        id: 'profile_id', roles: ['passenger'], title: 'Why must I complete my profile and ID?',
        strong: ['valid id', 'my details', 'complete my profile', 'complete your profile', 'profile before', 'name on id', 'id name', 'id approval', 'verify my id'],
        keywords: ['profile', 'identity', 'address', 'approved', 'approve', 'pending'],
        patterns: [/(complete|finish|fill).*(profile|details)/, /\bname\b.*\bid\b/],
        answer: (f) => `To stop fake bookings, every passenger completes the profile before booking: your home address, the type of your valid ID, the ID number, your name exactly as it is written on the ID (it must be the same as the name of your account) and a photo of the ID. ` +
            (f.approval
                ? 'The administrator checks the ID, and you can book as soon as it is approved. '
                : 'You can book as soon as you save, and the administrator can still reject an ID that does not match. ') +
            `One ID can be used on one account only. Open Profile, then My details & valid ID. Only the administrator can see your ID.`
    },
    {
        id: 'suspended', roles: ['passenger'], title: 'Why can I not book? (suspended)',
        strong: ['suspended', 'suspend', 'cannot book', "can't book", 'cant book', 'not able to book', 'blocked', 'banned'],
        keywords: ['penalty', 'locked'],
        answer: (f) => f.days > 0
            ? `If you cancel a booking after a driver accepted it and was already on the way, your account cannot book for ${f.days} days. You can still log in, see your trip history and chat with the administrator. The date when you can book again is shown when you try to book. If you think it is a mistake, tell the administrator through Help & support.`
            : 'Your account is not suspended automatically. If you cannot book, complete your profile first (home address and valid ID), or tell the administrator through Help & support.'
    },
    {
        id: 'no_driver', roles: ['passenger'], title: 'No driver is accepting my booking',
        strong: ['no driver', 'nobody accepts', 'no one accepts', 'not accepting', 'taking long', 'matagal'],
        keywords: ['nobody', 'no one', 'waiting', 'how long', 'walay', 'wala'],
        answer: `Your booking goes to every verified driver who is online. If nobody accepts it within ${PENDING_EXPIRY_MINUTES} minutes it is cancelled, and you can book again. Try again in a few minutes. If it keeps happening, tell the administrator through Help & support.`
    },
    {
        id: 'verify_driver', roles: ['passenger'], title: 'How do I know my driver is real?',
        strong: ['qr', 'fake', 'legit', 'real driver', 'verify driver', 'scan driver'],
        keywords: ['real', 'trust', 'identity', 'scan', 'plate', 'photo', 'body number'],
        answer: 'After a driver accepts, check the name, photo, TODA body number and plate number shown on your trip. For a stronger check tap Scan driver QR and scan the code on the driver\'s phone (it lasts 5 minutes). Passengers only see photos that the administrator approved. If the details do not match, do not ride, cancel the booking and report the driver.'
    },
    {
        id: 'safety', roles: ['passenger'], title: 'What if I feel unsafe?',
        strong: ['emergency', 'sos', 'unsafe', 'safety', '911', 'police', 'share trip'],
        keywords: ['safe', 'danger', 'scared', 'takot', 'tabang'],
        answer: 'Tap Emergency to call 911 or to text your saved emergency contact your trip details. Tap Share trip (safety) to send your trip details to someone you trust. After the trip you can report the driver.'
    },
    {
        id: 'payment', roles: ['passenger'], title: 'How do I pay?',
        strong: ['payment', 'gcash', 'paymaya', 'cash', 'bayad'],
        keywords: ['pay', 'paying', 'card', 'change'],
        answer: 'Payment is in cash, paid to the driver after the trip. The app does not take online payments.'
    },
    {
        id: 'rate_report', roles: ['passenger'], title: 'How do I rate or report a driver?',
        strong: ['report', 'rating', 'rate my', 'rate the', 'rate a', 'rate driver', 'complain', 'complaint', 'reklamo', 'overcharge'],
        keywords: ['rate', 'review', 'rude', 'star', 'feedback'],
        answer: 'When a trip is completed you can rate the driver from 1 to 5 stars and say if you were satisfied or not. The driver can see the rating you gave. To report a problem tap Report driver (after the trip or in Trip history) and choose a reason: wrong fare, rude or unsafe driving, details that did not match, or other. Only the administrator can see a report. The driver is not told about it, and the administrator reviews every report.'
    },
    {
        id: 'history', roles: ['passenger'], title: 'Where is my trip history?',
        strong: ['history', 'past trips', 'previous trips', 'receipt'],
        keywords: ['past trip', 'previous', 'old booking', 'my trips'],
        answer: 'Tap your round profile button at the top of the map, then tap Trip history. There you can also share a receipt or report a driver.'
    },
    {
        id: 'chat_driver', roles: ['passenger'], title: 'How do I chat with my driver?',
        strong: ['chat with driver', 'chat with my driver', 'message driver', 'message my driver', 'talk to driver', 'talk to my driver', 'text driver', 'contact driver', 'call driver'],
        keywords: ['chat', 'usap'],
        answer: 'When a driver accepts your booking, tap Chat with driver on the trip screen. Trip chat messages are not saved, and the chat ends with the trip. For other questions, use Help & support in Profile to chat with the administrator.'
    },
    {
        id: 'd_register', roles: BOTH, title: 'How do I become a verified driver?',
        strong: ['become a driver', 'become driver', 'register as driver', 'driver registration', 'sign up as driver', 'verified driver', 'get verified', 'body number', 'toda'],
        keywords: ['register', 'sign up', 'apply', 'join', 'verified', 'verification'],
        answer: 'Register as a driver with your name, email, mobile number, password and TODA body number. Then type the 6-digit code sent to your email. The administrator checks your TODA body number and verifies you. You can log in only after that. After you log in, complete your profile (Profile & QR) to start accepting bookings. Your profile shows a percentage, and at 100% you are fully verified.'
    },
    {
        id: 'd_requirements', roles: ['driver'], title: 'What do I need before I can accept bookings?',
        strong: ['requirement', 'requirements', 'complete my profile', 'complete profile', 'profile incomplete', 'incomplete', 'lgu', 'license', 'licence', 'permit', 'cannot accept', 'can\'t accept', 'cant accept', 'owner or renting', 'renting'],
        keywords: ['complete', 'profile', 'missing'],
        patterns: [/(complete|finish|fill).*(profile|requirement)/],
        answer: 'For safety, you must complete your profile before you can accept a booking. Your profile shows a percentage, like a wallet app. Your account starts at 10%, and each of these nine items adds 10%: your photo, a photo of your vehicle, a photo of your LGU license, your LGU license number and the name written on it (it must be the same as the name you registered with), if you own the vehicle or are renting it, the kind of vehicle, its color, your plate number and your home address. At 100% you are fully verified. Until then you can go online and see bookings, but Accept says to complete your profile first, and passengers do not see you on the map. Open Profile & QR and fill in what is missing. The administrator checks your pictures, and a rejected picture must be sent again.'
    },
    {
        id: 'd_online', roles: ['driver'], title: 'How do I get bookings?',
        strong: ['go online', 'online', 'offline', 'not receiving', 'no bookings', 'no booking', 'walang booking', 'accept booking'],
        keywords: ['receive', 'get booking', 'accept', 'request'],
        answer: 'Switch Online on the dashboard and keep the app open, so your location is shared. New bookings appear on your dashboard, and you tap Accept Booking. You can have one trip at a time, so finish the current trip first. Only verified drivers can go online, and to accept a booking your profile must be 100% complete.'
    },
    {
        id: 'd_cancel', roles: ['driver'], title: 'Can I cancel a trip I accepted?',
        strong: ['cancel trip', 'cancel a trip', 'cancel the trip', 'cancel booking', 'suspended', 'suspend'],
        keywords: ['cancel', 'penalty', 'compensation'],
        answer: (f) => f.days > 0
            ? `Only accept a booking when you can really pick the passenger up. If you cancel a trip after accepting it, you cannot accept bookings or go online for ${f.days} days, and the passenger is told. There is no compensation either way, because the app does not handle money. A passenger who cancels after you accepted is also suspended from booking for ${f.days} days.`
            : 'Only accept a booking when you can really pick the passenger up. You can tap Cancel trip on the current trip, and the passenger is told. There is no compensation, because the app does not handle money.'
    },
    {
        id: 'd_complete', roles: ['driver'], title: 'How do I finish a trip?',
        strong: ['complete trip', 'complete the trip', 'finish trip', 'end trip', 'drop off', 'dropoff'],
        keywords: ['complete', 'finish', 'done'],
        answer: 'After you drop the passenger off, tap Complete trip. Collect the fare in cash. The trip is then counted in your earnings.'
    },
    {
        id: 'd_earnings', roles: ['driver'], title: 'Where are my earnings?',
        strong: ['earning', 'earnings', 'income', 'kita'],
        keywords: ['total', 'today', 'this week', 'weekly', 'daily'],
        answer: 'The dashboard shows two tiles, TODAY and THIS WEEK. Each shows your completed trips and the cash fares collected. Days use Philippine time and the week starts on Monday.'
    },
    {
        id: 'd_qr', roles: ['driver'], title: 'How do I show my QR code?',
        strong: ['qr', 'qr code', 'show qr', 'my qr'],
        keywords: ['identity'],
        answer: 'Tap Profile & QR and show the QR code. A passenger scans it with Scan driver QR to confirm who you are. The code lasts 5 minutes and refreshes itself. Only verified drivers get a QR code.'
    },
    {
        id: 'd_photo', roles: ['driver'], title: 'Why is my photo not showing?',
        strong: ['photo', 'picture', 'larawan', 'plate number', 'plate'],
        keywords: ['upload', 'approved', 'rejected'],
        answer: 'A new photo waits for the administrator to approve it, and passengers only see approved photos. If it was rejected, upload a clearer picture in Profile & QR. The same screen has your vehicle photo, your LGU license photo and your plate number.'
    },
    {
        id: 'd_ratings', roles: ['driver'], title: 'Can I see how passengers rated me?',
        strong: ['my rating', 'my ratings', 'rated me', 'passengers rated', 'rating', 'ratings', 'stars', 'satisfied', 'feedback'],
        keywords: ['review', 'star', 'rate'],
        answer: 'Yes. Tap My ratings on the dashboard. You see your average stars, how many passengers were satisfied or not, and each rating with its comment and date. The passenger\'s name is not shown there.'
    },
    {
        id: 'd_report_passenger', roles: ['driver'], title: 'How do I report a passenger?',
        strong: ['report passenger', 'report a passenger', 'report my passenger', 'passenger report', 'rude passenger', 'did not pay', 'refused to pay', 'complain', 'complaint', 'report'],
        keywords: ['violate', 'abuse', 'harass', 'unsafe'],
        answer: 'Tap Report passenger on your current trip, or open Trip history and tap the trip. Choose a reason, such as rude behavior, refusing to pay the fare, harassment, damage to the vehicle or a fake booking. Only the administrator can see a report. The passenger is not told about it, and the administrator reviews every report.'
    },
    {
        id: 'password', roles: BOTH, title: 'I forgot my password',
        strong: ['password', 'forgot', 'forget', 'nakalimutan', 'cannot login', 'can\'t login', 'cant login', 'login problem', 'invalid credentials', 'reset'],
        keywords: ['change password', 'limot', 'log in', 'login'],
        answer: 'On the login screen tap Forgot Password?, enter your email, and type the 6-digit code that we email you (it lasts 10 minutes). Then choose a new password: at least 12 characters with a number, a capital letter and a special character (@#$%^&+=!_).'
    },
    {
        id: 'email_code', roles: BOTH, title: 'I did not get the email code',
        strong: ['email code', 'verification code', 'verify email', 'not received', 'no email', 'resend', 'otp', '6-digit', 'did not get', 'did not receive', 'spam'],
        keywords: ['code', 'verify'],
        answer: 'Check your spam folder, then tap Resend code. The code lasts 10 minutes and you have 5 tries. Make sure you typed your email correctly when you registered. If it still does not arrive, tell the administrator through Help & support. The administrator can verify your email by hand.'
    },
    {
        id: 'delete_account', roles: BOTH, title: 'How do I delete my account?',
        strong: ['delete', 'burahin', 'tanggalin', 'deactivate', 'erase', 'remove my data', 'close account', 'remove account'],
        keywords: [],
        patterns: [/\b(delete|remove|close|erase|deactivate|cancel)\b.*\baccount\b/, /\baccount\b.*\b(delete|remove|close|erase|deactivate|cancel)\b/],
        answer: 'Open Profile and tap Delete my account, enter your password and send the request. The administrator reviews it, and you get a notice in the app and by email. You cannot send it while you have an active booking or trip. If it is approved, your name, email, mobile number and login are erased. Past trip records stay without your name.'
    },
    {
        id: 'privacy', roles: BOTH, title: 'What information do you keep?',
        strong: ['privacy', 'personal data', 'personal information', 'what data', 'my data', 'track', 'tracking'],
        keywords: ['data', 'information', 'store', 'location', 'secure', 'private', 'keep my'],
        answer: 'Passengers: name, email, mobile number, home address, the details and photo of the valid ID (only the administrator can see them) and trip records (pickup, destination, fare, rating). Drivers: also the TODA body number, plate number and face photo, and the live location while Online. Passwords are stored scrambled, so nobody can read them. You can ask for your account to be deleted any time from Profile.'
    },
    {
        id: 'contact', roles: BOTH, title: 'How do I contact the administrator?',
        strong: ['contact', 'admin', 'administrator', 'support', 'customer service', 'human', 'talk to'],
        keywords: ['help', 'person', 'staff', 'message admin', 'phone number'],
        answer: 'Open Profile, tap Help & support, then Chat with the administrator. Type your message and the administrator replies in the same chat. Replies are not instant, so check back later.'
    },
    {
        id: 'about', roles: BOTH, title: 'What is Isabel-Xpress?',
        strong: ['isabel-xpress', 'isabel xpress', 'isabel express'],
        keywords: ['about', 'purpose', 'who made', 'this app'],
        answer: 'Isabel-Xpress is a booking and driver-identification app for e-racals and pedicabs in Isabel, Leyte. Passengers book a ride at a fare set by the system and can check that the driver is a verified TODA member.'
    },
    // The two below are not in the topic list; they only answer a greeting or a thank-you.
    // They come last so a real question always beats them.
    {
        id: 'hello', roles: BOTH, hidden: true, title: 'Hello',
        keywords: ['hello', 'hi', 'hey', 'good morning', 'good afternoon', 'good evening', 'kumusta', 'musta'],
        answer: 'Hello! I am the Isabel-Xpress help bot. Tap a topic below or type your question.'
    },
    {
        id: 'thanks', roles: BOTH, hidden: true, title: 'Thanks',
        keywords: ['thank', 'thanks', 'salamat', 'ok', 'okay'],
        answer: 'You are welcome! Tap a topic or type another question if you need more help.'
    }
];

const topicsFor = (role) => FAQ.filter((f) => !f.hidden && f.roles.includes(role)).map((f) => ({ id: f.id, title: f.title }));

const needle = (k) => ' ' + k + (k.length <= 3 ? ' ' : '');

function scoreFaq(f, q) {
    let score = 0;
    for (const k of f.keywords || []) if (q.includes(needle(k))) score += k.includes(' ') ? 2 : 1;
    for (const k of f.strong || []) if (q.includes(needle(k))) score += 3;
    for (const re of f.patterns || []) if (re.test(q)) score += 5;
    return score;
}

function matchFaq(question, role) {
    const q = ' ' + String(question || '').toLowerCase().replace(/[^a-z0-9'\-%\s]/g, ' ').replace(/\s+/g, ' ').trim() + ' ';
    let best = null;
    let bestScore = 0;
    for (const f of FAQ) {
        if (!f.roles.includes(role)) continue;
        const score = scoreFaq(f, q);
        if (score > bestScore) { best = f; bestScore = score; }
    }
    return best;
}

app.get('/assistant/topics', requireAuth(), (req, res) => {
    res.status(200).json({ success: true, topics: topicsFor(req.auth.role) });
});

app.post('/assistant', requireAuth(), rateLimit('assistant', 120, 60 * 60 * 1000), async (req, res) => {
    const role = req.auth.role;
    const topicId = String(req.body.topic || '');
    const question = cleanText(req.body.question, 200);

    let found = topicId ? FAQ.find((f) => f.id === topicId && f.roles.includes(role)) : null;
    if (!found && question) found = matchFaq(question, role);
    if (!found && !topicId && !question) {
        return res.status(400).json({ success: false, message: 'Type a question or pick a topic.' });
    }

    if (!found) {
        return res.status(200).json({
            success: true,
            topic: null,
            handoff: true,
            answer: 'I do not have an answer for that yet. Pick one of the topics below, or open Help & support and chat with the administrator.',
            suggestions: topicsFor(role).slice(0, 6)
        });
    }

    let answer;
    try {
        answer = await answerOf(found);
    } catch (err) {
        console.error('ASSISTANT ERROR:', err);
        return res.status(500).json({ success: false, message: 'Server error.' });
    }

    res.status(200).json({
        success: true,
        topic: found.id,
        handoff: false,
        answer,
        suggestions: found.hidden ? topicsFor(role).slice(0, 6) : []
    });
});

// ---------------------------------------------------------------------------
// Administrator
// ---------------------------------------------------------------------------
app.get('/admin', (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.sendFile(path.join(__dirname, 'admin.html'));
});

app.get('/admin/api/drivers', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await driversQuery(
            'id, email, phone, address, toda_body_number, vehicle_model, vehicle_type, vehicle_color, vehicle_ownership, lgu_license_no, plate_number, photo_status, email_verified, is_online, is_verified, verified_at, created_at',
            (q) => q.not('email', 'like', '%@' + DELETED_EMAIL_DOMAIN).order('created_at', { ascending: false }));

        if (error) return res.status(400).json({ success: false, message: error.message });

        // Drivers who cannot accept bookings for a few days because they cancelled an accepted trip (empty until supabase_batch9.sql is run)
        const { data: suspRows } = await supabase
            .from('suspensions').select('user_id, ends_at').eq('role', 'driver').is('lifted_at', null).gt('ends_at', new Date().toISOString());
        const suspendedUntil = {};
        for (const r of suspRows || []) if (!suspendedUntil[r.user_id] || r.ends_at > suspendedUntil[r.user_id]) suspendedUntil[r.user_id] = r.ends_at;

        const { data: rated } = await supabase
            .from('bookings').select('driver_id, rating').not('rating', 'is', null);
        // Reports made by a driver are about a passenger, so only the ones made by passengers count against a driver
        const { data: reps } = await supabase
            .from('reports').select('driver_id, reporter_role').eq('status', 'OPEN');
        const { data: docRows } = await supabase
            .from('driver_documents').select('driver_id, ' + DOCUMENT_STATUS_COLUMNS);
        const docMap = Object.fromEntries((docRows || []).map((x) => [x.driver_id, x]));

        const sums = {};
        for (const r of rated || []) {
            const s = sums[r.driver_id] || (sums[r.driver_id] = { total: 0, n: 0 });
            s.total += r.rating;
            s.n += 1;
        }
        const openReports = {};
        for (const r of reps || []) {
            if (r.reporter_role === 'DRIVER') continue;
            openReports[r.driver_id] = (openReports[r.driver_id] || 0) + 1;
        }

        const drivers = (data || []).map((d) => {
            const docs = docMap[d.id];
            const need = driverRequirements(d, docs);
            return {
                ...d,
                suspended_until: suspendedUntil[d.id] || null,
                vehicle_photo_status: docs ? docs.vehicle_photo_status : 'NONE',
                license_photo_status: docs ? docs.license_photo_status : 'NONE',
                requirements_complete: need.complete,
                requirements_percent: need.percent,
                requirements_missing: need.missing,
                avg_rating: sums[d.id] ? parseFloat((sums[d.id].total / sums[d.id].n).toFixed(2)) : null,
                rating_count: sums[d.id] ? sums[d.id].n : 0,
                open_reports: openReports[d.id] || 0
            };
        });

        res.status(200).json({ success: true, drivers });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/admin/api/drivers/:id/verify', requireAdmin, async (req, res) => {
    try {
        const verified = req.body.verified === true;

        const update = verified
            ? { is_verified: true, verified_at: new Date().toISOString() }
            : { is_verified: false, verified_at: null, is_online: false };

        const { data, error } = await supabase
            .from('drivers')
            .update(update)
            .eq('id', req.params.id)
            .select('id, full_name, is_verified');

        if (error) return res.status(400).json({ success: false, message: error.message });
        if (!data || data.length === 0) {
            return res.status(404).json({ success: false, message: 'Driver not found.' });
        }

        logAdmin(verified ? 'DRIVER_VERIFIED' : 'DRIVER_SUSPENDED', data[0].full_name);
        forgetRequirements(req.params.id);

        // A verified driver still cannot take bookings until the profile is complete
        const need = verified ? await loadRequirements(req.params.id) : null;
        res.status(200).json({
            success: true,
            message: verified ? 'Driver verified' : 'Driver suspended',
            driver: data[0],
            missing: need && need.missing ? need.missing : []
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/admin/api/bookings', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('bookings')
            .select('*')
            .order('created_at', { ascending: false })
            .limit(200);

        if (error) return res.status(400).json({ success: false, message: error.message });
        res.status(200).json({ success: true, bookings: data });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/admin/api/reports', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('reports').select('*').order('created_at', { ascending: false }).limit(200);
        if (error) return res.status(400).json({ success: false, message: error.message });

        const driverIds = [...new Set((data || []).map((r) => r.driver_id))];
        const passengerIds = [...new Set((data || []).map((r) => r.passenger_id))];

        const { data: drivers } = driverIds.length
            ? await supabase.from('drivers').select('id, full_name, toda_body_number').in('id', driverIds)
            : { data: [] };
        const { data: passengers } = passengerIds.length
            ? await supabase.from('passengers').select('id, full_name').in('id', passengerIds)
            : { data: [] };

        const dMap = Object.fromEntries((drivers || []).map((d) => [d.id, d]));
        const pMap = Object.fromEntries((passengers || []).map((p) => [p.id, p]));

        // driver_id and passenger_id are the two people of the trip. reporter_role says who made the report.
        const reports = (data || []).map((r) => {
            const driverName = dMap[r.driver_id] ? dMap[r.driver_id].full_name : null;
            const passengerName = pMap[r.passenger_id] ? pMap[r.passenger_id].full_name : null;
            const byDriver = r.reporter_role === 'DRIVER';
            return {
                ...r,
                reporter_role: byDriver ? 'DRIVER' : 'PASSENGER',
                driver_name: driverName,
                driver_body_number: dMap[r.driver_id] ? dMap[r.driver_id].toda_body_number : null,
                passenger_name: passengerName,
                reporter_name: byDriver ? driverName : passengerName,
                reported_name: byDriver ? passengerName : driverName,
                reported_role: byDriver ? 'PASSENGER' : 'DRIVER'
            };
        });

        res.status(200).json({ success: true, reports });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/admin/api/reports/:id/resolve', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('reports')
            .update({ status: 'RESOLVED', resolved_at: new Date().toISOString() })
            .eq('id', req.params.id)
            .select('id');

        if (error) return res.status(400).json({ success: false, message: error.message });
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'Report not found.' });
        logAdmin('REPORT_RESOLVED', req.params.id);
        res.status(200).json({ success: true, message: 'Report marked as resolved' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Admin: edit / delete drivers and passengers ----

const cleanText = (v, max) => String(v === undefined || v === null ? '' : v).trim().slice(0, max);

app.patch('/admin/api/drivers/:id', requireAdmin, async (req, res) => {
    try {
        const update = {};

        if (req.body.full_name !== undefined) {
            const v = cleanText(req.body.full_name, 100);
            if (!v) return res.status(400).json({ success: false, message: 'Name cannot be empty.' });
            update.full_name = v;
        }
        if (req.body.email !== undefined) {
            const v = normalizeEmail(req.body.email);
            if (!isEmail(v)) return res.status(400).json({ success: false, message: 'Enter a valid email address.' });
            update.email = v;
        }
        if (req.body.phone !== undefined) {
            const raw = String(req.body.phone || '').trim();
            if (raw === '') {
                update.phone = null;
            } else {
                const v = normalizePhone(raw);
                if (!v) return res.status(400).json({ success: false, message: PHONE_MESSAGE });
                update.phone = v;
            }
        }
        if (req.body.toda_body_number !== undefined) {
            const v = cleanText(req.body.toda_body_number, 20);
            if (!v) return res.status(400).json({ success: false, message: 'Body number cannot be empty.' });
            update.toda_body_number = v;
        }
        if (req.body.vehicle_model !== undefined) {
            update.vehicle_model = cleanText(req.body.vehicle_model, 60) || null;
        }
        if (Object.keys(update).length === 0) {
            return res.status(400).json({ success: false, message: 'Nothing to update.' });
        }

        const { data, error } = await supabase
            .from('drivers').update(update).eq('id', req.params.id)
            .select('id, full_name, email, phone, toda_body_number, vehicle_model');

        if (error) return res.status(400).json({ success: false, message: 'Could not save. That email may already be used.' });
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'Driver not found.' });
        logAdmin('DRIVER_EDITED', data[0].full_name + ' (' + Object.keys(update).join(', ') + ')');
        res.status(200).json({ success: true, message: 'Driver updated', driver: data[0] });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.delete('/admin/api/drivers/:id', requireAdmin, async (req, res) => {
    try {
        const { data: active } = await supabase
            .from('bookings').select('id').eq('driver_id', req.params.id).eq('status', 'ACCEPTED').limit(1);
        if (active && active.length > 0) {
            return res.status(409).json({ success: false, message: 'This driver is on a trip. Cancel that booking first.' });
        }

        const { data, error } = await supabase.from('drivers').delete().eq('id', req.params.id).select('id');

        if (error) {
            return res.status(409).json({ success: false, message: 'This driver has trip or report records and cannot be deleted. Use Suspend instead.' });
        }
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'Driver not found.' });

        await supabase.from('driver_documents').delete().eq('driver_id', req.params.id);
        forgetRequirements(req.params.id);
        driverSockets.delete(req.params.id);
        revokedIds.add(revokedKey('driver', req.params.id));
        io.emit('driver_offline', { driverId: req.params.id });
        logAdmin('DRIVER_DELETED', req.params.id);
        res.status(200).json({ success: true, message: 'Driver deleted' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/admin/api/passengers', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('passengers').select('id, full_name, email, phone, email_verified, created_at')
            .not('email', 'like', '%@' + DELETED_EMAIL_DOMAIN)
            .order('created_at', { ascending: false });
        if (error) return res.status(400).json({ success: false, message: error.message });

        const { data: reps } = await supabase
            .from('reports').select('passenger_id').eq('reporter_role', 'DRIVER').eq('status', 'OPEN');
        const openReports = {};
        for (const r of reps || []) openReports[r.passenger_id] = (openReports[r.passenger_id] || 0) + 1;

        // The valid ID check and the suspensions (supabase_batch9.sql). Without it these columns stay empty and ready is false.
        const { data: profs, error: profError } = await supabase.from('passenger_profiles').select('passenger_id, id_status, id_type');
        const { data: suspRows, error: suspError } = await supabase
            .from('suspensions').select('user_id, ends_at').eq('role', 'passenger').is('lifted_at', null).gt('ends_at', new Date().toISOString());
        const profMap = Object.fromEntries((profs || []).map((x) => [x.passenger_id, x]));
        const suspendedUntil = {};
        for (const r of suspRows || []) if (!suspendedUntil[r.user_id] || r.ends_at > suspendedUntil[r.user_id]) suspendedUntil[r.user_id] = r.ends_at;

        res.status(200).json({
            success: true,
            ready: !profError && !suspError,
            passengers: (data || []).map((p) => ({
                ...p,
                open_reports: openReports[p.id] || 0,
                id_status: profError ? null : (profMap[p.id] ? profMap[p.id].id_status : 'NONE'),
                id_type: profMap[p.id] ? profMap[p.id].id_type : null,
                suspended_until: suspendedUntil[p.id] || null
            }))
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.patch('/admin/api/passengers/:id', requireAdmin, async (req, res) => {
    try {
        const update = {};

        if (req.body.full_name !== undefined) {
            const v = cleanText(req.body.full_name, 100);
            if (!v) return res.status(400).json({ success: false, message: 'Name cannot be empty.' });
            update.full_name = v;
        }
        if (req.body.email !== undefined) {
            const v = normalizeEmail(req.body.email);
            if (!isEmail(v)) return res.status(400).json({ success: false, message: 'Enter a valid email address.' });
            update.email = v;
        }
        if (req.body.phone !== undefined) {
            const raw = String(req.body.phone || '').trim();
            if (raw === '') {
                update.phone = null;
            } else {
                const v = normalizePhone(raw);
                if (!v) return res.status(400).json({ success: false, message: PHONE_MESSAGE });
                update.phone = v;
            }
        }
        if (Object.keys(update).length === 0) {
            return res.status(400).json({ success: false, message: 'Nothing to update.' });
        }

        const { data, error } = await supabase
            .from('passengers').update(update).eq('id', req.params.id).select('id, full_name, email, phone');

        if (error) return res.status(400).json({ success: false, message: 'Could not save. That email may already be used.' });
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'Passenger not found.' });
        logAdmin('PASSENGER_EDITED', data[0].full_name + ' (' + Object.keys(update).join(', ') + ')');
        res.status(200).json({ success: true, message: 'Passenger updated', passenger: data[0] });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.delete('/admin/api/passengers/:id', requireAdmin, async (req, res) => {
    try {
        const { data: active } = await supabase
            .from('bookings').select('id').eq('passenger_id', req.params.id).in('status', ['PENDING', 'ACCEPTED']).limit(1);
        if (active && active.length > 0) {
            return res.status(409).json({ success: false, message: 'This passenger has an active booking. Cancel it first.' });
        }

        const { data, error } = await supabase.from('passengers').delete().eq('id', req.params.id).select('id');

        if (error) {
            return res.status(409).json({ success: false, message: 'This passenger has trip or report records and cannot be deleted.' });
        }
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'Passenger not found.' });
        await supabase.from('passenger_profiles').delete().eq('passenger_id', req.params.id);
        revokedIds.add(revokedKey('passenger', req.params.id));
        logAdmin('PASSENGER_DELETED', req.params.id);
        res.status(200).json({ success: true, message: 'Passenger deleted' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Administrator: fare matrix and settings, passenger ID review, suspensions, manual email verification
// ---------------------------------------------------------------------------
const schemaFailure = (res, error, fallback) => {
    const schema = isMissingSchema(error);
    return res.status(schema ? 503 : 400).json({ success: false, message: schema ? SCHEMA_MESSAGE_9 : fallback });
};

// All the settings the administrator can change, and the built-in values they fall back to
app.get('/admin/api/settings', requireAdmin, async (req, res) => {
    try {
        const s = await loadSettings(true);
        res.status(200).json({
            success: true,
            ready: s.ready,
            message: s.ready ? null : SCHEMA_MESSAGE_9,
            settings: s.values,
            defaults: settingDefaults(),
            discount_percent: Math.round(FARE_DISCOUNT * 100)
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.put('/admin/api/settings', requireAdmin, async (req, res) => {
    try {
        const result = await saveSettings(req.body);
        if (result.error) return res.status(result.schema ? 503 : 400).json({ success: false, message: result.error });
        if (result.changed.length > 0) {
            logAdmin('SETTINGS_CHANGED', result.changed.map((k) => k + ' ' + result.before[k] + ' -> ' + result.after[k]).join(', '));
        }
        res.status(200).json({ success: true, message: result.changed.length ? 'Saved' : 'Nothing changed', settings: result.after, changed: result.changed });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// The fare matrix: every fixed route fare, with what the passenger pays now (the fixed fare plus the fuel adjustment)
app.get('/admin/api/fare-routes', requireAdmin, async (req, res) => {
    try {
        const routes = await loadRoutes(true);
        const rules = await currentFareRules();
        res.status(200).json({
            success: true,
            ready: routes.ready,
            message: routes.ready ? null : SCHEMA_MESSAGE_9,
            fuel_percent: rules.fuelPercent,
            routes: routes.rows.map((r) => ({
                id: r.id,
                origin_name: r.origin_name,
                destination_name: r.destination_name,
                fare: r.fare,
                two_way: r.two_way,
                pays: parseFloat(fareForRoute(r.fare, rules).toFixed(2)),
                updated_at: r.updated_at
            }))
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// Adds a fixed fare for a route, or changes it when the route is already listed
app.post('/admin/api/fare-routes', requireAdmin, async (req, res) => {
    try {
        const origin = cleanText(req.body.origin_name, 100);
        const destination = cleanText(req.body.destination_name, 100);
        const fare = Number(req.body.fare);
        const twoWay = req.body.two_way !== false;

        if (!origin || !destination) return res.status(400).json({ success: false, message: 'Choose the pickup and the destination.' });
        if (normName(origin) === normName(destination)) {
            return res.status(400).json({ success: false, message: 'The pickup and the destination must be different places.' });
        }
        if (typeof req.body.fare === 'boolean' || req.body.fare === '' || !Number.isFinite(fare) || fare <= 0 || fare > 2000) {
            return res.status(400).json({ success: false, message: 'The fare must be more than ₱0 and at most ₱2,000.' });
        }

        const { data: places, error: placeError } = await supabase.from('landmarks').select('name').in('name', [origin, destination]);
        if (placeError) return res.status(400).json({ success: false, message: 'Could not check the places.' });
        const known = (places || []).map((p) => normName(p.name));
        if (!known.includes(normName(origin)) || !known.includes(normName(destination))) {
            return res.status(400).json({ success: false, message: 'Choose the pickup and the destination from the list of landmarks.' });
        }

        const current = await loadRoutes(true);
        if (!current.ready && current.missing) return res.status(503).json({ success: false, message: SCHEMA_MESSAGE_9 });
        const existing = current.rows.find((r) => normName(r.origin_name) === normName(origin) && normName(r.destination_name) === normName(destination));

        const values = { fare: Math.round(fare * 100) / 100, two_way: twoWay, updated_at: new Date().toISOString() };
        const saved = existing
            ? await supabase.from('fare_routes').update(values).eq('id', existing.id).select().single()
            : await supabase.from('fare_routes').insert([{ origin_name: origin, destination_name: destination, ...values }]).select().single();
        if (saved.error) {
            console.error('FARE ROUTE SAVE ERROR:', saved.error.message);
            if (saved.error.code === '23505') return res.status(409).json({ success: false, message: 'That route is already in the list.' });
            return schemaFailure(res, saved.error, 'Could not save the route.');
        }

        routesCache = null;
        logAdmin(existing ? 'FARE_ROUTE_CHANGED' : 'FARE_ROUTE_ADDED',
            origin + ' -> ' + destination + ': ' + values.fare + (twoWay ? ' (both ways)' : ' (one way)') + (existing ? ' was ' + existing.fare : ''));
        res.status(200).json({ success: true, message: existing ? 'Route fare changed' : 'Route fare added', route: saved.data });
    } catch (err) {
        console.error('FARE ROUTE ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.delete('/admin/api/fare-routes/:id', requireAdmin, async (req, res) => {
    try {
        if (!isUuid(req.params.id)) return res.status(404).json({ success: false, message: 'Route not found.' });
        const { data, error } = await supabase.from('fare_routes').delete().eq('id', req.params.id).select('origin_name, destination_name, fare');
        if (error) return schemaFailure(res, error, 'Could not remove the route.');
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'Route not found.' });
        routesCache = null;
        logAdmin('FARE_ROUTE_REMOVED', data[0].origin_name + ' -> ' + data[0].destination_name + ' (was ' + data[0].fare + ')');
        res.status(200).json({ success: true, message: 'Route removed. That route is now priced by distance.' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// "What would a passenger pay between these two places?" (with the fuel adjustment, and with the discount)
app.get('/admin/api/fare-preview', requireAdmin, async (req, res) => {
    try {
        const origin = cleanText(req.query.origin, 100);
        const destination = cleanText(req.query.destination, 100);
        if (!origin || !destination || normName(origin) === normName(destination)) {
            return res.status(400).json({ success: false, message: 'Choose two different places.' });
        }
        const { data: places, error } = await supabase.from('landmarks').select('*').in('name', [origin, destination]);
        if (error) return res.status(400).json({ success: false, message: 'Could not load the places.' });
        const from = (places || []).find((p) => normName(p.name) === normName(origin));
        const to = (places || []).find((p) => normName(p.name) === normName(destination));
        if (!from || !to) return res.status(400).json({ success: false, message: 'Choose the places from the list of landmarks.' });

        const rules = await currentFareRules();
        const byDistance = computeFare(from, to, false, { ...rules, routeFare: null });
        const actual = await quoteFare(from, to, false);
        const discounted = await quoteFare(from, to, true);
        const fixed = (await loadRoutes()).map.get(routeKey(from.name, to.name));
        res.status(200).json({
            success: true,
            distance_km: actual.distanceKm,
            by_distance: byDistance.totalFare,
            fixed_fare: typeof fixed === 'number' ? fixed : null,
            fare: actual.totalFare,
            discounted_fare: discounted.totalFare,
            source: actual.fareSource,
            fuel_percent: rules.fuelPercent
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// A passenger's details and valid ID (with the picture), for the administrator to check
app.get('/admin/api/passengers/:id/profile', requireAdmin, async (req, res) => {
    try {
        const { data: acc } = await supabase
            .from('passengers').select('id, full_name, email, phone').eq('id', req.params.id).maybeSingle();
        if (!acc) return res.status(404).json({ success: false, message: 'Passenger not found.' });

        const { data: p, error } = await supabase
            .from('passenger_profiles')
            .select('address, id_type, id_number, id_name, id_photo, id_status, id_note, submitted_at, reviewed_at')
            .eq('passenger_id', req.params.id).maybeSingle();
        if (error) return schemaFailure(res, error, 'Could not load the details.');

        res.status(200).json({
            success: true,
            passenger: acc,
            profile: p || null,
            name_matches: !!(p && p.id_name && namesMatch(p.id_name, acc.full_name)),
            approval_required: (await loadSettings()).values.require_id_approval
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// Approve or reject the valid ID. A rejected ID counts as missing again, so the passenger cannot book until a new one is sent.
app.post('/admin/api/passengers/:id/id-review', requireAdmin, async (req, res) => {
    try {
        const approve = req.body.approve === true;
        const note = approve ? null : (cleanText(req.body.note, 120) || null);

        const { data: acc } = await supabase.from('passengers').select('id, full_name').eq('id', req.params.id).maybeSingle();
        if (!acc) return res.status(404).json({ success: false, message: 'Passenger not found.' });

        const prof = await loadPassengerProfile(req.params.id);
        if (prof.error) return schemaFailure(res, prof.error, 'Could not save the review.');
        if (!prof.row || !prof.hasPhoto) return res.status(404).json({ success: false, message: 'This passenger has not sent an ID picture yet.' });
        if (approve && !(prof.row.id_type && prof.row.id_number && prof.row.id_name)) {
            return res.status(409).json({ success: false, message: 'The passenger has not typed all the ID details yet.' });
        }

        const { error } = await supabase.from('passenger_profiles').update({
            id_status: approve ? 'APPROVED' : 'REJECTED',
            id_note: note,
            reviewed_at: new Date().toISOString(),
            updated_at: new Date().toISOString()
        }).eq('passenger_id', req.params.id);
        if (error) return schemaFailure(res, error, 'Could not save the review.');

        logAdmin(approve ? 'PASSENGER_ID_APPROVED' : 'PASSENGER_ID_REJECTED', acc.full_name);
        io.to(`passenger:${req.params.id}`).emit('profile_reviewed', { approved: approve, note });
        res.status(200).json({ success: true, message: approve ? 'ID approved' : 'ID rejected' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// Suspensions: the list, lifting one early, and suspending someone by hand
app.get('/admin/api/suspensions', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase.from('suspensions').select('*').order('created_at', { ascending: false }).limit(200);
        if (error) {
            if (isMissingSchema(error)) return res.status(200).json({ success: true, ready: false, message: SCHEMA_MESSAGE_9, suspensions: [] });
            return res.status(400).json({ success: false, message: 'Could not load the suspensions.' });
        }

        const rows = data || [];
        const idsOf = (role) => [...new Set(rows.filter((r) => r.role === role).map((r) => r.user_id))];
        const names = {};
        for (const [role, table] of [['passenger', 'passengers'], ['driver', 'drivers']]) {
            const ids = idsOf(role);
            if (ids.length === 0) continue;
            const { data: people } = await supabase.from(table).select('id, full_name, email').in('id', ids);
            for (const person of people || []) names[person.id] = person;
        }

        const now = Date.now();
        res.status(200).json({
            success: true,
            ready: true,
            suspensions: rows.map((r) => ({
                id: r.id,
                role: r.role,
                user_id: r.user_id,
                user_name: names[r.user_id] ? names[r.user_id].full_name : 'Unknown',
                user_email: names[r.user_id] ? names[r.user_id].email : null,
                booking_id: r.booking_id,
                reason: r.reason,
                starts_at: r.starts_at,
                ends_at: r.ends_at,
                lifted_at: r.lifted_at,
                status: r.lifted_at ? 'LIFTED' : new Date(r.ends_at).getTime() > now ? 'ACTIVE' : 'ENDED'
            }))
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/admin/api/suspensions/:id/lift', requireAdmin, async (req, res) => {
    try {
        if (!isUuid(req.params.id)) return res.status(404).json({ success: false, message: 'Suspension not found.' });
        const { data, error } = await supabase
            .from('suspensions').update({ lifted_at: new Date().toISOString(), lifted_by: 'admin' })
            .eq('id', req.params.id).is('lifted_at', null).select('user_id, role');
        if (error) return schemaFailure(res, error, 'Could not lift the suspension.');
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'This suspension is not active.' });
        logAdmin('SUSPENSION_LIFTED', data[0].role + ' ' + data[0].user_id);
        res.status(200).json({ success: true, message: 'Suspension lifted. The account can be used again.' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/admin/api/suspensions', requireAdmin, async (req, res) => {
    try {
        const role = req.body.role === 'driver' ? 'driver' : req.body.role === 'passenger' ? 'passenger' : '';
        const days = Number(req.body.days);
        const reason = cleanText(req.body.reason, 120);
        if (!role || !isAccountId(req.body.user_id)) return res.status(400).json({ success: false, message: 'Choose the account to suspend.' });
        if (typeof req.body.days === 'boolean' || !Number.isInteger(days) || days < 1 || days > 365) {
            return res.status(400).json({ success: false, message: 'Days must be a whole number from 1 to 365.' });
        }
        const { data: acc } = await supabase.from(tableFor(role)).select('id, full_name').eq('id', req.body.user_id).maybeSingle();
        if (!acc) return res.status(404).json({ success: false, message: 'Account not found.' });

        let idKey = null;
        if (role === 'passenger') {
            const { data: p } = await supabase.from('passenger_profiles').select('id_key').eq('passenger_id', acc.id).maybeSingle();
            idKey = p ? p.id_key : null;
        }
        const row = await addSuspension({
            userId: acc.id, role, idKey, days,
            reason: reason ? 'The administrator suspended this account: ' + reason : 'The administrator suspended this account.'
        });
        if (!row) return res.status(503).json({ success: false, message: SCHEMA_MESSAGE_9 });

        if (role === 'driver') {
            await supabase.from('drivers').update({ is_online: false }).eq('id', acc.id);
            io.emit('driver_offline', { driverId: acc.id });
        }
        logAdmin('SUSPENDED_BY_ADMIN', acc.full_name + ' for ' + days + ' days' + (reason ? ': ' + reason : ''));
        res.status(200).json({ success: true, message: acc.full_name + ' is suspended until ' + phTime(row.ends_at) + '.', suspension: row });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// When the code email does not arrive (for example the email service has not activated the account yet), the administrator
// can mark an email as verified by hand. The person can then log in with the password.
const verifyEmailByAdmin = (table, label) => async (req, res) => {
    try {
        const { data, error } = await supabase.from(table).update({ email_verified: true }).eq('id', req.params.id).select('id, full_name');
        if (error) return res.status(400).json({ success: false, message: 'Could not save.' });
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'Account not found.' });
        logAdmin(label + '_EMAIL_VERIFIED', data[0].full_name);
        res.status(200).json({ success: true, message: 'Email marked as verified' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
};
app.post('/admin/api/passengers/:id/verify-email', requireAdmin, verifyEmailByAdmin('passengers', 'PASSENGER'));
app.post('/admin/api/drivers/:id/verify-email', requireAdmin, verifyEmailByAdmin('drivers', 'DRIVER'));

// Cancel a booking that is stuck (for example a driver's phone died mid-trip)
app.post('/admin/api/bookings/:id/cancel', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await markCancelled((patch) => supabase
            .from('bookings')
            .update(patch)
            .eq('id', req.params.id)
            .in('status', ['PENDING', 'ACCEPTED'])
            .select(), 'ADMIN');

        if (error) return res.status(400).json({ success: false, message: 'Could not cancel the booking.' });
        if (!data || data.length === 0) {
            return res.status(409).json({ success: false, message: 'Only waiting or in-progress bookings can be cancelled.' });
        }

        const b = data[0];
        io.to(`booking:${b.id}`).emit('booking_cancelled', { id: b.id, by: 'ADMIN' });
        io.to(`passenger:${b.passenger_id}`).emit('booking_cancelled', { id: b.id, by: 'ADMIN' });
        io.to('drivers').emit('booking_taken', { id: b.id });
        logAdmin('BOOKING_CANCELLED', (b.passenger_name || '') + ': ' + (b.pickup_name || '') + ' to ' + (b.destination_name || ''));
        res.status(200).json({ success: true, message: 'Booking cancelled' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.delete('/admin/api/reports/:id', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase.from('reports').delete().eq('id', req.params.id).select('id');
        if (error) return res.status(400).json({ success: false, message: 'Could not delete the report.' });
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'Report not found.' });
        logAdmin('REPORT_DELETED', req.params.id);
        res.status(200).json({ success: true, message: 'Report deleted' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Admin: driver photo review ----

app.get('/admin/api/drivers/:id/photo', requireAdmin, async (req, res) => {
    try {
        const { data } = await supabase
            .from('drivers').select('full_name, plate_number, photo, photo_status').eq('id', req.params.id).maybeSingle();
        if (!data) return res.status(404).json({ success: false, message: 'Driver not found.' });
        res.status(200).json({ success: true, driver: data });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// All three pictures of a driver and the details that go with them
app.get('/admin/api/drivers/:id/documents', requireAdmin, async (req, res) => {
    try {
        const { data: d, error } = await driversQuery(
            'id, phone, address, toda_body_number, plate_number, vehicle_type, vehicle_color, vehicle_ownership, lgu_license_no, photo, photo_status',
            (q) => q.eq('id', req.params.id).maybeSingle());
        if (error) return res.status(400).json({ success: false, message: 'Could not load the documents.' });
        if (!d) return res.status(404).json({ success: false, message: 'Driver not found.' });

        const { data: docs } = await supabase
            .from('driver_documents')
            .select('vehicle_photo, vehicle_photo_status, vehicle_photo_note, license_photo, license_photo_status, license_photo_note')
            .eq('driver_id', req.params.id).maybeSingle();

        res.status(200).json({
            success: true,
            driver: {
                ...d,
                lgu_license_name: d.lgu_license_name || null,
                license_name_matches: !!(d.lgu_license_name && namesMatch(d.lgu_license_name, d.full_name)),
                vehicle_photo: docs ? docs.vehicle_photo : null,
                vehicle_photo_status: docs ? docs.vehicle_photo_status : 'NONE',
                vehicle_photo_note: docs ? docs.vehicle_photo_note : null,
                license_photo: docs ? docs.license_photo : null,
                license_photo_status: docs ? docs.license_photo_status : 'NONE',
                license_photo_note: docs ? docs.license_photo_note : null
            }
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// Approve or reject one picture: which is 'photo' (the driver), 'vehicle' or 'license'.
// A rejected picture counts as missing again, so the driver cannot accept bookings until a new one is sent.
app.post('/admin/api/drivers/:id/document-review', requireAdmin, async (req, res) => {
    try {
        const which = String(req.body.which || '');
        const approve = req.body.approve === true;
        const note = approve ? null : (cleanText(req.body.note, 120) || null);
        if (!['photo', 'vehicle', 'license'].includes(which)) {
            return res.status(400).json({ success: false, message: 'Choose which picture to review.' });
        }

        let name = null;
        if (which === 'photo') {
            const { data, error } = await supabase
                .from('drivers').update({ photo_status: approve ? 'APPROVED' : 'REJECTED' })
                .eq('id', req.params.id).not('photo', 'is', null).select('full_name');
            if (error) return res.status(400).json({ success: false, message: 'Could not save the review.' });
            if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'This driver has no photo.' });
            name = data[0].full_name;
        } else {
            const column = which === 'vehicle' ? 'vehicle_photo' : 'license_photo';
            const { data, error } = await supabase
                .from('driver_documents')
                .update({ [column + '_status']: approve ? 'APPROVED' : 'REJECTED', [column + '_note']: note, updated_at: new Date().toISOString() })
                .eq('driver_id', req.params.id).not(column, 'is', null).select('driver_id');
            if (error) return res.status(400).json({ success: false, message: 'Could not save the review.' });
            if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'This driver has not sent that picture.' });
            const { data: d } = await supabase.from('drivers').select('full_name').eq('id', req.params.id).maybeSingle();
            name = d ? d.full_name : req.params.id;
        }

        forgetRequirements(req.params.id);
        const label = { photo: 'PHOTO', vehicle: 'VEHICLE_PHOTO', license: 'LICENSE_PHOTO' }[which];
        logAdmin(label + (approve ? '_APPROVED' : '_REJECTED'), name);
        res.status(200).json({ success: true, message: approve ? 'Approved' : 'Rejected' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/admin/api/drivers/:id/photo-review', requireAdmin, async (req, res) => {
    try {
        const approve = req.body.approve === true;
        const { data, error } = await supabase
            .from('drivers').update({ photo_status: approve ? 'APPROVED' : 'REJECTED' })
            .eq('id', req.params.id).not('photo', 'is', null).select('full_name');
        if (error) return res.status(400).json({ success: false, message: 'Could not save the review.' });
        if (!data || data.length === 0) return res.status(404).json({ success: false, message: 'This driver has no photo.' });
        forgetRequirements(req.params.id);
        logAdmin(approve ? 'PHOTO_APPROVED' : 'PHOTO_REJECTED', data[0].full_name);
        res.status(200).json({ success: true, message: approve ? 'Photo approved' : 'Photo rejected' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Admin: announcements to drivers ----

app.get('/admin/api/announcements', requireAdmin, async (req, res) => {
    try {
        const { data } = await supabase
            .from('announcements').select('*').order('created_at', { ascending: false }).limit(30);
        res.status(200).json({ success: true, announcements: data || [] });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/admin/api/announcements', requireAdmin, async (req, res) => {
    try {
        const message = cleanText(req.body.message, 200);
        if (!message) return res.status(400).json({ success: false, message: 'Type a message first.' });

        const { error } = await supabase.from('announcements').insert([{ message }]);
        if (error) return res.status(400).json({ success: false, message: 'Could not save the announcement.' });

        io.to('drivers').emit('announcement', { message });
        logAdmin('ANNOUNCEMENT', message);
        res.status(200).json({ success: true, message: 'Sent to all online drivers' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.delete('/admin/api/announcements/:id', requireAdmin, async (req, res) => {
    try {
        const { error } = await supabase.from('announcements').delete().eq('id', req.params.id);
        if (error) return res.status(400).json({ success: false, message: 'Could not delete.' });
        res.status(200).json({ success: true, message: 'Announcement deleted' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Admin: account deletion requests and support chat ----

app.get('/admin/api/deletion-requests', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('deletion_requests').select('*').order('created_at', { ascending: false }).limit(200);
        if (error) return res.status(400).json({ success: false, message: 'Could not load the requests. Did you run supabase_batch5.sql?' });

        // Facts that help the administrator decide, for the requests that are still waiting
        const waiting = (data || []).filter((r) => r.status === 'PENDING');
        const passengerIds = waiting.filter((r) => r.role === 'passenger').map((r) => r.user_id);
        const driverIds = waiting.filter((r) => r.role === 'driver').map((r) => r.user_id);
        const facts = {};
        const fact = (id) => facts[id] || (facts[id] = { trips: 0, active: false, open_reports: 0 });

        if (passengerIds.length) {
            const { data: rows } = await supabase
                .from('bookings').select('passenger_id, status').in('passenger_id', passengerIds).limit(5000);
            for (const b of rows || []) {
                const f = fact(b.passenger_id);
                if (b.status === 'COMPLETED') f.trips += 1;
                if (b.status === 'PENDING' || b.status === 'ACCEPTED') f.active = true;
            }
        }
        if (driverIds.length) {
            const { data: rows } = await supabase
                .from('bookings').select('driver_id, status').in('driver_id', driverIds).limit(5000);
            for (const b of rows || []) {
                const f = fact(b.driver_id);
                if (b.status === 'COMPLETED') f.trips += 1;
                if (b.status === 'ACCEPTED') f.active = true;
            }
            const { data: reps } = await supabase
                .from('reports').select('driver_id').in('driver_id', driverIds).eq('status', 'OPEN');
            for (const r of reps || []) fact(r.driver_id).open_reports += 1;
        }

        const requests = (data || []).map((r) => {
            const f = facts[r.user_id];
            return { ...r, trips: f ? f.trips : 0, has_active_trip: f ? f.active : false, open_reports: f ? f.open_reports : 0 };
        });
        res.status(200).json({ success: true, requests });
    } catch (err) {
        console.error('DELETION LIST ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/admin/api/deletion-requests/:id/decide', requireAdmin, async (req, res) => {
    try {
        if (!isUuid(req.params.id)) return res.status(404).json({ success: false, message: 'Request not found.' });

        const approve = req.body.approve === true;
        const note = cleanText(req.body.note, 300);
        if (!approve && !note) {
            return res.status(400).json({ success: false, message: 'Write a short reason, so the user knows why the request was declined.' });
        }

        const { data: found } = await supabase
            .from('deletion_requests').select('*').eq('id', req.params.id).maybeSingle();
        if (!found) return res.status(404).json({ success: false, message: 'Request not found.' });
        if (found.status !== 'PENDING') {
            return res.status(409).json({ success: false, message: 'This request was already decided.' });
        }

        if (approve && (await hasActiveTrip(found.role, found.user_id))) {
            return res.status(409).json({
                success: false,
                message: 'This person has an active booking or trip. Cancel it from the Bookings tab first, or decline the request.'
            });
        }

        // Claim the request first, so two clicks cannot run the deletion twice
        const { data: claimed, error: claimError } = await supabase
            .from('deletion_requests')
            .update({
                status: approve ? 'APPROVED' : 'REJECTED',
                admin_note: note || null,
                decided_at: new Date().toISOString(),
                seen_by_user: false
            })
            .eq('id', found.id).eq('status', 'PENDING').select('id');
        if (claimError) return res.status(400).json({ success: false, message: 'Could not save the decision.' });
        if (!claimed || claimed.length === 0) {
            return res.status(409).json({ success: false, message: 'This request was already decided.' });
        }

        const who = found.role + ' ' + String(found.user_id).slice(0, 8);
        const greeting = `Hello ${found.user_name || 'there'},`;

        if (!approve) {
            logAdmin('DELETION_DECLINED', who);
            const mailed = await sendNoticeEmail(found.user_email, 'Your account deletion request', [
                greeting,
                'The administrator reviewed your request to delete your Isabel-Xpress account and did not approve it.',
                'Reason: ' + note,
                'Your account stays active. You can send a new request from Profile in the app, or chat with the administrator through Help & support.'
            ]);
            return res.status(200).json({
                success: true,
                message: mailed ? 'Request declined. The user was notified in the app and by email.' : 'Request declined. The user will see the notice in the app (the email could not be sent).'
            });
        }

        try {
            await eraseAccount(found.role, found.user_id);
        } catch (err) {
            console.error('ERASE ACCOUNT ERROR:', err.message);
            // Put the request back, so the administrator can try again
            await supabase.from('deletion_requests')
                .update({ status: 'PENDING', admin_note: null, decided_at: null }).eq('id', found.id);
            return res.status(500).json({ success: false, message: 'Could not erase the account. The request is still waiting. Please try again.' });
        }

        // The details are gone from the account, so they are removed from the request record too
        await supabase.from('deletion_requests').update({
            user_name: found.role === 'driver' ? 'Deleted driver' : 'Deleted user',
            user_email: null,
            user_phone: null
        }).eq('id', found.id);

        logAdmin('DELETION_APPROVED', who);
        const mailed = await sendNoticeEmail(found.user_email, 'Your Isabel-Xpress account was deleted', [
            greeting,
            'The administrator approved your request. Your Isabel-Xpress account has been deleted. Your name, email address, mobile number and login were erased' +
                (found.role === 'driver' ? ', together with your photo and plate number.' : '.'),
            'Past trip records are kept without your name, so the TODA can keep its records and review any report.',
            'Thank you for using Isabel-Xpress.'
        ]);
        res.status(200).json({
            success: true,
            message: mailed ? 'Account deleted. The user was notified by email.' : 'Account deleted. The email notice could not be sent (check BREVO_API_KEY and MAIL_FROM on Render).'
        });
    } catch (err) {
        console.error('DELETION DECIDE ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/admin/api/support/threads', requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('support_messages')
            .select('id, role, user_id, user_name, sender, message, created_at, read_by_admin')
            .order('created_at', { ascending: false }).limit(500);
        if (error) return res.status(400).json({ success: false, message: 'Could not load the messages. Did you run supabase_batch5.sql?' });

        // Newest message first, so the first row seen for each user is that conversation's last message
        const threads = new Map();
        for (const m of data || []) {
            let t = threads.get(m.user_id);
            if (!t) {
                t = {
                    user_id: m.user_id, role: m.role, user_name: m.user_name,
                    last_message: m.message, last_sender: m.sender, last_at: m.created_at, unread: 0
                };
                threads.set(m.user_id, t);
            }
            if (m.sender === 'USER' && !m.read_by_admin) t.unread += 1;
        }
        res.status(200).json({ success: true, threads: [...threads.values()] });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/admin/api/support/thread/:userId', requireAdmin, async (req, res) => {
    try {
        if (!isAccountId(req.params.userId)) return res.status(404).json({ success: false, message: 'Conversation not found.' });

        const { data, error } = await supabase
            .from('support_messages').select('id, role, user_name, sender, message, created_at')
            .eq('user_id', req.params.userId).order('created_at', { ascending: false }).limit(200);
        if (error) return res.status(400).json({ success: false, message: 'Could not load the conversation.' });

        // The administrator is reading it, so the user's messages count as read
        supabase.from('support_messages').update({ read_by_admin: true })
            .eq('user_id', req.params.userId).eq('sender', 'USER').eq('read_by_admin', false)
            .then(({ error: markError }) => { if (markError) console.error('SUPPORT MARK READ ERROR:', markError.message); });

        res.status(200).json({ success: true, messages: (data || []).reverse() });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.post('/admin/api/support/thread/:userId/reply', requireAdmin, async (req, res) => {
    try {
        const userId = req.params.userId;
        if (!isAccountId(userId)) return res.status(404).json({ success: false, message: 'Conversation not found.' });

        const message = cleanText(req.body.message, 500);
        if (!message) return res.status(400).json({ success: false, message: 'Type a reply first.' });

        const { data: last } = await supabase
            .from('support_messages').select('role, user_name')
            .eq('user_id', userId).eq('sender', 'USER').order('created_at', { ascending: false }).limit(1);
        if (!last || last.length === 0) {
            return res.status(404).json({ success: false, message: 'This person has not written to you.' });
        }

        const { data, error } = await supabase.from('support_messages').insert([{
            role: last[0].role,
            user_id: userId,
            user_name: last[0].user_name,
            sender: 'ADMIN',
            message,
            read_by_admin: true,
            read_by_user: false
        }]).select('id, sender, message, created_at').single();
        if (error) return res.status(400).json({ success: false, message: 'Could not send the reply.' });

        // A short signal, so an app that is open can refresh at once (the app also checks on its own)
        if (last[0].role === 'driver') {
            const socketId = driverSockets.get(userId);
            if (socketId) io.to(socketId).emit('support_reply', { id: data.id });
        } else {
            io.to(`passenger:${userId}`).emit('support_reply', { id: data.id });
        }

        res.status(200).json({ success: true, message: 'Reply sent', item: data });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---- Admin: activity log and dashboard numbers ----

app.get('/admin/api/logs', requireAdmin, async (req, res) => {
    try {
        const { data } = await supabase
            .from('admin_logs').select('*').order('created_at', { ascending: false }).limit(200);
        res.status(200).json({ success: true, logs: data || [] });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

app.get('/admin/api/stats', requireAdmin, async (req, res) => {
    try {
        const { data: rows, error } = await supabase
            .from('bookings')
            .select('status, fare, pickup_name, destination_name, driver_id, driver_name, rating, created_at')
            .order('created_at', { ascending: false }).limit(3000);
        if (error) return res.status(400).json({ success: false, message: error.message });

        const offset = 8 * 60 * 60 * 1000;
        const dayKey = (iso) => new Date(new Date(iso).getTime() + offset).toISOString().slice(0, 10);

        // Last 14 days (Philippine time), oldest first
        const days = [];
        for (let i = 13; i >= 0; i--) {
            days.push(new Date(Date.now() + offset - i * 24 * 60 * 60 * 1000).toISOString().slice(0, 10));
        }
        const perDay = Object.fromEntries(days.map((d) => [d, { date: d, completed: 0, cancelled: 0 }]));

        const routes = {};
        const pickups = {};
        const byDriver = {};
        let revenue = 0, completed = 0, cancelled = 0;

        for (const b of rows || []) {
            const k = b.created_at ? dayKey(b.created_at) : null;
            if (b.status === 'COMPLETED') {
                completed += 1;
                revenue += Number(b.fare) || 0;
                if (k && perDay[k]) perDay[k].completed += 1;

                const route = (b.pickup_name || '-') + ' to ' + (b.destination_name || '-');
                routes[route] = (routes[route] || 0) + 1;
                pickups[b.pickup_name || '-'] = (pickups[b.pickup_name || '-'] || 0) + 1;

                if (b.driver_id) {
                    const d = byDriver[b.driver_id] || (byDriver[b.driver_id] = { name: b.driver_name || '-', trips: 0, sum: 0, n: 0 });
                    d.trips += 1;
                    if (b.rating) { d.sum += b.rating; d.n += 1; }
                }
            } else if (b.status === 'CANCELLED') {
                cancelled += 1;
                if (k && perDay[k]) perDay[k].cancelled += 1;
            }
        }

        const top = (obj, n) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, n).map(([label, count]) => ({ label, count }));

        res.status(200).json({
            success: true,
            totals: { completed, cancelled, revenue: parseFloat(revenue.toFixed(2)) },
            perDay: days.map((d) => perDay[d]),
            topRoutes: top(routes, 5),
            topPickups: top(pickups, 5),
            drivers: Object.values(byDriver)
                .map((d) => ({ name: d.name, trips: d.trips, avg_rating: d.n ? parseFloat((d.sum / d.n).toFixed(2)) : null, rating_count: d.n }))
                .sort((a, b) => b.trips - a.trips).slice(0, 10)
        });
    } catch (err) {
        console.error('STATS ERROR:', err);
        res.status(500).json({ success: false, message: 'Server error.' });
    }
});

// ---------------------------------------------------------------------------
// Waiting bookings that nobody accepts expire after 15 minutes
// ---------------------------------------------------------------------------
setInterval(async () => {
    try {
        const cutoff = new Date(Date.now() - PENDING_EXPIRY_MINUTES * 60 * 1000).toISOString();
        const { data } = await markCancelled((patch) => supabase
            .from('bookings')
            .update(patch)
            .eq('status', 'PENDING')
            .lt('created_at', cutoff)
            .select(), 'SYSTEM');

        for (const b of data || []) {
            io.to(`passenger:${b.passenger_id}`).emit('booking_cancelled', { id: b.id, by: 'SYSTEM' });
            io.to('drivers').emit('booking_taken', { id: b.id });
        }
    } catch (err) {
        console.error('EXPIRY ERROR:', err);
    }
}, 60 * 1000).unref();

// ---------------------------------------------------------------------------
// Sockets (every connection must carry a valid token)
// ---------------------------------------------------------------------------
const driverSockets = new IdMap();
const lastLocationWrite = new Map();

io.use((socket, next) => {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    const payload = verifyToken(token);
    if (!payload || !['passenger', 'driver'].includes(payload.role)) return next(new Error('unauthorized'));
    if (revokedIds.has(revokedKey(payload.role, payload.sub))) return next(new Error('unauthorized'));
    socket.data.auth = payload;
    socket.data.bookingRooms = new Set();
    next();
});

async function markDriverOffline(socket) {
    try {
        const driverId = socket.data.driverId;
        if (!driverId) return;
        socket.data.driverId = null;
        socket.data.driverInfo = null;

        if (driverSockets.get(driverId) !== socket.id) return;
        driverSockets.delete(driverId);

        const { error } = await supabase.from('drivers').update({ is_online: false }).eq('id', driverId);
        if (error) console.error('MARK OFFLINE ERROR:', error);

        io.emit('driver_offline', { driverId });
    } catch (err) {
        console.error('MARK OFFLINE CRASH:', err);
    }
}

io.on('connection', (socket) => {
    const auth = socket.data.auth;
    console.log('Socket connected:', socket.id, auth.role);

    // Rooms come from the token, never from what the phone says
    if (auth.role === 'passenger') socket.join(`passenger:${auth.sub}`);

    socket.on('join_passenger', () => {
        if (auth.role === 'passenger') socket.join(`passenger:${auth.sub}`);
    });

    socket.on('join_drivers', async () => {
        if (auth.role !== 'driver') return;
        try {
            const { data: driver } = await supabase.from('drivers').select('is_verified').eq('id', auth.sub).maybeSingle();
            if (driver && driver.is_verified && !(await activeSuspension(auth.sub))) socket.join('drivers');
        } catch (err) {
            console.error('JOIN DRIVERS ERROR:', err);
        }
    });

    socket.on('join_booking', async (d) => {
        try {
            if (!d || !d.bookingId) return;
            const { data: b } = await supabase
                .from('bookings').select('id, passenger_id, driver_id, status').eq('id', d.bookingId).maybeSingle();

            if (b && isParticipant(auth, b) && ['PENDING', 'ACCEPTED'].includes(b.status)) {
                socket.join(`booking:${b.id}`);
                socket.data.bookingRooms.add(b.id);
            }
        } catch (err) {
            console.error('JOIN BOOKING ERROR:', err);
        }
    });

    // Older app versions still send chat over the socket; it goes through the same checks and the same history
    socket.on('chat_message', async (d, ack) => {
        const reply = (o) => { if (typeof ack === 'function') ack(o); };
        try {
            if (!d || !d.bookingId) return reply({ ok: false, message: 'No booking.' });
            const text = cleanText(d.message, 500);
            if (!text) return reply({ ok: false, message: 'Type a message first.' });

            // At most 30 messages a minute from one connection
            const now = Date.now();
            socket.data.chatTimes = (socket.data.chatTimes || []).filter((t) => now - t < 60 * 1000);
            if (socket.data.chatTimes.length >= 30) return reply({ ok: false, message: 'Please slow down a little.' });
            socket.data.chatTimes.push(now);

            const open = await openTripChat(auth, String(d.bookingId));
            if (open.error) return reply({ ok: false, closed: !!open.closed, message: open.error });

            // The answer carries the saved message, so the sender can show it without asking again
            const item = addTripMessage(auth, open.booking, text, socket.id);
            reply({ ok: true, item });
        } catch (err) {
            console.error('SOCKET CHAT ERROR:', err);
            reply({ ok: false, message: 'Could not send.' });
        }
    });

    socket.on('driver_online', async () => {
        try {
            if (auth.role !== 'driver') return;

            const { data: driver } = await supabase
                .from('drivers')
                .select('id, full_name, toda_body_number, is_verified')
                .eq('id', auth.sub)
                .maybeSingle();

            if (!driver || !driver.is_verified) return;
            if (await activeSuspension(driver.id)) return;     // a suspended driver cannot go online

            socket.data.driverId = driver.id;
            socket.data.driverInfo = { fullName: driver.full_name, bodyNumber: driver.toda_body_number };
            driverSockets.set(driver.id, socket.id);

            await supabase.from('drivers').update({ is_online: true }).eq('id', driver.id);
        } catch (err) {
            console.error('DRIVER ONLINE ERROR:', err);
        }
    });

    socket.on('driver_offline', () => { markDriverOffline(socket); });

    socket.on('location_changed', async (d) => {
        try {
            const driverId = socket.data.driverId;
            const info = socket.data.driverInfo;
            if (!driverId || !info || !d) return;

            const lat = d.latitude;
            const lng = d.longitude;
            if (typeof lat !== 'number' || typeof lng !== 'number' ||
                !Number.isFinite(lat) || !Number.isFinite(lng) ||
                Math.abs(lat) > 90 || Math.abs(lng) > 180) return;

            // Passengers see a driver on the map only when the profile is complete (the answer is kept for 20 seconds)
            if ((await completeProfileIds([driverId])).has(String(driverId))) {
                socket.broadcast.emit('location_changed', {
                    driverId,
                    fullName: info.fullName,
                    bodyNumber: info.bodyNumber,
                    latitude: lat,
                    longitude: lng
                });
            }

            const now = Date.now();
            if (now - (lastLocationWrite.get(driverId) || 0) >= 10000) {
                lastLocationWrite.set(driverId, now);
                const { error } = await supabase
                    .from('drivers')
                    .update({
                        current_latitude: lat,
                        current_longitude: lng,
                        location_updated_at: new Date().toISOString()
                    })
                    .eq('id', driverId);
                if (error) console.error('LOCATION SAVE ERROR:', error);
            }
        } catch (err) {
            console.error('LOCATION ERROR:', err);
        }
    });

    socket.on('disconnect', () => {
        console.log('Socket disconnected:', socket.id);
        markDriverOffline(socket);
    });
});

const PORT = process.env.PORT || 10000;
server.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on port ${PORT}`);
    loadRevokedIds();
});
