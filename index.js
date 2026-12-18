import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { MongoClient, ObjectId } from 'mongodb';
import {
  createHmac,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
} from 'node:crypto';
import { promisify } from 'node:util';


const scrypt = promisify(scryptCallback);

const app = express();
const PORT = Number(process.env.PORT) || 5000;

app.use(cors());
app.use(express.json());

const MONGODB_URI = process.env.MONGODB_URI;

if (!MONGODB_URI) {
  throw new Error(
    'Missing MONGODB_URI environment variable. Add it to your .env file before starting the server.',
  );
}

const client = new MongoClient(MONGODB_URI);

// Reuses the database from MONGODB_URI unless MONGODB_DB is set explicitly.
const db = client.db(process.env.MONGODB_DB);
const users = db.collection('users');

const ROLES = new Set(['creator', 'studio-host']);
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MIN_PASSWORD_LENGTH = 8;
const EMAIL_COLLATION = { locale: 'en', strength: 2 };

// Shared with the Next.js proxy. Only calls carrying this secret (or a valid
// signed JWT) may reach the booking endpoints directly.
const INTERNAL_API_SECRET =
  process.env.INTERNAL_API_SECRET || 'studiospace-internal-secret';
const JWT_SECRETS = [INTERNAL_API_SECRET, process.env.BETTER_AUTH_SECRET].filter(
  Boolean,
);

function safeEqual(value, expected) {
  if (typeof value !== 'string') return false;
  const actual = Buffer.from(value);
  const expectedBytes = Buffer.from(expected);
  return actual.length === expectedBytes.length && timingSafeEqual(actual, expectedBytes);
}

function decodeBase64UrlJson(part) {
  try {
    const parsed = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function verifyBearerJwt(authHeader) {
  const match =
    typeof authHeader === 'string' ? /^Bearer\s+(.+)$/i.exec(authHeader.trim()) : null;
  if (!match) return null;

  const parts = match[1].trim().split('.');
  if (parts.length !== 3) return null;

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeBase64UrlJson(headerB64);
  const payload = decodeBase64UrlJson(payloadB64);
  if (!header || !payload || header.alg !== 'HS256') return null;
  if (typeof payload.exp === 'number' && payload.exp <= Math.floor(Date.now() / 1000)) {
    return null;
  }

  const providedSignature = Buffer.from(signatureB64, 'base64url');
  const signatureIsValid = JWT_SECRETS.some((secret) => {
    const expected = createHmac('sha256', secret)
      .update(`${headerB64}.${payloadB64}`)
      .digest();
    return providedSignature.length === expected.length && timingSafeEqual(providedSignature, expected);
  });
  if (!signatureIsValid) return null;

  const id =
    typeof payload.sub === 'string'
      ? payload.sub.trim()
      : typeof payload.id === 'string'
        ? payload.id.trim()
        : '';
  const email =
    typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
  const name = typeof payload.name === 'string' ? payload.name.trim() : '';

  if (!id && !email) return null;
  return { id, email, name };
}

function requireProxyAuth(req, res, next) {
  const fromProxy = safeEqual(
    req.headers['x-internal-proxy-secret'],
    INTERNAL_API_SECRET,
  );
  const jwtUser = verifyBearerJwt(req.headers.authorization);

  if (!fromProxy && !jwtUser) {
    return res.status(401).json({ message: 'Unauthorized. Please log in.' });
  }

  // With a verified proxy, the identity headers are trusted. A direct JWT
  // request must rely on its signed claims instead of client-set headers.
  if (fromProxy) {
    const id =
      typeof req.headers['x-user-id'] === 'string'
        ? req.headers['x-user-id'].trim()
        : '';
    const emailRaw =
      typeof req.headers['x-user-email'] === 'string'
        ? req.headers['x-user-email'].trim().toLowerCase()
        : '';
    const name =
      typeof req.headers['x-user-name'] === 'string'
        ? req.headers['x-user-name'].trim()
        : '';
    const email = emailRaw || (jwtUser?.email ?? '');
    const resolvedId = id || (jwtUser?.id ?? '');
    const resolvedName =
      name || (jwtUser?.name ?? '') || (email ? email.split('@')[0] : '') || (resolvedId ? 'User' : '');

    req.user = {
      id: resolvedId,
      email,
      name: resolvedName,
    };
  } else {
    const email = typeof jwtUser?.email === 'string' ? jwtUser.email : '';
    const resolvedId = typeof jwtUser?.id === 'string' ? jwtUser.id : '';
    req.user = {
      ...jwtUser,
      id: resolvedId,
      email,
      name:
        (typeof jwtUser?.name === 'string' && jwtUser.name) ||
        (email ? email.split('@')[0] : '') ||
        (resolvedId ? 'User' : ''),
    };
  }

  if (!req.user?.id && !req.user?.email) {
    return res.status(401).json({ message: 'Unauthorized. Please log in.' });
  }

  return next();
}

export async function connectToMongoDB() {
  await client.connect();
  // Enforce case-insensitive uniqueness at the database level.
  await users.createIndex(
    { email: 1 },
    { unique: true, collation: EMAIL_COLLATION },
  );
  console.log("You successfully connected to MongoDB!");
  return client;
}

const mongoReady = connectToMongoDB();

async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const derivedKey = await scrypt(password, salt, 64);
  return `${salt}:${derivedKey.toString('hex')}`;
}

async function verifyPassword(password, storedHash) {
  if (typeof storedHash !== 'string') return false;

  const [salt, key] = storedHash.split(':');
  if (!salt || !key) return false;
  if (!/^[0-9a-f]{128}$/i.test(key)) return false;

  const derivedKey = await scrypt(password, salt, 64);
  const expectedKey = Buffer.from(key, 'hex');

  return (
    expectedKey.length === derivedKey.length &&
    timingSafeEqual(expectedKey, derivedKey)
  );
}

function toPublicUser(user) {
  return {
    id: user._id.toString(),
    name: user.name,
    email: user.email,
    role: user.role,
    createdAt: user.createdAt,
  };
}

// Signed with the same shared secret the Next.js proxy accepts as a Bearer
// fallback when no Better Auth cookie is present.
function createSessionToken(user) {
  const issuedAt = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub: user._id.toString(),
      email: user.email,
      name: user.name,
      role: user.role,
      iat: issuedAt,
      exp: issuedAt + 7 * 24 * 60 * 60,
    }),
  ).toString('base64url');
  const signature = createHmac('sha256', INTERNAL_API_SECRET)
    .update(`${header}.${payload}`)
    .digest('base64url');
  return `${header}.${payload}.${signature}`;
}

app.post('/api/auth/register', async (req, res) => {
  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const email =
    typeof req.body?.email === 'string'
      ? req.body.email.trim().toLowerCase()
      : '';
  const password =
    typeof req.body?.password === 'string' ? req.body.password : '';
  const role = req.body?.role === undefined ? 'creator' : req.body.role;

  if (!name || !email || !password) {
    return res
      .status(400)
      .json({ message: 'Name, email, and password are required.' });
  }

  if (name.length < 2) {
    return res
      .status(400)
      .json({ message: 'Name must be at least 2 characters.' });
  }

  if (!EMAIL_PATTERN.test(email)) {
    return res
      .status(400)
      .json({ message: 'Enter a valid email address.' });
  }

  if (password.length < MIN_PASSWORD_LENGTH) {
    return res.status(400).json({
      message: `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`,
    });
  }

  if (!ROLES.has(role)) {
    return res
      .status(400)
      .json({ message: 'Role must be "creator" or "studio-host".' });
  }

  try {
    await mongoReady;
    const existingUser = await users.findOne(
      { email },
      { collation: EMAIL_COLLATION },
    );
    if (existingUser) {
      return res
        .status(409)
        .json({ message: 'An account with this email already exists.' });
    }

    const user = {
      name,
      email,
      passwordHash: await hashPassword(password),
      role,
      createdAt: new Date(),
    };

    const { insertedId } = await users.insertOne(user);

    return res.status(201).json({
      message: 'Account created.',
      user: toPublicUser({ ...user, _id: insertedId }),
    });
  } catch (err) {
    // Duplicate key can still happen if two requests race past findOne.
    if (err?.code === 11000) {
      return res
        .status(409)
        .json({ message: 'An account with this email already exists.' });
    }

    console.error(err);
    return res
      .status(500)
      .json({ message: 'Unable to create the account. Please try again.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const email =
    typeof req.body?.email === 'string'
      ? req.body.email.trim().toLowerCase()
      : '';
  const password =
    typeof req.body?.password === 'string' ? req.body.password : '';

  if (!email || !password) {
    return res
      .status(400)
      .json({ message: 'Email and password are required.' });
  }

  try {
    await mongoReady;
    const user = await users.findOne(
      { email },
      { collation: EMAIL_COLLATION },
    );

    if (!user || !(await verifyPassword(password, user.passwordHash))) {
      return res
        .status(401)
        .json({ message: 'Invalid email or password.' });
    }

    return res.status(200).json({
      message: 'Signed in.',
      token: createSessionToken(user),
      user: toPublicUser(user),
    });
  } catch (err) {
    console.error(err);
    return res
      .status(500)
      .json({ message: 'Unable to sign in. Please try again.' });
  }
});

function parseHour(value) {
  if (typeof value !== 'string') return null;
  const match = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(value);
  if (!match) return null;
  return { hour: Number(match[1]), minute: Number(match[2]) };
}

function formatTime(totalMinutes) {
  const normalized = ((totalMinutes % (24 * 60)) + 24 * 60) % (24 * 60);
  const hour = Math.floor(normalized / 60);
  const minute = normalized % 60;
  return `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`;
}

function timeToMinutes(value, { treatMidnightAsEndOfDay = false } = {}) {
  const parsed = parseHour(value);
  if (!parsed) return null;
  const minutes = parsed.hour * 60 + parsed.minute;
  if (treatMidnightAsEndOfDay && minutes === 0) return 24 * 60;
  return minutes;
}

app.get('/api/bookings', requireProxyAuth, async (req, res) => {
  // Identity comes only from the verified proxy (or signed JWT), never from
  // client-controlled query parameters.
  const userId = req.user.id;
  const userEmailRaw = req.user.email;
  const userEmail = userEmailRaw && EMAIL_PATTERN.test(userEmailRaw) ? userEmailRaw : '';

  if (!userId && !userEmail) {
    return res.status(401).json({ message: 'Unauthorized. Please log in.' });
  }

  const orFilters = [];
  if (userId) {
    orFilters.push({ 'customer.userId': userId });
  }
  if (userEmail) {
    orFilters.push({ 'customer.email': userEmail });
  }

  try {
    await mongoReady;
    const ownerFilter = orFilters.length === 1 ? orFilters[0] : { $or: orFilters };
    const bookings = await db
      .collection('bookings')
      .find({ ...ownerFilter, status: { $ne: 'cancelled' } })
      .sort({ createdAt: -1 })
      .toArray();

    return res.status(200).json({
      count: bookings.length,
      bookings: bookings.map((booking) => {
        const durationHours =
          typeof booking.durationHours === 'number' ? booking.durationHours : 0;
        const hourlyRate =
          typeof booking.hourlyRate === 'number' ? booking.hourlyRate : null;
        const totalAmount =
          typeof booking.totalAmount === 'number'
            ? booking.totalAmount
            : hourlyRate !== null
              ? hourlyRate * durationHours
              : null;

        return {
          id: booking._id.toString(),
          studioId: booking.studio?.id ?? '',
          studioTitle: booking.studio?.title ?? 'Studio',
          bookingDate: booking.bookingDate ?? '',
          startTime: booking.startTime ?? '',
          endTime: booking.endTime ?? '',
          durationHours,
          hourlyRate,
          totalAmount,
          status: booking.status ?? 'confirmed',
          createdAt: booking.createdAt ?? null,
        };
      }),
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: 'Unable to load bookings. Please try again.' });
  }
});

app.patch('/api/bookings/:id/cancel', requireProxyAuth, async (req, res) => {
  const bookingIdRaw = typeof req.params?.id === 'string' ? req.params.id.trim() : '';
  if (!ObjectId.isValid(bookingIdRaw)) {
    return res.status(400).json({ message: 'A valid booking ID is required.' });
  }

  // Ownership is checked against the verified proxy identity, not body/query.
  const userId = req.user.id;
  const userEmailRaw = req.user.email;
  const userEmail = userEmailRaw && EMAIL_PATTERN.test(userEmailRaw) ? userEmailRaw : '';

  if (!userId && !userEmail) {
    return res.status(401).json({ message: 'Unauthorized. Please log in.' });
  }

  const ownerFilters = [];
  if (userId) ownerFilters.push({ 'customer.userId': userId });
  if (userEmail) ownerFilters.push({ 'customer.email': userEmail });
  const ownerFilter = ownerFilters.length === 1 ? ownerFilters[0] : { $or: ownerFilters };

  try {
    await mongoReady;
    const bookingsCollection = db.collection('bookings');
    const _id = new ObjectId(bookingIdRaw);
    const booking = await bookingsCollection.findOne({ _id, ...ownerFilter });

    if (!booking) {
      return res.status(404).json({ message: 'Booking not found.' });
    }

    if (booking.status === 'cancelled') {
      return res.status(409).json({ message: 'This booking is already cancelled.' });
    }

    const cancelledAt = new Date();
    const updateResult = await bookingsCollection.updateOne(
      { _id, ...ownerFilter, status: { $ne: 'cancelled' } },
      { $set: { status: 'cancelled', cancelledAt } },
    );

    if (updateResult.matchedCount === 0) {
      const latest = await bookingsCollection.findOne({ _id, ...ownerFilter });
      if (!latest) {
        return res.status(404).json({ message: 'Booking not found.' });
      }
      if (latest.status === 'cancelled') {
        return res.status(409).json({ message: 'This booking is already cancelled.' });
      }
      return res.status(409).json({ message: 'Unable to cancel this booking.' });
    }

    const updated = await bookingsCollection.findOne({ _id });

    const updatedDurationHours =
      typeof updated.durationHours === 'number' ? updated.durationHours : 0;
    const updatedHourlyRate =
      typeof updated.hourlyRate === 'number' ? updated.hourlyRate : null;
    const updatedTotalAmount =
      typeof updated.totalAmount === 'number'
        ? updated.totalAmount
        : updatedHourlyRate !== null
          ? updatedHourlyRate * updatedDurationHours
          : null;

    return res.status(200).json({
      message: 'Booking cancelled.',
      booking: {
        id: updated._id.toString(),
        studioId: updated.studio?.id ?? '',
        studioTitle: updated.studio?.title ?? 'Studio',
        bookingDate: updated.bookingDate ?? '',
        startTime: updated.startTime ?? '',
        endTime: updated.endTime ?? '',
        durationHours: updatedDurationHours,
        hourlyRate: updatedHourlyRate,
        totalAmount: updatedTotalAmount,
        status: updated.status ?? 'cancelled',
        createdAt: updated.createdAt ?? null,
        cancelledAt: updated.cancelledAt ?? cancelledAt,
      },
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: 'Unable to cancel the booking. Please try again.' });
  }
});

app.post('/api/bookings', requireProxyAuth, async (req, res) => {
  const studioId = typeof req.body?.studioId === 'string' ? req.body.studioId.trim() : '';
  const studioTitle = typeof req.body?.studioTitle === 'string' ? req.body.studioTitle.trim() : '';
  const bookingDate = typeof req.body?.bookingDate === 'string' ? req.body.bookingDate.trim() : '';
  const startTimeRaw = typeof req.body?.startTime === 'string' ? req.body.startTime.trim() : '';
  const durationRaw = req.body?.durationHours;
  const hourlyRateRaw = req.body?.hourlyRate;
  // Customer identity is supplied by the verified Next.js proxy only.
  const userId = req.user.id;
  const userEmail = req.user.email;
  const userName = req.user.name || (userEmail ? userEmail.split('@')[0] : '');

  if (!studioId || !studioTitle) {
    return res.status(400).json({ message: 'Studio information is required.' });
  }

  if (!bookingDate || !/^\d{4}-\d{2}-\d{2}$/.test(bookingDate)) {
    return res.status(400).json({ message: 'A valid booking date is required (YYYY-MM-DD).' });
  }

  const bookingDateObj = new Date(`${bookingDate}T00:00:00Z`);
  if (Number.isNaN(bookingDateObj.getTime()) || bookingDateObj.toISOString().slice(0, 10) !== bookingDate) {
    return res.status(400).json({ message: 'A valid booking date is required.' });
  }

  const start = parseHour(startTimeRaw);
  if (!start) {
    return res.status(400).json({ message: 'A valid start time is required (HH:MM).' });
  }

  const durationHours = Number(durationRaw);
  if (!Number.isInteger(durationHours) || durationHours < 1 || durationHours > 12) {
    return res.status(400).json({ message: 'Duration must be between 1 and 12 hours.' });
  }

  const hourlyRate = Number(hourlyRateRaw);
  if (!Number.isFinite(hourlyRate) || hourlyRate < 0) {
    return res.status(400).json({ message: 'A valid hourly rate is required.' });
  }

  const startMinutes = start.hour * 60 + start.minute;
  const endMinutes = startMinutes + durationHours * 60;
  if (endMinutes > 24 * 60) {
    return res.status(400).json({ message: 'Booking must end by 24:00.' });
  }
  const endTime = formatTime(endMinutes);
  const startTime = formatTime(startMinutes);
  const totalAmount = hourlyRate * durationHours;

  if (!userId || !userName || !userEmail) {
    return res.status(400).json({ message: 'Logged-in user information is required.' });
  }

  if (!EMAIL_PATTERN.test(userEmail)) {
    return res.status(400).json({ message: 'A valid user email is required.' });
  }

  try {
    await mongoReady;
    const bookingsCollection = db.collection('bookings');

    // Prevent overlapping active (non-cancelled) bookings for the same studio slot.
    const sameDayBookings = await bookingsCollection
      .find({
        'studio.id': studioId,
        bookingDate,
        status: { $ne: 'cancelled' },
      })
      .project({ startTime: 1, endTime: 1, durationHours: 1 })
      .toArray();

    const hasOverlap = sameDayBookings.some((existing) => {
      const existingStart = timeToMinutes(existing.startTime);
      if (existingStart === null) return false;

      let existingEnd = timeToMinutes(existing.endTime, { treatMidnightAsEndOfDay: true });
      if (existingEnd === null && Number.isInteger(existing.durationHours)) {
        existingEnd = existingStart + existing.durationHours * 60;
      }
      if (existingEnd === null) return false;

      return startMinutes < existingEnd && existingStart < endMinutes;
    });

    if (hasOverlap) {
      return res
        .status(409)
        .json({ message: 'This time slot is already booked for this studio.' });
    }

    const booking = {
      studio: {
        id: studioId,
        title: studioTitle,
      },
      bookingDate,
      startTime,
      endTime,
      durationHours,
      hourlyRate,
      totalAmount,
      customer: {
        userId,
        name: userName,
        email: userEmail,
      },
      status: 'confirmed',
      createdAt: new Date(),
    };

    const { insertedId } = await db.collection('bookings').insertOne(booking);

    return res.status(201).json({
      message: 'Booking confirmed.',
      booking: {
        id: insertedId.toString(),
        ...booking,
      },
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: 'Unable to create the booking. Please try again.' });
  }
});

app.get('/', (req, res) => {
  res.send({ message: 'Server is running!' });
});

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
  });
}

export default app;
