import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { MongoClient } from 'mongodb';
import {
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
      user: toPublicUser(user),
    });
  } catch (err) {
    console.error(err);
    return res
      .status(500)
      .json({ message: 'Unable to sign in. Please try again.' });
  }
});

app.get('/', (req, res) => {
  res.send({ message: 'Server is running!' });
});

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});
