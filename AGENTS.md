# AGENTS.md

Small ESM Express 5 API. The Next.js frontend is a separate app in `../studiospace`.

## Commands

- `npm start` — run `node index.js` (default port 5000).
- `npm run dev` — `node --watch index.js`.
- `node --check index.js` — syntax check; there is no real test suite (`npm test` is a placeholder that exits 1).

## Config / wiring

- `.env` is gitignored and must provide `MONGODB_URI`. Optional: `MONGODB_DB` (otherwise the database named in the URI is used) and `PORT`.
- `cors()` (all origins) and `express.json()` are registered before all routes; keep that order.
- MongoDB connects at module load through `connectToMongoDB()`; the driver queues operations until the connection is ready. Data lives in the `users` collection (`client.db(...).collection("users")`).
- Startup creates a unique, case-insensitive index on `users.email`. Emails are lowercased before every read/write.

## Auth API

- `POST /api/auth/register` — body `{ name, email, password, role? }` → `201 { message, user }`; `400` validation; `409` duplicate email. `role` is `creator` (default) or `studio-host`.
- `POST /api/auth/login` — body `{ email, password }` → `200 { message, user }`; `400` missing fields; `401` invalid credentials.
- Passwords are hashed with Node built-in `crypto.scrypt` and stored as `passwordHash` (`salt:hash`). Never store or return plaintext; the `user` payload omits `passwordHash`.
- All errors are `{ message: string }`; the frontend displays `message` directly.

## Frontend contract

- `../studiospace/src/lib/api.ts` calls this API using `NEXT_PUBLIC_API_URL` (defaults to `http://localhost:5000`). `NEXT_PUBLIC_*` values are inlined, so restart `next dev` after changing them.
- The frontend stores only name/email/role in localStorage (`src/lib/demo-session.ts`); there are no tokens or sessions server-side yet.
