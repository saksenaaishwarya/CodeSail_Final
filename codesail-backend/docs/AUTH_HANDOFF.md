# Authentication and student security

Report and integration handoff. Branch: `feature/auth-security`.

**Member 4: read section 5.1 before registering `/auth/register`.**

## 1. Repository audit (state before this work)

- Express 5, TypeScript, Prisma 6 (PostgreSQL), Zod 4, `jsonwebtoken`, `bcryptjs`.
- `POST /api/auth/login` looked up the email exactly, compared with bcrypt and signed an HS256 JWT `{id, sub, email, role, name}` valid for 8 hours.
- `authenticate` read `Authorization: Bearer <token>` and set `req.user`. `requireRole` checked `req.user.role`.
- Roles: Prisma enum `STUDENT`, `FACULTY`, `ADMIN`. Seeded accounts exist for all three.
- `GET /api/auth/me` existed. `POST /api/auth/logout` is a no-op in the route file.
- Gaps: no registration, profile update, password change or reset. The token algorithm was not pinned and claims were not checked. Login returned raw validator or database error text with status 401. `me` returned `200 null` for a deleted account.
- No reset-token table, no email provider, no rate limiting, no backend tests, no lint setup.

## 2. Feature status

| Feature | Status |
|---|---|
| Login | COMPLETE (route already registered) |
| Current user | COMPLETE (route already registered) |
| JWT middleware | COMPLETE (already in use) |
| Role middleware | COMPLETE (already in use; Member 4 decides which routes use it) |
| Student registration | COMPLETE, awaiting route registration |
| Profile update | COMPLETE, awaiting route registration |
| Change password | COMPLETE, awaiting route registration |
| Forgot / reset password | PARTIALLY COMPLETE: logic and handlers done; token table and email delivery PENDING. Endpoints answer 503 until both exist |
| Rate limiting | PENDING (proposal in 5.4) |

## 3. Files

| File | Change |
|---|---|
| `codesail-backend/src/services/authService.ts` | Register, login, current user, profile update, change password |
| `codesail-backend/src/controllers/authController.ts` | Handlers and safe error responses |
| `codesail-backend/src/middleware/auth.ts` | Pinned HS256, claim validation, error codes |
| `codesail-backend/src/services/passwordResetService.ts` | New: reset tokens, store and mailer interfaces |
| `codesail-backend/src/services/authErrors.ts` | New: expected-error type |
| `codesail-backend/src/utils/password.ts` | New: bcrypt helpers (cost 12, as in the seed) |
| `codesail-backend/src/validation/authSchemas.ts` | New: request validation |
| `codesail-backend/tests/auth/*` | New: 48 tests |
| `codesail-backend/docs/AUTH_HANDOFF.md` | New: this document |
| `codesail-backend/package.json` | Added the `test` script only. No dependency changes |
| `.gitignore` | **Shared file.** Added `!codesail-backend/` and `!codesail-frontend/`. The existing `codesail-*/` rule was hiding every new file in both folders from git, for all members |

Not edited: route file, Prisma schema, migrations, seed, core/execution/AI controllers, runners, Dockerfiles, `server.ts`, `env.ts`, anything in the frontend.

## 4. API reference

Base URL: `http://localhost:4000/api`. JSON in and out. Protected routes need `Authorization: Bearer <token>`.

Success: `{ "success": true, "data": ..., "message": "..." }`

Error: `{ "success": false, "message": "...", "error": { "code": "...", "details": {} } }`

Errors common to several endpoints:

| Status | code | When |
|---|---|---|
| 400 | `VALIDATION_ERROR` | Bad body. `details` is `{ "formErrors": [], "fieldErrors": { "email": ["..."] } }`. Unknown fields are reported in `formErrors` |
| 401 | `UNAUTHORIZED` | No Bearer token |
| 401 | `INVALID_TOKEN` | Bad, expired or tampered token |
| 500 | `INTERNAL_ERROR` | Unexpected failure; no internal detail is returned |

No auth endpoint requires a particular role, so none of them returns 403. Routes guarded by `requireRole` return 403 `FORBIDDEN`.

**Password rules** (registration, change, reset): 8 characters or more, at most 72 bytes, with a lowercase letter, an uppercase letter and a number.

### 4.1 Register: `POST /auth/register` (awaiting registration)

Controller `registerController`, service `register`. No middleware. Database: `user.findUnique`, `user.create` with `role = STUDENT`.

```json
{ "name": "Asha Verma", "email": "asha@example.com", "password": "Passw0rdOk", "department": "IT" }
```

`department` is optional. `name` is 2 to 100 characters. Email is trimmed and lowercased. Any other field, including `role` or `batchId`, is rejected with 400.

201:

```json
{ "success": true, "message": "Registration successful", "data": { "user": {
  "id": "uuid", "name": "Asha Verma", "email": "asha@example.com",
  "role": "STUDENT", "department": "IT", "batchId": null } } }
```

Errors: 400 `VALIDATION_ERROR`, 409 `EMAIL_TAKEN`. No token is returned; call login next.

### 4.2 Login: `POST /auth/login` (registered)

Controller `loginController`, service `login`. No middleware. Database: `user.findUnique`.

```json
{ "email": "student@codesail.com", "password": "Student@123" }
```

200:

```json
{ "success": true, "message": "Login successful", "data": { "token": "<jwt>",
  "user": { "id": "uuid", "email": "student@codesail.com", "name": "CodeSail Student", "role": "STUDENT" } } }
```

Errors: 401 `AUTH_FAILED` "Invalid credentials" (same for unknown email and wrong password), 400 `VALIDATION_ERROR`.

Changed from before: malformed input is 400 (was 401 with raw validator text), and the email is no longer case-sensitive.

### 4.3 Current user: `GET /auth/me` (registered)

Controller `me`, service `getCurrentUser`. Middleware `authenticate`. Database: `user.findUnique` by the token's id.

200: `data` is `{ id, name, email, role, department, batchId }` (same shape as before), `message` "Success".

Errors: 401, 404 `USER_NOT_FOUND` (account deleted).

### 4.4 Update profile: `PATCH /auth/me` (awaiting registration)

Controller `updateProfileController`, service `updateProfile`. Middleware `authenticate`. Database: `user.update` on the caller's own row.

```json
{ "name": "Asha V", "department": "Computer Science" }
```

Send at least one of the two. `department: null` clears it.

200: `data` has the same shape as 4.3, `message` "Profile updated".

Errors: 400 `VALIDATION_ERROR`, 401, 404 `USER_NOT_FOUND`.

### 4.5 Change password: `POST /auth/change-password` (awaiting registration)

Controller `changePasswordController`, service `changePassword`. Middleware `authenticate`. Database: `user.findUnique`, `user.update`.

```json
{ "currentPassword": "Passw0rdOk", "newPassword": "N3wPassword" }
```

200: `{ "success": true, "data": null, "message": "Password changed" }`

Errors: 400 `INVALID_CURRENT_PASSWORD` (deliberately not 401, so the client does not log the user out), 400 `VALIDATION_ERROR` (weak, or same as current), 401, 404 `USER_NOT_FOUND`.

### 4.6 Forgot password: `POST /auth/forgot-password` (PENDING infrastructure)

Controller `forgotPasswordController`, service `requestPasswordReset`. No middleware. Database: `user.findUnique`, then the token store.

```json
{ "email": "asha@example.com" }
```

Today: 503 `PASSWORD_RESET_UNAVAILABLE` for every address.

Once configured: 200, `data: null`, "If an account exists for that email, a reset link has been sent", identical for known and unknown addresses.

Errors: 400 `VALIDATION_ERROR`.

### 4.7 Reset password: `POST /auth/reset-password` (PENDING infrastructure)

Controller `resetPasswordController`, service `resetPassword`. No middleware. Database: token store, `user.update`.

```json
{ "token": "<token from the email>", "newPassword": "N3wPassword" }
```

200: `data: null`, "Password has been reset".

Errors: 503 `PASSWORD_RESET_UNAVAILABLE` (today), 400 `INVALID_RESET_TOKEN` (wrong, expired or already used), 400 `VALIDATION_ERROR`.

## 5. Member 4 handoff

### 5.1 Fix these before public registration goes live

Registration lets anyone obtain a student token, so these existing gaps in `coreController.ts` and the route file become reachable by anyone.

1. **Critical, verified: `GET /api/batches` returns `passwordHash` to any logged-in user.** The query uses `students: true` and `faculty: true`. Add a role guard and select safe columns:

```ts
r.get('/batches', authenticate, requireRole(Role.ADMIN), batches);
// in coreController.ts
const safe = { select: { id: true, name: true, email: true, role: true, department: true } };
prisma.batch.findMany({ include: { students: safe, facultyAllocations: { include: { faculty: safe } } } });
```

Found by reading the code (not tested):

2. `GET /submissions` returns every user's submissions and source code. Filter by `req.user.id` for students.
3. `GET /questions` includes `testCases` with expected outputs, and drafts.
4. `GET /analytics/:scope` and `GET /assessments` have no role or ownership filter.
5. `createQuestion` and `createBatch` pass `req.body` straight to Prisma.
6. The two `/executions` routes are registered twice.

### 5.2 Route registration (`src/routes/index.ts`)

Extend the existing `authController.js` import:

```ts
import {
  loginController, me, registerController, updateProfileController,
  changePasswordController, forgotPasswordController, resetPasswordController,
} from '../controllers/authController.js';

r.post('/auth/register', registerController);
r.patch('/auth/me', authenticate, updateProfileController);
r.post('/auth/change-password', authenticate, changePasswordController);
r.post('/auth/forgot-password', forgotPasswordController);
r.post('/auth/reset-password', resetPasswordController);
```

`/auth/login` and `/auth/me` (GET) stay as they are. No `requireRole` is needed. For your own routes, derive the student id from `req.user.id`, never from the request.

### 5.3 Schema change request

Needed for password reset:

```prisma
model PasswordResetToken {
  id        String    @id @default(uuid())
  userId    String
  tokenHash String    @unique   // SHA-256 of the token; the token itself is never stored
  expiresAt DateTime
  usedAt    DateTime?           // single use
  createdAt DateTime  @default(now())
  user      User      @relation(fields: [userId], references: [id], onDelete: Cascade)

  @@index([userId])
}

// add to model User
passwordResetTokens PasswordResetToken[]
```

Expired rows are replaced when the same user asks again; a periodic `deleteMany` on `expiresAt` is optional.

Recommended, separate: `tokenVersion Int @default(0)` on `User`, so a password change can revoke issued JWTs.

After the migration, the auth module needs this store (not yet compiled, since the model does not exist):

```ts
export const prismaResetTokenStore: ResetTokenStore = {
  async save({ userId, tokenHash, expiresAt }) {
    await prisma.$transaction([
      prisma.passwordResetToken.deleteMany({ where: { userId } }),
      prisma.passwordResetToken.create({ data: { userId, tokenHash, expiresAt } }),
    ]);
  },
  async consume(tokenHash, now) {
    const { count } = await prisma.passwordResetToken.updateMany({
      where: { tokenHash, usedAt: null, expiresAt: { gt: now } },
      data: { usedAt: now },
    });
    if (count !== 1) return null;
    return (await prisma.passwordResetToken.findUnique({ where: { tokenHash } }))!.userId;
  },
  async invalidateForUser(userId) {
    await prisma.passwordResetToken.deleteMany({ where: { userId } });
  },
};
```

### 5.4 Shared-file requests (`server.ts`, dependencies)

**Passwords can reach the server log.** On malformed JSON, the error handler in `server.ts` prints the error object, which contains the raw request body (verified). It also answers 500 instead of 400. Suggested first lines of that handler (not applied or tested):

```ts
const status = (err as { status?: number }).status;
if (status && status < 500) {
  res.status(status).json({ success: false, message: 'Invalid request body', error: { code: 'BAD_REQUEST', details: {} } });
  return;
}
```

**Rate limiting** is missing on login and will be on register and reset. Proposed: add `express-rate-limit`, then apply to the `/auth/login`, `/auth/register`, `/auth/change-password`, `/auth/forgot-password` and `/auth/reset-password` routes:

```ts
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 });
```

A college network often shares one public IP, so tune the limit, or key it by IP and email.

## 6. Member 1 handoff

- Store the token as today (`localStorage['codesail-token']`); `api()` already sends the header.
- Profile page: load with `GET /auth/me`, save with `PATCH /auth/me` (sections 4.3 and 4.4).
- **Editable:** `name`, `department`. **Read-only:** `id`, `email`, `role`, `batchId`. Password only through 4.5.
- Send only the documented fields. Extras such as `confirmPassword` cause a 400.
- After saving a profile, update `localStorage['codesail-user']` from the response. The name inside the JWT stays old until the next login, so read the name from `/auth/me`.
- On 401, clear the token and go to the login page. On 400 `VALIDATION_ERROR`, show `error.details.fieldErrors`.
- `PATCH /auth/me` returns 404 until Member 4 registers it.
- Pages still needed: registration, change password, and (later) forgot and reset password. The planned reset link is `/reset-password?token=...`.
- Observed in the current frontend: `App.tsx` shows hardcoded demo users and has no route guard, `/student/profile` is a placeholder, and `Login.tsx` pre-fills a seeded password.

## 7. Email delivery (PENDING)

No provider or credentials exist. Once one is chosen:

1. Add variables such as `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM` and `PASSWORD_RESET_URL` to `env.ts`.
2. Implement `ResetMailer.sendPasswordReset` (never log the token).
3. At startup call `configurePasswordReset({ store: prismaResetTokenStore, mailer })`.

## 8. Security report

- **Passwords:** bcrypt, cost 12, asynchronous. Never returned or logged by the auth code (but see 5.4 for malformed JSON).
- **JWT:** HS256 only, secret from `JWT_SECRET` (16 characters minimum, no fallback), 8 hour expiry, identity claims and `exp` required. Payload unchanged, so existing tokens and the execution WebSocket keep working.
- **Roles:** registration always assigns `STUDENT`; profile update cannot write `role`.
- **Profile ownership:** the user id comes only from the verified token. Strict schemas plus an explicit column list prevent mass assignment.
- **Reset tokens:** 256 random bits, SHA-256 stored, 15 minute expiry, single use, replaced on a new request, cancelled on password change.

Remaining risks:

- A password change or reset does **not** revoke JWTs already issued; they work until they expire (up to 8 hours). A role change or account deletion is likewise not reflected in the token.
- No rate limiting.
- No email verification or institutional-domain restriction: anyone can register with any address.
- Registration reveals whether an email is taken (409).
- Seed passwords are committed in `seed.ts`. Do not use them in a deployed system.
- `npm audit --omit=dev` reports 4 high-severity advisories under the Prisma tooling (`deepmerge-ts`, `effect`). The offered fix is a major Prisma upgrade, which was not done.

## 9. Test report

Run on Windows, Node 24.12, against a temporary local PostgreSQL with the existing migration applied. The new routes were mounted in a test app exactly as in 5.2, together with the real router.

Commands executed (from `codesail-backend`):

```
npm ci
npx prisma generate
npm run build
npx prisma migrate deploy        (test database)
npm run db:seed                  (test database)
npm test                         (with TEST_DATABASE_URL)
npx prisma validate
npx tsc --ignoreConfig --noEmit ... tests/auth/*.ts   (type check of tests)
npm audit --omit=dev
```

Result: build PASS, type check PASS, 48 of 48 tests PASS.

| Scenario | Expected | Actual | Result |
|---|---|---|---|
| Valid registration | 201, safe fields, `STUDENT` | same | PASS |
| Stored password | bcrypt `$2…$12$`, no plaintext | same | PASS |
| Duplicate email, any case | 409 | 409 | PASS |
| Two concurrent registrations | one 201, one 409 | same | PASS |
| Invalid email, missing fields, weak password, wrong types | 400 | 400 | PASS |
| Register as `ADMIN` | 400, no account | same | PASS |
| Register as `FACULTY` | 400, no account | same | PASS |
| Login | 200, unchanged shape, 8 h token | same | PASS |
| Login with different email case | 200 | 200 | PASS |
| Older account stored with capitals | 200 | 200 | PASS |
| Wrong password vs unknown account | identical 401 | identical | PASS |
| Missing or malformed credentials | 400 | 400 | PASS |
| Database failure during login | 500, no detail in response or log | same | PASS |
| Fetch current user | 200, no hash | same | PASS |
| Missing, garbage or expired token on protected routes | 401 | 401 | PASS |
| Update name and clear department | 200, persisted | same | PASS |
| Update `role`, `email`, `id`, `batchId`, password fields | 400, row unchanged | same | PASS |
| Modify another user's profile | other row unchanged | unchanged | PASS |
| Wrong current password | 400 | 400 | PASS |
| Weak or unchanged new password | 400 | 400 | PASS |
| Successful change | new hash; old fails, new works | same | PASS |
| Old token after change (known limitation) | still accepted | accepted | PASS |
| Student on admin and faculty routes | 403 | 403 | PASS |
| Role after those attempts | `STUDENT` | `STUDENT` | PASS |
| Token of a deleted account | 404 | 404 | PASS |
| Reset not configured, known and unknown | identical 503 | identical | PASS |
| Reset request, known and unknown | identical 200, one mail, no token in response | same | PASS |
| Token storage | hash only, 32 random bytes | same | PASS |
| Invalid reset token | 400 | 400 | PASS |
| Expired reset token | 400, old password works | same | PASS |
| Earlier link after a new request | 400 | 400 | PASS |
| Weak password with a valid token | 400, token still usable | same | PASS |
| Successful reset, then reuse | new works, old fails, reuse 400 | same | PASS |
| Link after a password change | 400 | 400 | PASS |
| Valid token in middleware | passes, identity only | same | PASS |
| Missing token, non-Bearer scheme | 401 `UNAUTHORIZED` | same | PASS |
| Malformed, wrong signature, expired, no expiry, `alg: none`, HS512, unknown role, missing id (8 tests) | 401 `INVALID_TOKEN` | same | PASS |
| Error thrown by a later handler | not reported as bad token | same | PASS |
| `requireRole` | 401 / 403 / pass | same | PASS |
| Name and email normalisation | trimmed, lowercased | same | PASS |
| Weak and over-72-byte passwords | rejected | rejected | PASS |
| Empty or unknown-field profile body | rejected | rejected | PASS |

The reset tests use an in-memory store and a fake mailer. They check the logic, not real storage or delivery.

Regression against the built server and real router, before and after:

| Check | Result |
|---|---|
| Valid login, wrong password, unknown email, JWT claims and expiry, `/auth/me`, 401 and 403 cases | identical, PASS |
| Login with missing fields; login with capitalised email | changed as intended, PASS |
| Execution WebSocket accepts a login token and rejects a bad one | PASS |

| Not run | Status |
|---|---|
| Real email delivery | BLOCKED: no provider |
| Database-backed reset tokens | BLOCKED: no table |
| New routes on the real server | BLOCKED: awaiting registration |
| Code execution tests (root `npm test`) | BLOCKED: Docker was not running; execution code untouched |
| Lint | none configured |
| Frontend build | not run; frontend untouched |

To run the tests (PowerShell; use a disposable database, never your development one):

```powershell
$env:TEST_DATABASE_URL = "postgresql://USER:PASSWORD@localhost:5432/codesail_test"
$env:DATABASE_URL = $env:TEST_DATABASE_URL; npx prisma migrate deploy
npm test
```

Without `TEST_DATABASE_URL`, the database tests are skipped and marked BLOCKED.

## 10. Manual testing with Postman

Setup: `.env` with `DATABASE_URL` and `JWT_SECRET`, then `npx prisma migrate deploy`, `npm run db:seed`, `npm run dev`. Create a Postman variable `base` = `http://localhost:4000/api`. Send bodies as raw JSON.

Works today:

1. `POST {{base}}/auth/login` with `{"email":"student@codesail.com","password":"Student@123"}`. In the Tests tab add `pm.collectionVariables.set("token", pm.response.json().data.token);`. Expect 200.
2. `GET {{base}}/auth/me`, Authorization type Bearer Token = `{{token}}`. Expect 200. Remove the token: 401.
3. `GET {{base}}/users` with the student token. Expect 403.

After Member 4 registers the routes:

4. `POST {{base}}/auth/register` with `{"name":"Test Student","email":"test@example.com","password":"Passw0rdOk"}`. Expect 201; repeat: 409. Add `"role":"ADMIN"`: 400.
5. Log in as that student (step 1).
6. `PATCH {{base}}/auth/me` with `{"name":"New Name"}`: 200. With `{"role":"ADMIN"}`: 400.
7. `POST {{base}}/auth/change-password` with `{"currentPassword":"Passw0rdOk","newPassword":"N3wPassword"}`: 200. Old password login: 401; new: 200.
8. `POST {{base}}/auth/forgot-password` with `{"email":"test@example.com"}`: 503 until section 7 is done.

## 11. Pending integrations

| Needs | From |
|---|---|
| Register five routes | Member 4 |
| Fix `/batches` and the other items in 5.1 | Member 4 |
| `PasswordResetToken` model and migration | Member 4, then the store is added to the auth module |
| Email provider and credentials | Team decision |
| Registration, profile, password and reset pages; route guards | Member 1 (guards: whoever owns `App.tsx`) |
| `server.ts` error handler; rate limiting | Owner of shared files |
