# Auth Frontend Integration Guide (ApplyTrack Backend)

This document describes the authentication system implemented in the backend so a frontend can integrate it safely and predictably.

> Source of truth: `src/auth/*`, `src/users/*`, `src/main.ts`, `prisma/schema.prisma`.

## 1. Base URLs / Runtime

- API base URL (local): `http://localhost:5000/api/v1`
- Swagger UI: `http://localhost:5000/api/v1/docs`
- Global prefix: `api/v1` (all routes below are relative to this prefix).
- Auth routes: `/auth/*`

### CORS / cookies
Backend CORS (`src/main.ts`):
- `origin`: `FRONTEND_URL` env (default `http://localhost:3000`) — must match frontend origin exactly
- `credentials: true`
- methods: `GET, POST, PATCH, PUT, DELETE, OPTIONS`
- allowed headers: `Content-Type, Accept, Authorization, X-CSRF-Token, X-Clerk-Token`

**Frontend must send credentials** on auth requests so refresh/CSRF cookies work:
- `fetch`: `credentials: 'include'`
- Axios: `withCredentials: true`

### Env notes (frontend-relevant)
- `FRONTEND_URL` must match the frontend origin (CORS + Clerk `authorizedParties`).
- `JWT_ACCESS_EXPIRES` default `15m`; `JWT_REFRESH_EXPIRES` default `7d`.
- In production cookies are `Secure` (HTTPS required). Behind a proxy/LB set `TRUST_PROXY`.

## 2. Auth Model Overview

The backend supports **two auth methods** that resolve to the same internal user:

1. **Password auth (ApplyTrack native)**
   - Signup with email/password -> verify email OTP -> login.
   - Backend issues an ApplyTrack JWT access token + refresh-token session.
2. **Clerk auth (external identity)**
   - Frontend authenticates with Clerk.
   - Frontend sends Clerk session token as `Authorization: Bearer <clerk_token>`.
   - Backend verifies the Clerk token and resolves/creates the internal user.

A single internal user can have linked auth methods (`CLERK`, `PASSWORD`). Account linking is explicit (no automatic email-based merge).

### Token types
| Token | Where used | Lifetime / notes |
|---|---|---|
| ApplyTrack access token (JWT) | `Authorization: Bearer <token>` for protected API calls | Short-lived (`JWT_ACCESS_EXPIRES`, default 15 min). `iss=applytrack`, `aud=applytrack-api`, `typ=access`, `authMethod=PASSWORD`. |
| ApplyTrack refresh token (opaque) | Refresh/logout/session rotation | Long-lived (`JWT_REFRESH_EXPIRES`, default 7 days). Stored server-side as hash; rotated on refresh; reuse revokes the whole family. |
| CSRF token (opaque) | `X-CSRF-Token` header for cookie-authenticated state-changing requests | Same lifetime as refresh cookie; double-submit pattern. |
| Clerk session token | `Authorization: Bearer <clerk_token>` (or `X-Clerk-Token` for link-clerk) | Managed/issued by Clerk; verified by backend. |

### ApplyTrack access token payload
```json
{
  "sub": "<internal_user_id>",
  "authMethod": "PASSWORD",
  "sid": "<refresh_token_family_id>",
  "typ": "access",
  "iss": "applytrack",
  "aud": "applytrack-api"
}
```

## 3. Cookie Behavior (important)

On successful **login** and **refresh**, backend sets cookies **and** returns tokens in JSON.

| Cookie | HttpOnly | Path | SameSite | Secure | Purpose |
|---|---:|---|---|---:|---|
| `applytrack_refresh` | Yes | `/api/v1/auth` | Strict | `true` in production | Refresh token (ambient credential) |
| `applytrack_csrf` | No | `/` | Strict | `true` in production | CSRF double-submit value (readable by frontend JS) |

### CSRF rule
For **state-changing** requests where the `applytrack_refresh` cookie is present, backend requires:
- header `X-CSRF-Token: <value of applytrack_csrf cookie>`

If there is **no** refresh cookie (token/body-only mode), CSRF header is not required.

Endpoints that enforce CSRF when cookie auth is used: `POST /auth/refresh`, `POST /auth/logout`, `POST /auth/logout-all`, `POST /auth/change-password`, `POST /auth/link-password`, `POST /auth/link-clerk`.

## 4. Standard Response / Error Shapes

### Error (NestJS default)
```json
{
  "statusCode": 400,
  "message": "...",
  "error": "Bad Request"
}
```
Validation errors (`ValidationPipe`: whitelist + transform) may return `message` as an array:
```json
{
  "statusCode": 400,
  "message": ["email must be an email"],
  "error": "Bad Request"
}
```

Common statuses: `400` invalid input/OTP/reset grant, `401` missing/invalid/expired token or bad credentials, `403` forbidden (CSRF/eligibility), `404` not found, `409` conflict, `429` rate limit / OTP resend cooldown.

## 5. Frontend-Facing Data Models

### SafeUser
Returned by auth/user endpoints (never includes password/hash/secrets):
```json
{
  "id": "uuid",
  "clerkId": "clerk_user_id_or_null",
  "name": "Jane Doe",
  "email": "user@example.com",
  "emailVerified": true,
  "isActive": true,
  "createdAt": "2026-01-01T00:00:00.000Z",
  "updatedAt": "2026-01-01T00:00:00.000Z"
}
```

### Auth session payload (login/refresh)
```json
{
  "accessToken": "<jwt>",
  "refreshToken": "<opaque>",
  "csrfToken": "<opaque>",
  "user": { /* SafeUser */ }
}
```
The same refresh/csrf tokens are also set as cookies.

## 6. Password / OTP Rules

### Password policy
- 12-128 characters
- at least 1 lowercase, 1 uppercase, 1 number, 1 special character
- must not contain the user's name or email (when available; case-insensitive, >= 4 chars)

Message: `Password must be 12-128 characters and include uppercase, lowercase, number and special character`

### Email / OTP
- Email is trimmed and lowercased by DTO.
- OTP is a 6-digit code (`^\d{6}$`).
- OTP TTL: 5 minutes. Max verification attempts: 5.
- Resend cooldown: 60 seconds (enforced by endpoint; may return `429`).

## 7. Endpoint Reference

All endpoints below are under `/api/v1`. "Protected" means `Authorization: Bearer <applytrack_access_token | clerk_session_token>` accepted by `UnifiedAuthGuard` (unless noted).

### 7.1 Signup (password)
`POST /auth/signup` (public) — 5 req / 1 hr per IP+email
```json
// body
{ "name": "Jane Doe", "email": "user@example.com", "password": "Str0ng!Passphrase" }
```
`201`:
```json
{ "message": "Account created. Please verify your email.", "user": { /* SafeUser */ } }
```
Notes: creates user + PASSWORD identity + sends verification OTP email. Does **not** log in. `409` if email exists.

### 7.2 Verify email OTP
`POST /auth/verify-email` (public) — 10 / 15 min per IP+email
```json
{ "email": "user@example.com", "otp": "123456" }
```
`200`: `{ "message": "Email verified successfully", "user": { /* SafeUser */ } }`  
`400` invalid/expired code.

### 7.3 Resend verification OTP
`POST /auth/resend-otp` (public) — 5 / 15 min per IP+email
```json
{ "email": "user@example.com" }
```
`200` (generic, anti-enumeration): `{ "message": "If a verification is pending, a new code has been sent." }`  
`429` possible during cooldown.

### 7.4 Login (password)
`POST /auth/login` (public) — 8 / 15 min per IP+email
```json
{ "email": "user@example.com", "password": "Str0ng!Passphrase" }
```
`200`: session payload + auth cookies set.
```json
{ "accessToken": "<jwt>", "refreshToken": "<opaque>", "csrfToken": "<opaque>", "user": { /* SafeUser */ } }
```
`401` `Invalid email or password` (generic; also for inactive/unverified/missing-password cases).

### 7.5 Forgot password (request OTP)
`POST /auth/forgot-password` (public) — 5 / 15 min per IP+email
```json
{ "email": "user@example.com" }
```
`200` (generic): `{ "message": "If an account exists, a password reset code has been sent." }`

### 7.6 Verify reset OTP -> get reset grant
`POST /auth/verify-reset-otp` (public) — 10 / 15 min per IP+email
```json
{ "email": "user@example.com", "otp": "123456" }
```
`200`:
```json
{ "resetGrant": "<single-use-token>", "expiresAt": "2026-01-01T00:10:00.000Z" }
```
Grant is single-use, expires in 10 minutes. `400` invalid/expired code.

### 7.7 Reset password
`POST /auth/reset-password` (public) — 8 / 15 min per IP
```json
{ "resetGrant": "<token-from-verify-reset-otp>", "newPassword": "N3w!StrongPassphrase" }
```
`200`: `{ "message": "Password has been reset. Please sign in with your new password." }`  
Side effects: password updated, refresh tokens revoked, reset grant consumed, auth cookies cleared. `400` invalid/expired grant or weak password.

### 7.8 Refresh session
`POST /auth/refresh` (public endpoint, but needs valid refresh token; CSRF required when cookie present) — 30 / 15 min per IP
- CSRF: required when `applytrack_refresh` cookie is present (`X-CSRF-Token` must match `applytrack_csrf`).
- Body (optional when cookie present): `{ "refreshToken": "<opaque-refresh-token>" }`

`200`: new session payload + rotated cookies set.  
`401` invalid/expired/reused refresh token. `403` invalid CSRF token.

**Important:** refresh token rotation is enforced. Reuse of an old/rotated/revoked refresh token revokes the entire token family.

### 7.9 Logout (current session)
`POST /auth/logout` — 20 / 15 min per IP
- CSRF required when refresh cookie is present.
- Body optional: `{ "refreshToken": "<opaque-refresh-token>" }`
- Revokes the refresh session (by refresh token, or by access-token session id if available) and clears cookies.

`200`: `{ "message": "Logged out successfully" }`

### 7.10 Logout all devices
`POST /auth/logout-all` (protected) — 10 / 15 min per IP
- CSRF required when refresh cookie is present.
`200`: `{ "message": "Logged out from all devices" }`  
Side effects: revokes all refresh-token sessions for the user, clears auth cookies.

### 7.11 Change password
`POST /auth/change-password` (protected) — 8 / 15 min per IP
- Requires a user with PASSWORD auth enabled.
- CSRF required when refresh cookie is present.
```json
{ "currentPassword": "Str0ng!Passphrase", "newPassword": "N3w!StrongPassphrase" }
```
`200`: `{ "message": "Password changed successfully" }`  
Side effects: revokes other refresh sessions (keeps current session family), clears auth cookies. `400` weak/same password; `401` wrong current password; `403` password auth not enabled.

### 7.12 Get current user (auth)
`GET /auth/me` (protected)
`200`:
```json
{
  "id": "uuid",
  "clerkId": null,
  "name": "Jane Doe",
  "email": "user@example.com",
  "emailVerified": true,
  "isActive": true,
  "createdAt": "...",
  "updatedAt": "...",
  "authMethods": ["PASSWORD"]
}
```

### 7.13 Get current user (users resource)
`GET /users/me` (protected) — returns `SafeUser` only (no `authMethods`). Prefer `/auth/me` when frontend needs auth-method info.

### 7.14 Account linking: request link (Clerk -> add password)
`POST /auth/request-account-link` (protected, Clerk-authenticated user) — 5 / 15 min per IP
`200` (generic): `{ "message": "If your account is eligible, a verification code has been sent." }`  
Eligibility: internal user must be active, verified, have `clerkId`, and Clerk primary email must match account email (verified). Sends OTP to account email.

### 7.15 Account linking: set password
`POST /auth/link-password` (protected, Clerk-authenticated user) — 5 / 15 min per IP
- CSRF required when refresh cookie is present.
```json
{ "otp": "123456", "password": "Str0ng!Passphrase" }
```
`200`: `{ "message": "Password authentication has been linked to your account" }`  
Side effects: adds/updates PASSWORD identity, marks email verified, revokes refresh sessions.

### 7.16 Account linking: link Clerk to password account
`POST /auth/link-clerk` (protected, password-authenticated user) — 5 / 15 min per IP
- Auth: `Authorization: Bearer <applytrack_access_token>` (must be a PASSWORD session)
- Required header: `X-Clerk-Token: <clerk_session_token>`
- CSRF required when refresh cookie is present.

`200`: `{ "message": "Clerk authentication has been linked to your account" }`  
Rules: password account must be verified/active and have PASSWORD method; Clerk email must be verified and match account email exactly; Clerk identity must not be linked to another user. Errors: `400` missing header, `401` invalid Clerk token, `403` ineligible/mismatch, `409` already linked.

## 8. Recommended Frontend Flows

### A. Password signup + verification + login
1. `POST /auth/signup`
2. Show OTP entry screen.
3. `POST /auth/verify-email`
4. `POST /auth/login` with `credentials: 'include'`
5. Store `accessToken` in memory (app state). Keep refresh cookie managed by browser.
6. `GET /auth/me` to hydrate user state.

### B. Authenticated API requests
- Send `Authorization: Bearer <accessToken>`.
- For cookie-session state-changing auth endpoints, also send `X-CSRF-Token` from `applytrack_csrf` cookie.

```js
await fetch(`${API}/companies`, {
  credentials: 'include',
  headers: { Authorization: `Bearer ${accessToken}` },
});
```

### C. Silent session restore on app load (cookie mode)
1. On bootstrap, call `POST /auth/refresh` with `credentials: 'include'` and `X-CSRF-Token`.
2. Success -> store returned `accessToken` + `user`.
3. `401/403` -> treat as signed out.

```js
const csrf = getCookie('applytrack_csrf'); // non-HttpOnly
const res = await fetch(`${API}/auth/refresh`, {
  method: 'POST',
  credentials: 'include',
  headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf ?? '' },
  body: JSON.stringify({}),
});
```

### D. Access-token refresh on 401 (recommended)
1. Request fails with `401`.
2. Refresh once (single-flight mutex to avoid parallel refresh storms).
3. If refresh succeeds, retry original request with new access token.
4. If refresh fails, clear local auth state and redirect to login.

### E. Logout
- Current device: `POST /auth/logout` (credentials + CSRF). Clear local access token.
- All devices: `POST /auth/logout-all` (Bearer + credentials + CSRF). Clear local access token.

### F. Forgot password
1. `POST /auth/forgot-password`
2. User enters OTP -> `POST /auth/verify-reset-otp` (store `resetGrant` temporarily in memory)
3. `POST /auth/reset-password`
4. Redirect to login.

### G. Clerk sign-in (frontend uses Clerk SDK)
1. User signs in/up via Clerk UI/SDK.
2. Get Clerk session token (`getToken()`).
3. Call backend protected endpoints with `Authorization: Bearer <clerk_token>`.
4. Call `GET /auth/me` to get internal user + `authMethods`.

### H. Link password to a Clerk account
1. Signed in via Clerk.
2. `POST /auth/request-account-link` (Bearer Clerk token).
3. Submit OTP + new password to `POST /auth/link-password` (include CSRF if cookie present).
4. User can now also log in via password.

### I. Link Clerk to a password account
1. Signed in via password (have ApplyTrack access token).
2. Complete Clerk sign-in in frontend and obtain Clerk session token.
3. Call `POST /auth/link-clerk` with:
   - `Authorization: Bearer <applytrack_access_token>`
   - `X-Clerk-Token: <clerk_session_token>`
   - `X-CSRF-Token` if refresh cookie is present

## 9. Security / Integration Notes

- **Prefer in-memory access token storage** for browser apps (not localStorage). Refresh token is HttpOnly cookie.
- **No automatic email-based account merge**. Linking requires proof (verified Clerk token + OTP/password rules).
- **Generic messages** for login/forgot/resend/link-request to reduce account enumeration.
- **Refresh reuse detection**: reuse of a rotated/revoked refresh token revokes the whole session family.
- **Reset/change password** revokes refresh sessions (change keeps current family; reset revokes all).
- Protected resources: `/auth/me`, `/auth/logout-all`, `/auth/change-password`, `/auth/request-account-link`, `/auth/link-password`, `/auth/link-clerk`, `/users/me`, `/companies/*`.
- If using cookie-based refresh, always include `X-CSRF-Token` on cookie-auth POST endpoints listed above.
- Swagger is available for manual testing at `/api/v1/docs`.

## 10. Quick Endpoint Summary

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/auth/signup` | No | Register password account + send verification OTP |
| POST | `/auth/verify-email` | No | Verify email OTP |
| POST | `/auth/resend-otp` | No | Resend verification OTP |
| POST | `/auth/login` | No | Password login, returns session + sets cookies |
| POST | `/auth/forgot-password` | No | Request reset OTP |
| POST | `/auth/verify-reset-otp` | No | Verify reset OTP, returns reset grant |
| POST | `/auth/reset-password` | No | Consume reset grant, set new password |
| POST | `/auth/refresh` | Refresh token (+CSRF when cookie) | Rotate refresh token, issue new access token |
| POST | `/auth/logout` | Refresh token (+CSRF when cookie) | Revoke current session |
| POST | `/auth/logout-all` | Bearer | Revoke all sessions |
| POST | `/auth/change-password` | Bearer | Change password |
| GET | `/auth/me` | Bearer | Current user + auth methods |
| POST | `/auth/request-account-link` | Bearer (Clerk user) | Send OTP for linking password |
| POST | `/auth/link-password` | Bearer (Clerk user) | Link password using OTP |
| POST | `/auth/link-clerk` | Bearer (password user) + `X-Clerk-Token` | Link Clerk identity |
| GET | `/users/me` | Bearer | Current user profile (SafeUser) |

## 11. Frontend Edge Cases to Handle

- Show neutral/generic success for forgot-password/resend/link-request (no account enumeration).
- Handle `429` for OTP/resend/login/forgot/reset throttling and resend cooldown.
- Handle OTP expiry (5 min) and max attempts (5) with a "request new code" UX.
- After reset/change password, force re-login (backend clears cookies/revokes sessions).
- When using Clerk tokens against backend, ensure the Clerk frontend app matches backend `CLERK_SECRET_KEY`.
- Login/refresh return tokens in JSON and also set cookies; pick one primary strategy (recommended for web: cookie-managed refresh + in-memory access token).
- `UnifiedAuthGuard` routes tokens by `iss`: ApplyTrack-issued tokens are verified as password sessions; other bearer tokens are treated as Clerk tokens. Don't mix them up.
- For Clerk-authenticated users, protected endpoints work with the Clerk bearer token directly (backend resolves/creates the internal user). A PASSWORD identity is required only for password-specific actions (`change-password`, `link-clerk` expects a password-authenticated account). 
