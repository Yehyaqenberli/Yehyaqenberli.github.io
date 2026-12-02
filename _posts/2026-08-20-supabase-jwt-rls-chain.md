---
layout: post
title: "Chaining Supabase Misconfigurations: JWT Signature Bypass + RLS Leak"
date: 2026-08-20
tags: [supabase, jwt, rls, bug-bounty]
description: "How two Supabase misconfigurations created a chain attack at a European fintech platform."
---

Two misconfigurations in separate Supabase projects at a European fintech created a chain attack:

1. **JWT signature not verified** — Edge Functions trusted token claims without validating the cryptographic signature
2. **Row-Level Security disabled** — Database tables readable with the public anon key

Combined: unauthenticated attacker → data leak → potential privilege escalation.

| Finding | CVSS 3.1 | Vector |
|---------|----------|--------|
| JWT signature bypass (CWE-347) | 9.1 Critical | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| PostgREST RLS absent (CWE-862) | 7.5 High | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |

---

## Finding 1: JWT Signature Not Verified

### The Vulnerability

Supabase Edge Functions verify JWT signatures by default (`verify_jwt = true`). For the affected functions, this check was either disabled or bypassed via manual token decoding.

The two-part root cause:

1. **Platform check disabled/bypassed** — Functions used `jwtDecode()` instead of the SDK's signature-validating methods
2. **Authorization trusted unverified claims** — The `email` claim from the unverified token drove access decisions

```javascript
// VULNERABLE — decodes without verifying signature
const payload = jwtDecode(token);
const userEmail = payload.email;  // Attacker-controlled

// SECURE — verifies signature server-side
const { data: { user } } = await supabase.auth.getUser(token);
```

### The Attack

Because the signature is never checked, any token is accepted — including one with `alg: none` and an empty signature segment. The `email` claim becomes fully attacker-controlled.

### Impact

- Authorization decisions derived from unverified token claims
- Privileged access achievable via email claim manipulation
- Confidential endpoints accessible

---

## Finding 2: PostgREST Tables Readable Without Authentication

### The Vulnerability

Row-Level Security (RLS) was not enabled on certain tables. The public `anon` key granted read access.

### The Attack

```bash
curl "https://PROJECT.supabase.co/rest/v1/TABLE?select=*" \
  -H "apikey: $ANON_KEY" \
  -H "Authorization: Bearer $ANON_KEY" \
  -H "Prefer: count=exact"
```

The `content-range` header reveals the total record count. Full table contents are returned.

### Impact

- Sensitive data exposed to unauthenticated requests
- Data provides input for Finding 1's attack

---

## The Chain

**Step 1 — RLS Leak:** Query unprotected tables → extract data that can be used for privilege escalation.

**Step 2 — JWT Bypass:** Forge a token with attacker-controlled claims → access privileged endpoints.

---

## Root Cause Analysis

| Issue | Cause | Fix |
|-------|-------|-----|
| JWT signature bypass | `verify_jwt` disabled or bypassed via `jwtDecode()` | Re-enable `verify_jwt = true`; use `supabase.auth.getUser()` |
| RLS absent | Tables created without row-level policies | `ALTER TABLE x ENABLE ROW LEVEL SECURITY;` with appropriate policies |

---

## Lessons for Supabase Users

1. **Prefer `supabase.auth.getUser()`** over manually decoding JWTs — it verifies the signature server-side. For lower latency, use `getClaims()` with an asymmetric signing key.
2. **Audit `verify_jwt` settings** on every Edge Function — the default is `true`, but it can be disabled per function.
3. **Enable RLS on every table** and test access with the `anon` key, not just the `service` key.
4. **Chain thinking** — one leak enables another; fix both.

---

## Disclosure

Coordinated disclosure under the company's Vulnerability Disclosure Policy. Published after fix confirmation.

---

*Thanks to the security team for professional handling and quick remediation.*
