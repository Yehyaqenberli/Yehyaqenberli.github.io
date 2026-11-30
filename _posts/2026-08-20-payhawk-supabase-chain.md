---
layout: post
title: "Chaining Supabase Misconfigurations: JWT Signature Bypass + RLS Leak at Payhawk"
date: 2026-08-20
tags: [supabase, jwt, rls, fintech, bug-bounty]
description: "How two Supabase misconfigurations created a chain attack at Payhawk, a European corporate-card fintech."
---

Two misconfigurations in separate Supabase projects at Payhawk created a chain attack:

1. **JWT signature not verified** — Edge Functions trusted token claims without validating the cryptographic signature
2. **Row-Level Security disabled** — Employee tables readable with the public anon key

Combined: unauthenticated attacker → employee directory → potential executive impersonation → access to confidential HR endpoints.

| Finding | CVSS 3.1 | Vector | Impact |
|---------|----------|--------|--------|
| JWT signature bypass (CWE-347) | 9.1 Critical | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | Account takeover via email claim |
| PostgREST RLS absent (CWE-862) | 7.5 High | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | Employee directory leak |

---

## Background

Payhawk is a European fintech offering corporate cards and expense management. During authorized security research under their Vulnerability Disclosure Policy, I examined their Supabase-based internal tools.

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

Because the signature is never checked, any token is accepted — including one with `alg: none` and an empty signature segment:

```http
Authorization: Bearer eyJhbGciOiJub25lIn0.eyJlbWFpbCI6ImNlb0B0YXJnZXQuY29tIn0.
```

The third segment is empty. The server accepts it, and the `email` claim becomes fully attacker-controlled.

### Confirmed Impact

Data exposure was confirmed via live requests (counts and schema only; no personal data reproduced):

- Confidential HR endpoints returned data when called with a forged token
- Authorization checks passed for executive-level email addresses
- Multiple internal endpoints were accessible

**Potential impact** (not demonstrated by an executed write): during an open review period, an attacker could potentially access or modify compensation data.

---

## Finding 2: PostgREST Tables Readable Without Authentication

### The Vulnerability

Row-Level Security (RLS) was not enabled on employee tables. The public `anon` key (embedded in their frontend JS) granted read access to the entire directory.

### The Attack

```bash
curl "https://PROJECT.supabase.co/rest/v1/TABLE?select=*" \
  -H "apikey: $ANON_KEY" \
  -H "Authorization: Bearer $ANON_KEY" \
  -H "Prefer: count=exact"
```

The `content-range` header reveals the total record count. Full table contents are returned.

### Confirmed Impact

- Employee names, emails, job titles, and reporting hierarchy exposed
- Data provides input for Finding 1's impersonation attack

---

## The Chain

**Step 1 — RLS Leak:** Query the unprotected employee table → extract corporate email addresses.

**Step 2 — JWT Bypass:** Forge a token with an executive's email → call privileged HR endpoints.

An attacker needs zero prior knowledge of Payhawk staff. The directory leak provides everything needed for the impersonation attack.

---

## Root Cause Analysis

| Issue | Cause | Fix |
|-------|-------|-----|
| JWT signature bypass | `verify_jwt` disabled or bypassed via `jwtDecode()` | Re-enable `verify_jwt = true`; use `supabase.auth.getUser()` |
| RLS absent | Tables created without row-level policies | `ALTER TABLE x ENABLE ROW LEVEL SECURITY;` with appropriate policies |

---

## Timeline

| Date | Event |
|------|-------|
| Aug 4, 2026 | Vulnerabilities discovered and verified against production |
| Aug 5, 2026 | Report submitted to security@payhawk.com |
| Aug 6, 2026 | Acknowledged by Payhawk Security Team |
| Aug 19, 2026 | Payhawk confirmed the findings and confirmed mitigation |

---

## Lessons for Supabase Users

1. **Prefer `supabase.auth.getUser()`** over manually decoding JWTs — it verifies the signature server-side. For lower latency, use `getClaims()` with an asymmetric signing key.
2. **Audit `verify_jwt` settings** on every Edge Function — the default is `true`, but it can be disabled per function.
3. **Enable RLS on every table** and test access with the `anon` key, not just the `service` key — internal tools get exposed too.
4. **Chain thinking** — one leak enables another; fix both.

---

## Disclosure

- Coordinated disclosure under Payhawk's [Vulnerability Disclosure Policy](https://payhawk.com/security/disclosure)
- Payhawk's policy permits public disclosure once they have confirmed mitigation; they confirmed mitigation in writing on Aug 19, 2026
- No personal data reproduced; all retrieved data was deleted
- Payhawk does not operate a paid bounty but offered a token of appreciation

---

*Thanks to Payhawk Security Team for professional handling and quick remediation.*
