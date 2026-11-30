---
layout: post
title: "Chaining Supabase Misconfigurations: JWT Bypass + RLS Leak at a European Fintech"
date: 2026-08-20
tags: [supabase, jwt, rls, fintech, bug-bounty]
description: "How two Supabase misconfigurations created a chain attack at a European fintech platform."
---

Two misconfigurations in separate Supabase projects created a chain attack:
1. **Missing JWT signature verification** in Edge Functions allowed forging tokens as any employee
2. **Missing Row-Level Security** exposed employee records including corporate emails

Combined: unauthenticated attacker → employee directory → executive impersonation → access to confidential HR data.

| Finding | CVSS 3.1 | Impact |
|---------|----------|--------|
| JWT `alg:none` bypass | 9.1 Critical | Account takeover via email claim |
| PostgREST RLS absent | 7.5 High | Employee directory leak |

---

## Background

The target is a European fintech offering corporate cards and expense management. During authorized security research under their VDP, I examined their Supabase-based internal tools.

---

## Finding 1: Edge Functions Accept Unsigned JWTs

### The Vulnerability

Some Edge Functions decoded JWT tokens without verifying signatures. The pattern:

```javascript
// WRONG - just decodes, doesn't verify
const payload = jwtDecode(token);
const userEmail = payload.email;

// CORRECT - verifies signature server-side  
const { data: { user } } = await supabase.auth.getUser(token);
```

### The Attack

When using `jwtDecode()` instead of `supabase.auth.getUser()`, the signature is never checked. An attacker can craft a token with `alg: none` and an empty signature segment:

```
header.payload.
              ^ empty
```

The `email` claim becomes fully attacker-controlled, allowing impersonation of any employee.

### Impact

- Authorization decisions derived from unverified token claims
- Executive-level access achievable with their corporate email
- Confidential HR endpoints accessible (salary data, performance reviews, feedback)

---

## Finding 2: PostgREST Tables Readable Without Authentication

### The Vulnerability

Row-Level Security (RLS) was not enabled on employee tables. The public `anon` key (embedded in their frontend JS) granted read access to the entire employee directory.

### The Attack

```bash
curl "https://PROJECT.supabase.co/rest/v1/TABLE?select=*" \
  -H "apikey: $ANON_KEY" \
  -H "Authorization: Bearer $ANON_KEY" \
  -H "Prefer: count=exact"
```

The `content-range` header reveals the total record count. Full table contents are returned.

### Impact

- Employee names, emails, job titles, and reporting hierarchy exposed
- Internal HR system identifiers leaked
- Data provides input for Finding 1's impersonation attack

---

## The Chain

```
┌─────────────────────────────────────────────────────┐
│  Finding 2: RLS Leak                                │
│  → Corporate emails extracted                       │
└─────────────────────────┬───────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────┐
│  Finding 1: JWT Bypass                              │
│  → Forge token with executive email                 │
│  → Access confidential HR endpoints                 │
└─────────────────────────────────────────────────────┘
```

An attacker needs **zero prior knowledge** of company staff. The directory leak provides everything needed for the impersonation attack.

---

## Root Cause Analysis

| Issue | Cause | Fix |
|-------|-------|-----|
| JWT bypass | `jwtDecode()` instead of `supabase.auth.getUser()` | Set `verify_jwt = true` or use SDK verification |
| RLS absent | Tables created without policies | `ALTER TABLE x ENABLE ROW LEVEL SECURITY;` |

---

## Timeline

| Date | Event |
|------|-------|
| August 2026 | Vulnerabilities discovered and reported |
| August 2026 | Fix confirmed |

---

## Lessons for Supabase Users

1. **Always use `supabase.auth.getUser()`** — it verifies the JWT server-side
2. **Enable RLS on every table** — even internal tools get exposed
3. **Audit `verify_jwt` settings** on all Edge Functions
4. **Chain thinking** — one leak enables another; fix both

---

## Disclosure

- Coordinated disclosure under the company's VDP
- Published after fix confirmation
- No personal data reproduced; all retrieved data deleted

---

*Thanks to the security team for professional handling and quick remediation.*
