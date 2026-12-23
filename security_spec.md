# Security Specification (Firestore Rules)

## 1. Data Invariants
1. **Default-deny safety net**: Every path not explicitly matched is denied for both reads and writes.
2. **Verified identity**: Every read/write on user-owned documents requires `request.auth != null`, `request.auth.token.email_verified == true`, and matching `uid`.
3. **Split PII isolation**: Email addresses live solely at `/users/{userId}/private/info` and are readable/writable only by `userId == request.auth.uid`. Non-PII profile fields live at `/users/{userId}/profile/info`, also scoped to the owner.
4. **No self-assigned privilege**: `role` is restricted to `'user'` on creation and immutable on update.
5. **Immutable ownership & strict timestamps**: `uid`, `ownerId`, and `createdAt` cannot change after creation; `createdAt` and `updatedAt` must equal `request.time`.
6. **Parent consistency**: Creating a `/translations/{translationId}` record requires that `/users/{request.auth.uid}/profile/info` already exists.
7. **Strict schema & bounded payloads**: Every create checks `hasAll` and `hasOnly`, every update begins with `isValid[Entity](incoming())` and uses `diff(existing()).affectedKeys().hasOnly(...)`, and every string and number is bounded.
8. **Secure list queries**: `allow list` on `/translations` enforces `resource.data.ownerId == request.auth.uid`.

## 2. The "Dirty Dozen" Attack Payloads
1. **Unauthenticated read of `/users/alice/private/info`**: No `auth` -> DENIED.
2. **Unverified email spoofing**: `auth.uid = 'alice'`, `email_verified = false` writing `/users/alice/profile/info` -> DENIED.
3. **Cross-user PII read**: `auth.uid = 'bob'` reading `/users/alice/private/info` -> DENIED.
4. **Self-assigned admin role**: Create `/users/alice/profile/info` with `role: 'admin'` -> DENIED.
5. **Shadow field on create**: Create `/users/alice/profile/info` with extra field `isPremium: true` -> DENIED.
6. **Shadow field on update**: Update `/users/alice/profile/info` adding `role: 'admin'` -> DENIED.
7. **Invalid path ID poisoning**: Write `/translations/a'.repeat(200)` or `/translations/bad$id` -> DENIED.
8. **Client-spoofed timestamp**: Create `/translations/t1` with `createdAt: new Date(0)` instead of `serverTimestamp()` -> DENIED.
9. **Owner spoofing**: `auth.uid = 'bob'` creating `/translations/t1` with `ownerId: 'alice'` -> DENIED.
10. **Orphaned translation record**: Create `/translations/t1` before `/users/{uid}/profile/info` exists -> DENIED.
11. **Oversized string poisoning**: Create `/translations/t1` with `title` of length `500` (> 300) -> DENIED.
12. **Blanket list query scraping**: `auth.uid = 'bob'` listing `/translations` without `where('ownerId', '==', 'bob')` -> DENIED.
