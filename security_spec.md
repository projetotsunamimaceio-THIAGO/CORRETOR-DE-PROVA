# Security Specification — Banco de Gabaritos (`examTemplates`)

## 1. Data Invariants
1. Every document in `/examTemplates/{examId}` MUST belong strictly to `ownerId == request.auth.uid` and can only be read, listed, updated, or deleted by its authenticated, email-verified owner.
2. Document ID `{examId}` MUST match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters.
3. No client-supplied timestamps are trusted: `createdAt == request.time` on creation, `createdAt == existing().createdAt` (immutable) on update, and `updatedAt == request.time` on both create and update.
4. `ownerId` is immutable after creation (`incoming().ownerId == existing().ownerId`).
5. Payload keys are strictly allowlisted (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update) with bounded strings (`title <= 140`, `examCode <= 40`, `discipline <= 80`, `className <= 60`, `notes <= 400`), bounded question list (`1..40` matching `questionCount`), and bounded answer-key map (`1..4` keys subset of `['A', 'B', 'C', 'D']`).

## 2. "Dirty Dozen" Payloads (Must Return `PERMISSION_DENIED`)
1. Unauthenticated read/list/create/update/delete on `/examTemplates/{examId}`.
2. Unverified email user (`email_verified == false`) attempting `create`, `update`, or `delete`.
3. Identity spoofing: `create` with `ownerId != request.auth.uid`.
4. Ownership hijacking: `update` changing `ownerId` to another UID.
5. Cross-tenant `get` or `delete` on another user's `{examId}`.
6. Blanket `list` query without `where('ownerId', '==', request.auth.uid)`.
7. Shadow field injection on `create` or `update` (e.g., extra key `isAdmin: true` or `public: true`).
8. Invalid `{examId}` path poisoning (>128 chars or special characters like `../bad`).
9. Resource poisoning: `title` > 140 chars or `notes` > 400 chars or `questions.size() > 40`.
10. Timestamp tampering: `createdAt` or `updatedAt` set to a forged client timestamp instead of `request.time`, or mutating `createdAt` during `update`.
11. Type/structure poisoning: `questions[0].type` set to `'invalid'`, or `types` containing key `'Z'`.
12. `questionCount` mismatch (`questionCount != questions.size()`).
