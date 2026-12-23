import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Static verification spec covering the "Dirty Dozen" invariants in security_spec.md
 * against DRAFT_firestore.rules / firestore.rules without requiring a running emulator.
 */
describe('Firestore security rules static audit', () => {
  const rulesPath = fs.existsSync(path.resolve(process.cwd(), 'firestore.rules'))
    ? path.resolve(process.cwd(), 'firestore.rules')
    : path.resolve(process.cwd(), 'DRAFT_firestore.rules');
  const rules = fs.readFileSync(rulesPath, 'utf-8');

  it('uses rules_version 2 and starts with a default-deny catch-all', () => {
    expect(rules).toContain("rules_version = '2';");
    expect(rules).toMatch(/match \/\{document=\*\*\}\s*\{\s*allow read, write: if false;\s*\}/);
  });

  it('enforces verified email identity and path ID hardening', () => {
    expect(rules).toContain('request.auth.token.email_verified == true');
    expect(rules).toContain("id.matches('^[a-zA-Z0-9_\\\\-]+$')");
    expect(rules).toContain('isValidId(userId)');
    expect(rules).toContain('isValidId(translationId)');
  });

  it('isolates PII email in /users/{userId}/private/{docId} and locks role to user', () => {
    expect(rules).toContain('match /users/{userId}/private/{docId}');
    expect(rules).toContain("return role == 'user';");
    expect(rules).toContain('incoming().role == existing().role');
    expect(rules).toContain('incoming().email == request.auth.token.email');
  });

  it('enforces strict keys, timestamps, parent existence, and owner-scoped list queries', () => {
    expect(rules).toContain('incoming().keys().hasAll(');
    expect(rules).toContain('incoming().keys().hasOnly(');
    expect(rules).toContain('incoming().diff(existing()).affectedKeys().hasOnly(');
    expect(rules).toContain('incoming().createdAt == request.time');
    expect(rules).toContain('incoming().updatedAt == request.time');
    expect(rules).toContain('exists(/databases/$(database)/documents/users/$(request.auth.uid)/profile/info)');
    expect(rules).toContain('allow list: if isSignedIn() && isVerifiedUser() && existing().ownerId == request.auth.uid;');
  });
});
