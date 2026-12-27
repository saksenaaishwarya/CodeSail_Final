import { databaseSkip } from './setup.js';
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  configurePasswordReset,
  hashResetToken,
  requestPasswordReset,
  type ResetTokenStore,
} from '../../src/services/passwordResetService.js';
import { startApp } from './helpers.js';

// Test doubles for the two missing pieces. They are NOT production code:
// the real store needs Member 4's table, the real mailer needs a provider.
const tokens = new Map<string, { userId: string; expiresAt: Date; used: boolean }>();
const store: ResetTokenStore = {
  async save({ userId, tokenHash, expiresAt }) {
    await this.invalidateForUser(userId);
    tokens.set(tokenHash, { userId, expiresAt, used: false });
  },
  async consume(tokenHash, now) {
    const entry = tokens.get(tokenHash);
    if (!entry || entry.used || entry.expiresAt <= now) return null;
    entry.used = true;
    return entry.userId;
  },
  async invalidateForUser(userId) {
    for (const [hash, entry] of tokens) if (entry.userId === userId) tokens.delete(hash);
  },
};
const outbox: { to: string; token: string }[] = [];
const mailer = { async sendPasswordReset(message: { to: string; token: string }) { outbox.push(message); } };

const password = 'Passw0rdOk';

describe('password reset', { skip: databaseSkip }, () => {
  let app: Awaited<ReturnType<typeof startApp>>;
  let email: string;

  const forgot = (address: string) => app.call('POST', '/auth/forgot-password', { email: address });
  const reset = (token: string, newPassword: string) =>
    app.call('POST', '/auth/reset-password', { token, newPassword });
  const signIn = (secret: string) => app.call('POST', '/auth/login', { email, password: secret });
  const issue = async (now?: Date) => {
    await requestPasswordReset(email, now);
    return outbox.at(-1)!.token;
  };

  before(async () => {
    app = await startApp();
    email = app.email('reset');
    await app.call('POST', '/auth/register', { name: 'Reset User', email, password });
  });
  after(async () => {
    configurePasswordReset(null);
    await app?.close();
  });

  it('answers 503 for every address while storage and email are not configured', async () => {
    const known = await forgot(email);
    assert.equal(known.status, 503);
    assert.equal(known.body.error.code, 'PASSWORD_RESET_UNAVAILABLE');
    assert.deepEqual(known, await forgot(app.email('unknown')));
    assert.equal((await reset('x'.repeat(43), 'N3wPassword')).status, 503);
  });

  it('answers known and unknown addresses identically, without the token', async () => {
    configurePasswordReset({ store, mailer });
    const known = await forgot(email);
    for (let i = 0; i < 100 && outbox.length === 0; i++) await new Promise((r) => setTimeout(r, 20));
    const unknown = await forgot(app.email('unknown'));
    await new Promise((r) => setTimeout(r, 200));

    assert.equal(known.status, 200);
    assert.deepEqual(known, unknown);
    assert.equal(known.body.data, null);
    assert.deepEqual(outbox.map((m) => m.to), [email]);
    assert.doesNotMatch(JSON.stringify(known), new RegExp(outbox[0].token));
  });

  it('stores only a hash of a 256-bit token', () => {
    const { token } = outbox[0];
    assert.equal(Buffer.from(token, 'base64url').length, 32);
    assert.equal(tokens.has(token), false);
    assert.equal(tokens.has(hashResetToken(token)), true);
  });

  it('rejects an invalid token', async () => {
    const response = await reset('x'.repeat(43), 'N3wPassword');
    assert.equal(response.status, 400);
    assert.equal(response.body.error.code, 'INVALID_RESET_TOKEN');
  });

  it('rejects an expired token', async () => {
    const token = await issue(new Date(Date.now() - 16 * 60 * 1000));
    assert.equal((await reset(token, 'N3wPassword')).status, 400);
    assert.equal((await signIn(password)).status, 200);
  });

  it('invalidates the earlier link when a new one is issued', async () => {
    const first = await issue();
    await issue();
    assert.equal((await reset(first, 'N3wPassword')).status, 400);
  });

  it('does not use up the token when the new password is weak', async () => {
    const token = await issue();
    assert.equal((await reset(token, 'weak')).status, 400);
    assert.equal((await reset(token, 'N3wPassword')).status, 200);
    assert.equal((await signIn(password)).status, 401);
    assert.equal((await signIn('N3wPassword')).status, 200);
    assert.equal((await reset(token, 'An0therPassword')).status, 400, 'reused token');
    assert.equal((await signIn('N3wPassword')).status, 200);
  });

  it('cancels outstanding links after a password change', async () => {
    const link = await issue();
    const session = (await signIn('N3wPassword')).body.data.token;
    const body = { currentPassword: 'N3wPassword', newPassword: 'Th1rdPassword' };
    assert.equal((await app.call('POST', '/auth/change-password', body, session)).status, 200);
    assert.equal((await reset(link, 'Hij4ckPassword')).status, 400);
  });
});
