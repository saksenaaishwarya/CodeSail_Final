import { databaseSkip } from './setup.js';
import assert from 'node:assert/strict';
import { after, before, describe, it, mock } from 'node:test';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { prisma } from '../../src/config/db.js';
import { startApp } from './helpers.js';

const password = 'Passw0rdOk';

describe('auth API', { skip: databaseSkip }, () => {
  let app: Awaited<ReturnType<typeof startApp>>;
  let email: string;
  let token: string;
  let userId: string;

  const stored = (address: string) => prisma.user.findUnique({ where: { email: address } });
  const register = (body: object) => app.call('POST', '/auth/register', body);
  const signIn = (address: string, secret: string) =>
    app.call('POST', '/auth/login', { email: address, password: secret });

  before(async () => {
    app = await startApp();
    email = app.email('student');
  });
  after(async () => app?.close());

  describe('registration', () => {
    it('creates a student and returns only safe fields', async () => {
      const response = await register({ name: 'Asha', email: ` ${email.toUpperCase()} `, password, department: 'IT' });
      assert.equal(response.status, 201);
      userId = response.body.data.user.id;
      assert.deepEqual(response.body.data.user, {
        id: userId, name: 'Asha', email, role: 'STUDENT', department: 'IT', batchId: null,
      });
      assert.doesNotMatch(JSON.stringify(response.body), /password|\$2[aby]\$/i);
    });

    it('stores a bcrypt hash and never the plaintext', async () => {
      const user = await stored(email);
      assert.match(user!.passwordHash, /^\$2[aby]\$12\$/);
      assert.equal(await bcrypt.compare(password, user!.passwordHash), true);
      assert.doesNotMatch(JSON.stringify(user), new RegExp(password));
    });

    it('rejects a duplicate email, ignoring case', async () => {
      const response = await register({ name: 'Other', email: email.toUpperCase(), password });
      assert.equal(response.status, 409);
      assert.equal(response.body.error.code, 'EMAIL_TAKEN');
    });

    it('lets only one of two concurrent registrations through', async () => {
      const body = { name: 'Twin', email: app.email('twin'), password };
      const responses = await Promise.all([register(body), register(body)]);
      assert.deepEqual(responses.map((r) => r.status).sort(), [201, 409]);
    });

    it('rejects invalid, missing and malformed input', async () => {
      const bodies: unknown[] = [
        { name: 'A B', email: 'not-an-email', password },
        { email: app.email('x'), password },
        { name: 'A B', email: app.email('x'), password: 'weak' },
        {},
        [],
        { name: 5, email: {}, password: true },
      ];
      for (const body of bodies) {
        const response = await register(body as object);
        assert.equal(response.status, 400, JSON.stringify(body));
        assert.equal(response.body.error.code, 'VALIDATION_ERROR');
      }
    });

    for (const role of ['ADMIN', 'FACULTY']) {
      it(`refuses an attempt to register as ${role}`, async () => {
        const address = app.email(role.toLowerCase());
        const response = await register({ name: 'Mallory', email: address, password, role });
        assert.equal(response.status, 400);
        assert.equal(await stored(address), null);
      });
    }
  });

  describe('login', () => {
    it('keeps the response shape and issues an 8 hour token', async () => {
      const response = await signIn(email, password);
      assert.equal(response.status, 200);
      assert.equal(response.body.message, 'Login successful');
      assert.deepEqual(response.body.data.user, { id: userId, email, name: 'Asha', role: 'STUDENT' });
      token = response.body.data.token;
      const claims = jwt.verify(token, process.env.JWT_SECRET!) as jwt.JwtPayload;
      assert.equal(claims.exp! - claims.iat!, 8 * 3600);
      assert.deepEqual(Object.keys(claims).sort(), ['email', 'exp', 'iat', 'id', 'name', 'role', 'sub']);
    });

    it('accepts the email in any case', async () => {
      assert.equal((await signIn(email.toUpperCase(), password)).status, 200);
    });

    it('still accepts an older account stored with capitals', async () => {
      const address = app.email('Legacy.User');
      await prisma.user.create({
        data: { email: address, name: 'Legacy', role: 'STUDENT', passwordHash: await bcrypt.hash(password, 4) },
      });
      assert.equal((await signIn(address, password)).status, 200);
    });

    it('answers a wrong password and an unknown account identically', async () => {
      const wrong = await signIn(email, 'Wr0ngPassword');
      const unknown = await signIn(app.email('nobody'), password);
      assert.equal(wrong.status, 401);
      assert.deepEqual(wrong, unknown);
      assert.equal(wrong.body.message, 'Invalid credentials');
    });

    it('rejects missing and malformed credentials with 400', async () => {
      for (const body of [{}, { email }, { password }, { email: 'x', password }, { email, password: '' }]) {
        assert.equal((await app.call('POST', '/auth/login', body)).status, 400, JSON.stringify(body));
      }
    });

    it('does not leak internal errors to the response or the log', async () => {
      const original = prisma.user.findUnique;
      const logged = mock.method(console, 'error', () => {});
      (prisma.user as any).findUnique = async () => { throw new Error('db-secret-detail'); };
      try {
        const response = await signIn(email, password);
        assert.equal(response.status, 500);
        assert.doesNotMatch(JSON.stringify(response.body), /db-secret-detail/);
        assert.doesNotMatch(JSON.stringify(logged.mock.calls.map((c) => c.arguments)), /db-secret-detail|Passw0rdOk/);
      } finally {
        (prisma.user as any).findUnique = original;
        logged.mock.restore();
      }
    });
  });

  describe('current user and profile', () => {
    it('returns the signed-in account without the hash', async () => {
      const response = await app.call('GET', '/auth/me', undefined, token);
      assert.equal(response.status, 200);
      assert.deepEqual(Object.keys(response.body.data).sort(), ['batchId', 'department', 'email', 'id', 'name', 'role']);
      assert.equal(response.body.data.id, userId);
    });

    it('requires a valid, unexpired token', async () => {
      const expired = jwt.sign(
        { id: userId, email, role: 'STUDENT', name: 'Asha', exp: Math.floor(Date.now() / 1000) - 5 },
        process.env.JWT_SECRET!,
      );
      for (const bad of [undefined, 'garbage', expired]) {
        assert.equal((await app.call('GET', '/auth/me', undefined, bad)).status, 401);
        assert.equal((await app.call('PATCH', '/auth/me', { name: 'Xx' }, bad)).status, 401);
        assert.equal((await app.call('POST', '/auth/change-password', {}, bad)).status, 401);
      }
    });

    it('updates permitted fields and can clear the department', async () => {
      const response = await app.call('PATCH', '/auth/me', { name: ' Asha K ', department: null }, token);
      assert.equal(response.status, 200);
      assert.equal(response.body.data.name, 'Asha K');
      assert.equal(response.body.data.department, null);
      assert.equal((await stored(email))!.name, 'Asha K');
    });

    it('rejects role, identity and password fields, changing nothing', async () => {
      const before = await stored(email);
      for (const extra of [{ role: 'ADMIN' }, { email: app.email('new') }, { id: 'x' }, { batchId: 'b' }, { password: 'N3wPassword' }, { passwordHash: 'x' }]) {
        const response = await app.call('PATCH', '/auth/me', { name: 'Changed', ...extra }, token);
        assert.equal(response.status, 400, JSON.stringify(extra));
      }
      assert.deepEqual(await stored(email), before);
    });

    it("cannot touch another user's profile", async () => {
      const victim = app.email('victim');
      const created = await register({ name: 'Victim', email: victim, password });
      await app.call('PATCH', '/auth/me', { id: created.body.data.user.id, name: 'Hijacked' }, token);
      assert.equal((await stored(victim))!.name, 'Victim');
    });
  });

  describe('change password', () => {
    const change = (currentPassword: string, newPassword: string) =>
      app.call('POST', '/auth/change-password', { currentPassword, newPassword }, token);

    it('rejects a wrong current password with 400, not 401', async () => {
      const response = await change('Wr0ngPassword', 'N3wPassword');
      assert.equal(response.status, 400);
      assert.equal(response.body.error.code, 'INVALID_CURRENT_PASSWORD');
    });

    it('rejects a weak or unchanged new password', async () => {
      assert.equal((await change(password, 'weak')).status, 400);
      assert.equal((await change(password, password)).status, 400);
    });

    it('stores a new hash, after which only the new password works', async () => {
      const before = (await stored(email))!.passwordHash;
      const response = await change(password, 'N3wPassword');
      assert.deepEqual(response.body, { success: true, data: null, message: 'Password changed' });
      const now = (await stored(email))!.passwordHash;
      assert.notEqual(now, before);
      assert.match(now, /^\$2[aby]\$12\$/);
      assert.equal((await signIn(email, password)).status, 401);
      assert.equal((await signIn(email, 'N3wPassword')).status, 200);
    });

    it('documents the limitation: an already issued token stays valid', async () => {
      assert.equal((await app.call('GET', '/auth/me', undefined, token)).status, 200);
    });
  });

  describe('role protection', () => {
    it('blocks a student from the admin and faculty routes already registered', async () => {
      assert.equal((await app.call('GET', '/users', undefined, token)).status, 403);
      assert.equal((await app.call('POST', '/batches', {}, token)).status, 403);
      assert.equal((await app.call('POST', '/questions', {}, token)).status, 403);
      assert.equal((await app.call('POST', '/ai/questions/generate', {}, token)).status, 403);
    });

    it('leaves the role unchanged after every attempt above', async () => {
      assert.equal((await stored(email))!.role, 'STUDENT');
    });
  });

  describe('deleted account', () => {
    it('answers 404 to a token whose user no longer exists', async () => {
      const address = app.email('gone');
      await register({ name: 'Gone', email: address, password });
      const gone = (await signIn(address, password)).body.data.token;
      await prisma.user.delete({ where: { email: address } });
      assert.equal((await app.call('GET', '/auth/me', undefined, gone)).status, 404);
      assert.equal((await app.call('PATCH', '/auth/me', { name: 'Back' }, gone)).status, 404);
      const change = { currentPassword: password, newPassword: 'N3wPassword' };
      assert.equal((await app.call('POST', '/auth/change-password', change, gone)).status, 404);
    });
  });
});
