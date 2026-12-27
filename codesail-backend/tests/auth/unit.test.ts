import './setup.js';
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Role } from '@prisma/client';
import jwt from 'jsonwebtoken';
import { authenticate, requireRole } from '../../src/middleware/auth.js';
import { registerSchema, updateProfileSchema } from '../../src/validation/authSchemas.js';

const secret = process.env.JWT_SECRET!;
const claims = { id: 'u1', sub: 'u1', email: 'a@b.test', role: Role.STUDENT, name: 'A' };

function run(middleware: Function, req: any) {
  const result = { status: 0, code: '', nextCalled: false, req };
  const res = {
    status(status: number) { result.status = status; return this; },
    json(body: any) { result.code = body.error.code; return this; },
  };
  middleware(req, res, () => { result.nextCalled = true; });
  return result;
}
const bearer = (token: string) => ({ headers: { authorization: `Bearer ${token}` } });

describe('authenticate', () => {
  it('accepts a valid token and attaches only the identity claims', () => {
    const result = run(authenticate, bearer(jwt.sign(claims, secret, { expiresIn: '1h' })));
    assert.equal(result.nextCalled, true);
    assert.deepEqual(result.req.user, { id: 'u1', email: 'a@b.test', role: 'STUDENT', name: 'A' });
  });

  it('rejects a missing token and a non-Bearer scheme', () => {
    for (const headers of [{}, { authorization: 'Basic abc' }]) {
      const result = run(authenticate, { headers });
      assert.deepEqual([result.status, result.code, result.nextCalled], [401, 'UNAUTHORIZED', false]);
    }
  });

  const none = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from(JSON.stringify({ ...claims, exp: 9999999999 })).toString('base64url')}.`;
  const bad: Record<string, string> = {
    malformed: 'abc.def.ghi',
    'wrong signature': jwt.sign(claims, 'some-other-secret-value', { expiresIn: '1h' }),
    expired: jwt.sign({ ...claims, exp: Math.floor(Date.now() / 1000) - 10 }, secret),
    'no expiry': jwt.sign(claims, secret),
    'alg none': none,
    'other algorithm': jwt.sign(claims, secret, { algorithm: 'HS512', expiresIn: '1h' }),
    'unknown role': jwt.sign({ ...claims, role: 'SUPERUSER' }, secret, { expiresIn: '1h' }),
    'missing id': jwt.sign({ email: 'a@b.test', role: 'ADMIN', name: 'A' }, secret, { expiresIn: '1h' }),
  };
  for (const [label, token] of Object.entries(bad)) {
    it(`rejects a token: ${label}`, () => {
      const result = run(authenticate, bearer(token));
      assert.deepEqual([result.status, result.code, result.nextCalled], [401, 'INVALID_TOKEN', false]);
    });
  }

  it('does not turn an error from a later handler into an invalid-token response', () => {
    const req = bearer(jwt.sign(claims, secret, { expiresIn: '1h' }));
    assert.throws(() => authenticate(req as any, {} as any, () => { throw new Error('downstream'); }), /downstream/);
  });
});

describe('requireRole', () => {
  it('returns 401 without a user, 403 for the wrong role, and passes the right one', () => {
    const adminOnly = requireRole(Role.ADMIN);
    assert.equal(run(adminOnly, {}).status, 401);
    assert.equal(run(adminOnly, { user: { role: Role.STUDENT } }).status, 403);
    assert.equal(run(adminOnly, { user: { role: Role.ADMIN } }).nextCalled, true);
  });
});

describe('validation', () => {
  const valid = { name: ' Asha ', email: '  Asha@Example.COM ', password: 'Passw0rdOk' };

  it('normalises name and email', () => {
    const parsed = registerSchema.parse(valid);
    assert.equal(parsed.email, 'asha@example.com');
    assert.equal(parsed.name, 'Asha');
  });

  it('rejects weak or over-long passwords', () => {
    for (const password of ['Ab1', 'alllowercase1', 'ALLUPPERCASE1', 'NoDigitsHere', 'Aa1' + 'é'.repeat(36)]) {
      assert.equal(registerSchema.safeParse({ ...valid, password }).success, false, password);
    }
  });

  it('rejects an empty or unknown-field profile update', () => {
    for (const body of [{}, { role: 'ADMIN' }, { email: 'x@y.com' }, { passwordHash: 'x' }, { batchId: 'b' }, { name: null }]) {
      assert.equal(updateProfileSchema.safeParse(body).success, false, JSON.stringify(body));
    }
  });
});
