/**
 * Password reset by single-use, expiring token.
 *
 * Two things do not exist in the project yet: a table for the tokens (Member 4
 * owns the schema) and an email provider. Until both are supplied through
 * configurePasswordReset(), the reset endpoints answer 503.
 */
import { createHash, randomBytes } from 'node:crypto';
import { prisma } from '../config/db.js';
import { hashPassword } from '../utils/password.js';
import { AuthError } from './authErrors.js';

export const RESET_TOKEN_TTL_MS = 15 * 60 * 1000;

export interface ResetTokenStore {
  /** Stores a new token and discards any earlier token of the same user. */
  save(record: { userId: string; tokenHash: string; expiresAt: Date }): Promise<void>;
  /** Atomically marks an unused, unexpired token as used. Returns its user id, or null. */
  consume(tokenHash: string, now: Date): Promise<string | null>;
  invalidateForUser(userId: string): Promise<void>;
}

export interface ResetMailer {
  /** Delivers the raw token to the account owner. Implementations must not log it. */
  sendPasswordReset(message: { to: string; name: string; token: string; expiresAt: Date }): Promise<void>;
}

interface ResetDependencies {
  store: ResetTokenStore;
  mailer: ResetMailer;
}

let dependencies: ResetDependencies | null = null;

export function configurePasswordReset(value: ResetDependencies | null) {
  dependencies = value;
}

export function requirePasswordReset(): ResetDependencies {
  if (!dependencies) {
    throw new AuthError(
      503,
      'PASSWORD_RESET_UNAVAILABLE',
      'Password reset is not available yet. Please contact your administrator.',
    );
  }
  return dependencies;
}

// The token has 256 bits of randomness, so a fast hash is enough to store it.
export const hashResetToken = (token: string) => createHash('sha256').update(token).digest('hex');

/** Does nothing for unknown addresses; callers must respond identically either way. */
export async function requestPasswordReset(email: string, now = new Date()) {
  const { store, mailer } = requirePasswordReset();

  const user = await prisma.user.findUnique({ where: { email }, select: { id: true, name: true, email: true } });
  if (!user) return;

  const token = randomBytes(32).toString('base64url');
  const expiresAt = new Date(now.getTime() + RESET_TOKEN_TTL_MS);
  await store.save({ userId: user.id, tokenHash: hashResetToken(token), expiresAt });
  await mailer.sendPasswordReset({ to: user.email, name: user.name, token, expiresAt });
}

export async function resetPassword(token: string, newPassword: string, now = new Date()) {
  const { store } = requirePasswordReset();

  const userId = await store.consume(hashResetToken(token), now);
  if (!userId) throw new AuthError(400, 'INVALID_RESET_TOKEN', 'Reset link is invalid or has expired');

  await prisma.user.update({ where: { id: userId }, data: { passwordHash: await hashPassword(newPassword) } });
}

/** Called after a password change so that an older emailed link stops working. */
export async function invalidateResetTokens(userId: string) {
  await dependencies?.store.invalidateForUser(userId);
}
