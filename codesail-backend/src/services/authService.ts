import { Prisma, Role } from '@prisma/client';
import jwt from 'jsonwebtoken';
import { prisma } from '../config/db.js';
import { env } from '../config/env.js';
import { dummyPasswordHash, hashPassword, verifyPassword } from '../utils/password.js';
import type { RegisterInput, UpdateProfileInput } from '../validation/authSchemas.js';
import { AuthError } from './authErrors.js';

/** The only user columns that may leave the server. */
const safeUserSelect = {
  id: true,
  name: true,
  email: true,
  role: true,
  department: true,
  batchId: true,
} satisfies Prisma.UserSelect;

const emailTaken = () => new AuthError(409, 'EMAIL_TAKEN', 'An account with this email already exists');
const accountNotFound = () => new AuthError(404, 'USER_NOT_FOUND', 'Account not found');

const hasPrismaCode = (error: unknown, code: string) =>
  error instanceof Prisma.PrismaClientKnownRequestError && error.code === code;

export async function register(input: RegisterInput) {
  const existing = await prisma.user.findUnique({ where: { email: input.email }, select: { id: true } });
  if (existing) throw emailTaken();

  try {
    return await prisma.user.create({
      data: {
        name: input.name,
        email: input.email,
        department: input.department,
        passwordHash: await hashPassword(input.password),
        // Public registration only ever creates students.
        role: Role.STUDENT,
      },
      select: safeUserSelect,
    });
  } catch (error) {
    // Two concurrent registrations can both pass the check above.
    if (hasPrismaCode(error, 'P2002')) throw emailTaken();
    throw error;
  }
}

export async function login(email: string, password: string) {
  const normalized = email.toLowerCase();
  let user = await prisma.user.findUnique({ where: { email: normalized } });
  // Accounts created outside registration may have been stored with capitals.
  if (!user && email !== normalized) user = await prisma.user.findUnique({ where: { email } });

  const passwordMatches = await verifyPassword(password, user?.passwordHash ?? (await dummyPasswordHash));
  if (!user || !passwordMatches) throw new AuthError(401, 'AUTH_FAILED', 'Invalid credentials');

  const token = jwt.sign(
    {
      id: user.id,
      sub: user.id,
      email: user.email,
      role: user.role,
      name: user.name,
    },
    env.JWT_SECRET,
    { algorithm: 'HS256', expiresIn: '8h' },
  );

  return {
    token,
    user: {
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
    },
  };
}

export async function getCurrentUser(userId: string) {
  const user = await prisma.user.findUnique({ where: { id: userId }, select: safeUserSelect });
  if (!user) throw accountNotFound();
  return user;
}

export async function updateProfile(userId: string, changes: UpdateProfileInput) {
  try {
    return await prisma.user.update({
      where: { id: userId },
      // Listed one by one so that no other column can ever be written from here.
      data: { name: changes.name, department: changes.department },
      select: safeUserSelect,
    });
  } catch (error) {
    if (hasPrismaCode(error, 'P2025')) throw accountNotFound();
    throw error;
  }
}

export async function changePassword(userId: string, currentPassword: string, newPassword: string) {
  const user = await prisma.user.findUnique({ where: { id: userId }, select: { passwordHash: true } });
  if (!user) throw accountNotFound();

  if (!(await verifyPassword(currentPassword, user.passwordHash))) {
    // 400, not 401: the session is still valid and the client must not log the user out.
    throw new AuthError(400, 'INVALID_CURRENT_PASSWORD', 'Current password is incorrect');
  }

  await prisma.user.update({ where: { id: userId }, data: { passwordHash: await hashPassword(newPassword) } });
}
