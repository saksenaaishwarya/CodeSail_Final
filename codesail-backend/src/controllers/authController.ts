import { Request, Response } from 'express';
import { z, ZodError } from 'zod';
import { AuthError } from '../services/authErrors.js';
import { changePassword, getCurrentUser, login, register, updateProfile } from '../services/authService.js';
import {
  invalidateResetTokens,
  requestPasswordReset,
  requirePasswordReset,
  resetPassword,
} from '../services/passwordResetService.js';
import { fail, ok } from '../utils/http.js';
import {
  changePasswordSchema,
  forgotPasswordSchema,
  loginSchema,
  registerSchema,
  resetPasswordSchema,
  updateProfileSchema,
} from '../validation/authSchemas.js';

// Prisma error messages can echo query arguments (including password hashes),
// so only the error type and code are ever logged.
function logFailure(context: string, error: unknown) {
  const name = error instanceof Error ? error.name : typeof error;
  console.error(`[auth] ${context} failed:`, name, (error as { code?: string } | null)?.code ?? '');
}

function sendError(res: Response, error: unknown, context: string) {
  if (error instanceof ZodError) {
    return fail(res, 400, 'Invalid request data', 'VALIDATION_ERROR', z.flattenError(error));
  }
  if (error instanceof AuthError) return fail(res, error.status, error.message, error.code);
  logFailure(context, error);
  return fail(res, 500, 'Internal server error', 'INTERNAL_ERROR');
}

const unauthenticated = (res: Response) => fail(res, 401, 'Authentication required', 'UNAUTHORIZED');

export async function registerController(req: Request, res: Response) {
  try {
    const user = await register(registerSchema.parse(req.body));
    return res.status(201).json({ success: true, data: { user }, message: 'Registration successful' });
  } catch (error) {
    return sendError(res, error, 'register');
  }
}

export async function loginController(req: Request, res: Response) {
  try {
    const { email, password } = loginSchema.parse(req.body);
    return ok(res, await login(email, password), 'Login successful');
  } catch (error) {
    return sendError(res, error, 'login');
  }
}

export async function me(req: Request, res: Response) {
  if (!req.user) return unauthenticated(res);
  try {
    return ok(res, await getCurrentUser(req.user.id));
  } catch (error) {
    return sendError(res, error, 'current user');
  }
}

export async function updateProfileController(req: Request, res: Response) {
  if (!req.user) return unauthenticated(res);
  try {
    const user = await updateProfile(req.user.id, updateProfileSchema.parse(req.body));
    return ok(res, user, 'Profile updated');
  } catch (error) {
    return sendError(res, error, 'profile update');
  }
}

export async function changePasswordController(req: Request, res: Response) {
  if (!req.user) return unauthenticated(res);
  try {
    const { currentPassword, newPassword } = changePasswordSchema.parse(req.body);
    await changePassword(req.user.id, currentPassword, newPassword);
    await invalidateResetTokens(req.user.id);
    return ok(res, null, 'Password changed');
  } catch (error) {
    return sendError(res, error, 'password change');
  }
}

export async function forgotPasswordController(req: Request, res: Response) {
  try {
    const { email } = forgotPasswordSchema.parse(req.body);
    requirePasswordReset();
    // Not awaited: response time must not reveal whether the account exists.
    void requestPasswordReset(email).catch((error) => logFailure('reset request', error));
    return ok(res, null, 'If an account exists for that email, a reset link has been sent');
  } catch (error) {
    return sendError(res, error, 'forgot password');
  }
}

export async function resetPasswordController(req: Request, res: Response) {
  try {
    const { token, newPassword } = resetPasswordSchema.parse(req.body);
    await resetPassword(token, newPassword);
    return ok(res, null, 'Password has been reset');
  } catch (error) {
    return sendError(res, error, 'password reset');
  }
}
