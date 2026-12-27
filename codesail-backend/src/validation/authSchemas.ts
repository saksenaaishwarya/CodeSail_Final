import { z } from 'zod';

const email = z.string().trim().toLowerCase().max(254).email('Invalid email address');

// bcrypt silently ignores everything after 72 bytes, so longer passwords are rejected.
const newPassword = z
  .string()
  .min(8, 'Password must be at least 8 characters')
  .refine((value) => Buffer.byteLength(value, 'utf8') <= 72, 'Password must be at most 72 bytes')
  .regex(/[a-z]/, 'Password must contain a lowercase letter')
  .regex(/[A-Z]/, 'Password must contain an uppercase letter')
  .regex(/[0-9]/, 'Password must contain a number');

const name = z.string().trim().min(2, 'Name must be at least 2 characters').max(100);
const department = z.string().trim().min(1).max(100);

// strictObject rejects unknown keys, so "role", "batchId" and similar can never slip through.
export const registerSchema = z.strictObject({
  name,
  email,
  password: newPassword,
  department: department.optional(),
});

// Case is preserved here; the service handles normalisation. No password policy
// on login, so that existing accounts keep working.
export const loginSchema = z.object({
  email: z.string().trim().email('Invalid email address'),
  password: z.string().min(1, 'Password is required'),
});

export const updateProfileSchema = z
  .strictObject({
    name: name.optional(),
    department: department.nullable().optional(),
  })
  .refine((body) => Object.keys(body).length > 0, 'Provide at least one field to update');

export const changePasswordSchema = z
  .strictObject({
    currentPassword: z.string().min(1, 'Current password is required'),
    newPassword,
  })
  .refine((body) => body.currentPassword !== body.newPassword, {
    message: 'New password must be different from the current password',
    path: ['newPassword'],
  });

export const forgotPasswordSchema = z.strictObject({ email });

export const resetPasswordSchema = z.strictObject({
  token: z.string().min(20).max(200),
  newPassword,
});

export type RegisterInput = z.infer<typeof registerSchema>;
export type UpdateProfileInput = z.infer<typeof updateProfileSchema>;
