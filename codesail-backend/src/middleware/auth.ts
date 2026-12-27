import { Role } from '@prisma/client';
import { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { env } from '../config/env.js';
import { fail } from '../utils/http.js';

// A valid signature is not enough: the token must also carry the claims that
// login issues, including an expiry.
const claimsSchema = z.object({
  id: z.string().min(1),
  email: z.string(),
  role: z.enum(Role),
  name: z.string(),
  exp: z.number(),
});

export function authenticate(req: Request, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return fail(res, 401, 'Authentication required', 'UNAUTHORIZED');

  try {
    const payload = jwt.verify(header.slice(7), env.JWT_SECRET, { algorithms: ['HS256'] });
    const { id, email, role, name } = claimsSchema.parse(payload);
    req.user = { id, email, role, name };
  } catch {
    return fail(res, 401, 'Invalid or expired token', 'INVALID_TOKEN');
  }
  // Outside the try, so an error thrown by a later handler is not reported as a bad token.
  next();
}

export function requireRole(...roles: Role[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) return fail(res, 401, 'Authentication required', 'UNAUTHORIZED');
    if (!roles.includes(req.user.role)) return fail(res, 403, 'Insufficient permissions', 'FORBIDDEN');
    next();
  };
}
