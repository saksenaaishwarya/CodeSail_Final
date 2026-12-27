import './setup.js';
import { randomUUID } from 'node:crypto';
import express, { Router } from 'express';
import type { AddressInfo } from 'node:net';
import {
  changePasswordController,
  forgotPasswordController,
  registerController,
  resetPasswordController,
  updateProfileController,
} from '../../src/controllers/authController.js';
import { prisma } from '../../src/config/db.js';
import { authenticate } from '../../src/middleware/auth.js';
import existingRoutes from '../../src/routes/index.js';

/**
 * The real router plus the new auth routes, registered exactly as the handoff
 * document asks Member 4 to register them.
 */
export async function startApp() {
  const added = Router();
  added.post('/auth/register', registerController);
  added.patch('/auth/me', authenticate, updateProfileController);
  added.post('/auth/change-password', authenticate, changePasswordController);
  added.post('/auth/forgot-password', forgotPasswordController);
  added.post('/auth/reset-password', resetPasswordController);

  const app = express();
  app.use(express.json());
  app.use('/api', added, existingRoutes);
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://localhost:${(server.address() as AddressInfo).port}/api`;

  async function call(method: string, path: string, body?: unknown, token?: string) {
    const response = await fetch(base + path, {
      method,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: (await response.json()) as any };
  }

  const domain = `${randomUUID()}.test`;
  return {
    call,
    email: (local: string) => `${local}@${domain}`,
    async close() {
      await prisma.user.deleteMany({ where: { email: { endsWith: domain } } });
      await prisma.$disconnect();
      server.close();
    },
  };
}
