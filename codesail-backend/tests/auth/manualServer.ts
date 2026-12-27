/**
 * LOCAL MANUAL TESTING ONLY. Run from codesail-backend with:
 *   npx tsx tests/auth/manualServer.ts
 *
 * Serves the real router plus the auth routes that are not registered yet, so
 * they can be tried without editing routes/index.ts. When SMTP_USER and
 * SMTP_PASS are set, password reset also works, sending real email. Reset
 * tokens are kept in memory here, so restarting the server cancels them.
 */
import cors from 'cors';
import express, { Router, type ErrorRequestHandler } from 'express';
import { env } from '../../src/config/env.js';
import {
  changePasswordController,
  forgotPasswordController,
  registerController,
  resetPasswordController,
  updateProfileController,
} from '../../src/controllers/authController.js';
import { authenticate } from '../../src/middleware/auth.js';
import existingRoutes from '../../src/routes/index.js';
import { configurePasswordReset, type ResetTokenStore } from '../../src/services/passwordResetService.js';

const { SMTP_USER, SMTP_PASS, SMTP_HOST = 'smtp.gmail.com', SMTP_PORT = '465' } = process.env;

if (SMTP_USER && SMTP_PASS) {
  // Installed with "npm install --no-save nodemailer"; not a project dependency.
  const moduleName = 'nodemailer';
  const nodemailer = (await import(moduleName)).default;
  const transport = nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT),
    secure: SMTP_PORT === '465',
    auth: { user: SMTP_USER, pass: SMTP_PASS },
  });
  await transport.verify(); // Fails at startup if the login is wrong.

  const tokens = new Map<string, { userId: string; expiresAt: Date }>();
  const store: ResetTokenStore = {
    async save({ userId, tokenHash, expiresAt }) {
      await this.invalidateForUser(userId);
      tokens.set(tokenHash, { userId, expiresAt });
    },
    async consume(tokenHash, now) {
      const entry = tokens.get(tokenHash);
      tokens.delete(tokenHash);
      return entry && entry.expiresAt > now ? entry.userId : null;
    },
    async invalidateForUser(userId) {
      for (const [hash, entry] of tokens) if (entry.userId === userId) tokens.delete(hash);
    },
  };

  configurePasswordReset({
    store,
    mailer: {
      async sendPasswordReset({ to, token }) {
        await transport.sendMail({
          from: SMTP_USER,
          to,
          subject: 'CodeSail password reset (local test)',
          text: `Your reset token, valid for 15 minutes:\n\n${token}\n\nIf you did not ask for this, ignore this email.`,
        });
      },
    },
  });
}

const added = Router();
added.post('/auth/register', registerController);
added.patch('/auth/me', authenticate, updateProfileController);
added.post('/auth/change-password', authenticate, changePasswordController);
added.post('/auth/forgot-password', forgotPasswordController);
added.post('/auth/reset-password', resetPasswordController);

const app = express();
app.use(cors({ origin: env.CLIENT_ORIGIN, credentials: true }));
app.use(express.json({ limit: '2mb' }));
app.use('/api', added, existingRoutes);
// Same status as server.ts for a body it cannot read, but without logging that body.
const onError: ErrorRequestHandler = (_error, _req, res, _next) => {
  res.status(500).json({ success: false, message: 'Internal server error', error: { code: 'INTERNAL_ERROR', details: {} } });
};
app.use(onError);

app.listen(env.PORT, () => {
  console.log(`Manual test API on http://localhost:${env.PORT}/api`);
  console.log(SMTP_USER && SMTP_PASS ? `Password reset email: ON (${SMTP_HOST})` : 'Password reset email: OFF (reset returns 503)');
});
