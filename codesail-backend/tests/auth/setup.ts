// Import this before anything that reads the environment.
// Integration tests only ever use TEST_DATABASE_URL, never the development database.
export const hasDatabase = Boolean(process.env.TEST_DATABASE_URL);
export const databaseSkip = hasDatabase ? false : 'BLOCKED: set TEST_DATABASE_URL to a migrated test database';

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL || 'postgresql://unused:unused@localhost:1/unused';
process.env.JWT_SECRET = 'test-only-secret-not-for-production';
