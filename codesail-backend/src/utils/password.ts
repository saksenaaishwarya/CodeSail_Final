import { randomUUID } from 'node:crypto';
import bcrypt from 'bcryptjs';

// Same cost factor the seed script uses.
const BCRYPT_ROUNDS = 12;

export const hashPassword = (password: string) => bcrypt.hash(password, BCRYPT_ROUNDS);

export const verifyPassword = (password: string, hash: string) => bcrypt.compare(password, hash);

// Compared against when an account does not exist, so that an unknown email
// takes about as long to reject as a wrong password.
export const dummyPasswordHash = hashPassword(randomUUID());
