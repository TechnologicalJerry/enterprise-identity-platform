import { DomainRuleError } from '@eip/shared-kernel';
import argon2 from 'argon2';

export interface PasswordHasherPort {
  hash(plainPassword: string): Promise<string>;
  verify(passwordHash: string, plainPassword: string): Promise<boolean>;
}

export class Argon2PasswordHasher implements PasswordHasherPort {
  public async hash(plainPassword: string): Promise<string> {
    if (plainPassword.length < 8 || plainPassword.length > 128) {
      throw new DomainRuleError('Password must be between 8 and 128 characters');
    }
    return argon2.hash(plainPassword, {
      type: argon2.argon2id,
      memoryCost: 65_536,
      timeCost: 3,
      parallelism: 1,
    });
  }

  public async verify(passwordHash: string, plainPassword: string): Promise<boolean> {
    if (!passwordHash || plainPassword.length === 0 || plainPassword.length > 128) {
      return false;
    }
    try {
      return await argon2.verify(passwordHash, plainPassword);
    } catch {
      return false;
    }
  }
}
