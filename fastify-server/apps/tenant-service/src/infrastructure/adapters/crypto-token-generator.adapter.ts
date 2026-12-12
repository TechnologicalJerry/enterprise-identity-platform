import { generateSecureHexToken, generateUuid } from '@eip/security';
import type { TokenGeneratorPort } from '../../application/interfaces/token-generator.port.js';

export class CryptoTokenGeneratorAdapter implements TokenGeneratorPort {
  public generateId(): string {
    return generateUuid();
  }

  public generateVerificationToken(): string {
    return generateSecureHexToken(24);
  }
}
