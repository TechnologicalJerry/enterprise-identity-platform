export interface TokenGeneratorPort {
  generateId(): string;
  generateVerificationToken(): string;
}
