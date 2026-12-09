export interface AuthenticatedUserContext {
  readonly userId: string;
  readonly tenantId: string;
  readonly sessionId: string;
  readonly authMethod: 'LOCAL' | 'OIDC' | 'SAML';
  readonly mfaVerified: boolean;
  readonly correlationId: string;
}
