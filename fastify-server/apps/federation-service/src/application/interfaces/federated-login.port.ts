export interface FederatedLoginPayload {
  readonly tenantId: string;
  readonly providerId: string;
  readonly protocol: 'OIDC' | 'SAML';
  readonly providerSubject: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly displayName?: string | null | undefined;
  readonly givenName?: string | null | undefined;
  readonly familyName?: string | null | undefined;
  readonly mfaVerified: boolean;
  readonly attributes: Record<string, unknown>;
  readonly correlationId: string;
  readonly ipAddress?: string | null | undefined;
  readonly userAgent?: string | null | undefined;
}

export interface FederatedAuthResult {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly tokenType: 'Bearer';
  readonly expiresInSeconds: number;
  readonly sessionId: string;
  readonly user: {
    readonly id: string;
    readonly tenantId: string;
    readonly email: string;
    readonly displayName: string | null;
    readonly status: string;
  };
}

export interface FederatedLoginBridgePort {
  completeFederatedLogin(payload: FederatedLoginPayload): Promise<FederatedAuthResult>;
  revokeSessionsByProviderSubject(params: {
    tenantId: string;
    providerId: string;
    subject: string;
    correlationId: string;
    reason: string;
  }): Promise<number>;
}

export interface FederationAuditWriterPort {
  record(event: {
    tenantId: string;
    actorUserId?: string | null | undefined;
    eventType:
      'IDP_CREATED' | 'IDP_UPDATED' | 'IDP_DELETED' | 'AUTH_SSO_INITIATED' | 'AUTH_SSO_FAILURE';
    outcome: 'SUCCESS' | 'FAILURE';
    correlationId: string;
    ipAddress?: string | null | undefined;
    userAgent?: string | null | undefined;
    details?: Record<string, unknown> | undefined;
  }): Promise<void>;
}
