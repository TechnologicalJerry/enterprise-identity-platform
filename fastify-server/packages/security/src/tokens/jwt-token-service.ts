import { UnauthorizedError } from '@eip/shared-kernel';
import { SignJWT, jwtVerify } from 'jose';

export interface AccessTokenClaims {
  readonly sub: string;
  readonly tid: string;
  readonly sid: string;
  readonly authMethod: 'LOCAL' | 'OIDC' | 'SAML';
  readonly mfa: boolean;
}

export interface JwtTokenServiceConfig {
  readonly signingSecret: string;
  readonly issuer: string;
  readonly audience: string;
  readonly accessTokenTtlSeconds: number;
}

export class JwtTokenService {
  private readonly secretKey: Uint8Array;
  private readonly issuer: string;
  private readonly audience: string;
  private readonly accessTokenTtlSeconds: number;

  public constructor(config: JwtTokenServiceConfig) {
    this.secretKey = new TextEncoder().encode(config.signingSecret);
    this.issuer = config.issuer;
    this.audience = config.audience;
    this.accessTokenTtlSeconds = config.accessTokenTtlSeconds;
  }

  public async signAccessToken(claims: AccessTokenClaims): Promise<{
    token: string;
    expiresInSeconds: number;
  }> {
    const token = await new SignJWT({
      tid: claims.tid,
      sid: claims.sid,
      auth_method: claims.authMethod,
      mfa: claims.mfa,
    })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setSubject(claims.sub)
      .setIssuer(this.issuer)
      .setAudience(this.audience)
      .setIssuedAt()
      .setExpirationTime(`${this.accessTokenTtlSeconds}s`)
      .sign(this.secretKey);

    return {
      token,
      expiresInSeconds: this.accessTokenTtlSeconds,
    };
  }

  public async verifyAccessToken(token: string): Promise<AccessTokenClaims> {
    try {
      const { payload } = await jwtVerify(token, this.secretKey, {
        issuer: this.issuer,
        audience: this.audience,
        algorithms: ['HS256'],
        clockTolerance: 5,
      });

      const sub = payload.sub;
      const tid = payload['tid'];
      const sid = payload['sid'];
      const authMethod = payload['auth_method'];
      const mfa = payload['mfa'];

      if (
        typeof sub !== 'string' ||
        typeof tid !== 'string' ||
        typeof sid !== 'string' ||
        (authMethod !== 'LOCAL' && authMethod !== 'OIDC' && authMethod !== 'SAML') ||
        typeof mfa !== 'boolean'
      ) {
        throw new UnauthorizedError('Invalid access token claims');
      }

      return { sub, tid, sid, authMethod, mfa };
    } catch (err) {
      if (err instanceof UnauthorizedError) throw err;
      throw new UnauthorizedError('Invalid or expired access token');
    }
  }
}
