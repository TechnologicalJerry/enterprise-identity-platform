import type { FastifyReply } from 'fastify';
import type { AuthTokenResultDto } from '../application/dto/identity.dto.js';

export const ACCESS_TOKEN_COOKIE = 'eip_access_token';
export const REFRESH_TOKEN_COOKIE = 'eip_refresh_token';

export interface AuthCookieOptions {
  readonly secure: boolean;
  readonly apiPrefix: string;
  readonly refreshTokenTtlDays: number;
}

export function setAuthCookies(
  reply: FastifyReply,
  tokens: AuthTokenResultDto,
  options: AuthCookieOptions,
): void {
  void reply.setCookie(ACCESS_TOKEN_COOKIE, tokens.accessToken, {
    httpOnly: true,
    secure: options.secure,
    sameSite: 'lax',
    path: '/',
    maxAge: tokens.expiresInSeconds,
  });

  void reply.setCookie(REFRESH_TOKEN_COOKIE, tokens.refreshToken, {
    httpOnly: true,
    secure: options.secure,
    sameSite: 'lax',
    path: `${options.apiPrefix}/auth`,
    maxAge: options.refreshTokenTtlDays * 86_400,
  });
}

export function clearAuthCookies(reply: FastifyReply, options: AuthCookieOptions): void {
  void reply.clearCookie(ACCESS_TOKEN_COOKIE, {
    httpOnly: true,
    secure: options.secure,
    sameSite: 'lax',
    path: '/',
  });

  void reply.clearCookie(REFRESH_TOKEN_COOKIE, {
    httpOnly: true,
    secure: options.secure,
    sameSite: 'lax',
    path: `${options.apiPrefix}/auth`,
  });
}
