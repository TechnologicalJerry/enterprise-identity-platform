import { randomUUID } from 'node:crypto';
import {
  AppError,
  createErrorResponse,
  enterRequestContext,
  type ApiMeta,
} from '@eip/shared-kernel';
import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { hasZodFastifySchemaValidationErrors } from 'fastify-type-provider-zod';
import { serializerCompiler, validatorCompiler } from './fastify-zod.js';

declare module 'fastify' {
  interface FastifyRequest {
    correlationId: string;
  }
}

function buildMeta(request: FastifyRequest): ApiMeta {
  return {
    requestId: request.id,
    correlationId: request.correlationId || request.id,
    timestamp: new Date().toISOString(),
  };
}

function mapDatabaseError(
  err: unknown,
): { statusCode: number; code: string; message: string } | null {
  if (typeof err !== 'object' || err === null) return null;
  const pgErr = err as { code?: unknown };
  if (pgErr.code === '23505') {
    return {
      statusCode: 409,
      code: 'CONFLICT',
      message: 'Resource conflicts with an existing record',
    };
  }
  if (pgErr.code === '42501') {
    return {
      statusCode: 403,
      code: 'TENANT_ISOLATION_VIOLATION',
      message: 'Database security policy rejected access',
    };
  }
  return null;
}

export function registerFastifyCoreFoundation(fastify: FastifyInstance): void {
  fastify.setValidatorCompiler(validatorCompiler);
  fastify.setSerializerCompiler(serializerCompiler);

  fastify.decorateRequest('correlationId', '');

  fastify.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
    const incoming = request.headers['x-correlation-id'];
    const correlationId =
      typeof incoming === 'string' && incoming.trim().length > 0 && incoming.length <= 128
        ? incoming.trim()
        : randomUUID();

    request.correlationId = correlationId;
    void reply.header('x-request-id', request.id);
    void reply.header('x-correlation-id', correlationId);

    enterRequestContext({
      requestId: request.id,
      correlationId,
    });
  });

  fastify.setNotFoundHandler((request: FastifyRequest, reply: FastifyReply) => {
    return reply.status(404).send(
      createErrorResponse(
        {
          code: 'ROUTE_NOT_FOUND',
          message: `Route ${request.method} ${request.url} was not found`,
        },
        buildMeta(request),
      ),
    );
  });

  fastify.setErrorHandler(
    (error: FastifyError | Error, request: FastifyRequest, reply: FastifyReply) => {
      if (error instanceof AppError) {
        if (error.statusCode >= 500) {
          request.log.error({ err: error }, error.message);
        } else {
          request.log.warn({ code: error.code, statusCode: error.statusCode }, error.message);
        }

        return reply.status(error.statusCode).send(
          createErrorResponse(
            {
              code: error.code,
              message: error.message,
              ...(error.details !== undefined ? { details: error.details } : {}),
            },
            buildMeta(request),
          ),
        );
      }

      if (hasZodFastifySchemaValidationErrors(error)) {
        return reply.status(400).send(
          createErrorResponse(
            {
              code: 'VALIDATION_ERROR',
              message: 'Request validation failed',
              details: error.validation.map((issue) => ({
                path: issue.instancePath,
                message: issue.message,
              })),
            },
            buildMeta(request),
          ),
        );
      }

      const mappedPg = mapDatabaseError(error);
      if (mappedPg) {
        request.log.warn({ pgCode: (error as { code?: string }).code }, mappedPg.message);
        return reply.status(mappedPg.statusCode).send(
          createErrorResponse(
            {
              code: mappedPg.code,
              message: mappedPg.message,
            },
            buildMeta(request),
          ),
        );
      }

      const fastifyErr = error as FastifyError;
      if (
        typeof fastifyErr.statusCode === 'number' &&
        fastifyErr.statusCode >= 400 &&
        fastifyErr.statusCode < 500
      ) {
        return reply.status(fastifyErr.statusCode).send(
          createErrorResponse(
            {
              code: fastifyErr.code || 'BAD_REQUEST',
              message: fastifyErr.message,
            },
            buildMeta(request),
          ),
        );
      }

      request.log.error({ err: error }, 'Unhandled internal server error');
      return reply.status(500).send(
        createErrorResponse(
          {
            code: 'INTERNAL_SERVER_ERROR',
            message: 'An unexpected internal error occurred',
          },
          buildMeta(request),
        ),
      );
    },
  );
}
