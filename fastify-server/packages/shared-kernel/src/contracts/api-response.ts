export interface ApiMeta {
  readonly requestId: string;
  readonly correlationId: string;
  readonly timestamp: string;
  readonly pagination?: PaginationMeta | undefined;
}

export interface PaginationMeta {
  readonly page: number;
  readonly pageSize: number;
  readonly totalItems: number;
  readonly totalPages: number;
}

export interface ApiSuccessResponse<TData> {
  readonly success: true;
  readonly data: TData;
  readonly meta: ApiMeta;
}

export interface ApiErrorPayload {
  readonly code: string;
  readonly message: string;
  readonly details?: unknown;
}

export interface ApiErrorResponse {
  readonly success: false;
  readonly error: ApiErrorPayload;
  readonly meta: ApiMeta;
}

export function createSuccessResponse<TData>(
  data: TData,
  meta: ApiMeta,
): ApiSuccessResponse<TData> {
  return {
    success: true,
    data,
    meta,
  };
}

export function createErrorResponse(error: ApiErrorPayload, meta: ApiMeta): ApiErrorResponse {
  return {
    success: false,
    error,
    meta,
  };
}
