import { AppError } from '@eip/shared-kernel';

export type ScimErrorType =
  | 'invalidFilter'
  | 'tooMany'
  | 'uniqueness'
  | 'mutability'
  | 'invalidSyntax'
  | 'invalidPath'
  | 'noTarget'
  | 'invalidValue';

export class ScimProtocolError extends AppError {
  public readonly statusCode: number;
  public readonly code = 'SCIM_ERROR';
  public readonly scimType?: ScimErrorType | undefined;

  public constructor(statusCode: number, detail: string, scimType?: ScimErrorType) {
    super(detail);
    this.statusCode = statusCode;
    this.scimType = scimType;
  }

  public toScimBody() {
    return {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
      status: String(this.statusCode),
      ...(this.scimType ? { scimType: this.scimType } : {}),
      detail: this.message,
    };
  }
}
