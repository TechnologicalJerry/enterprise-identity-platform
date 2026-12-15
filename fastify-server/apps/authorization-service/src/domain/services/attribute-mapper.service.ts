import { DomainRuleError } from '@eip/shared-kernel';
import type {
  AllowedAttributeTargetField,
  AttributeMapping,
  AttributeTransformation,
} from '../entities/mapping.entity.js';

export interface MappedIdentityAttributes {
  readonly externalId?: string | undefined;
  readonly email?: string | undefined;
  readonly givenName?: string | undefined;
  readonly familyName?: string | undefined;
  readonly displayName?: string | undefined;
  readonly department?: string | undefined;
  readonly jobTitle?: string | undefined;
  readonly employeeId?: string | undefined;
  readonly organization?: string | undefined;
  readonly groups?: string[] | undefined;
}

function applyTransform(value: string, transform: AttributeTransformation): string {
  switch (transform) {
    case 'trim':
      return value.trim();
    case 'lowercase':
      return value.trim().toLowerCase();
    case 'uppercase':
      return value.trim().toUpperCase();
    case 'none':
    default:
      return value;
  }
}

export class AttributeMapperService {
  public applyMappings(
    rawAttributes: Record<string, unknown>,
    mappings: readonly AttributeMapping[],
  ): MappedIdentityAttributes {
    const result: Record<AllowedAttributeTargetField, string | string[] | undefined> = {
      externalId: undefined,
      email: undefined,
      givenName: undefined,
      familyName: undefined,
      displayName: undefined,
      department: undefined,
      jobTitle: undefined,
      employeeId: undefined,
      organization: undefined,
      groups: undefined,
    };

    for (const mapping of mappings) {
      if (!mapping.enabled) continue;
      const rawVal = rawAttributes[mapping.sourceAttribute];

      if (mapping.targetField === 'groups') {
        if (Array.isArray(rawVal)) {
          const items = rawVal
            .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
            .map((v) => applyTransform(v, mapping.transformation));
          result.groups = items;
        } else if (typeof rawVal === 'string' && rawVal.trim().length > 0) {
          result.groups = [applyTransform(rawVal, mapping.transformation)];
        } else if (mapping.defaultValue) {
          result.groups = [applyTransform(mapping.defaultValue, mapping.transformation)];
        } else if (mapping.required) {
          throw new DomainRuleError(
            `Required external attribute '${mapping.sourceAttribute}' for 'groups' is missing`,
          );
        }
        continue;
      }

      let resolved: string | undefined;
      if (typeof rawVal === 'string' && rawVal.trim().length > 0) {
        resolved = applyTransform(rawVal, mapping.transformation);
      } else if (Array.isArray(rawVal) && typeof rawVal[0] === 'string' && rawVal[0].trim()) {
        resolved = applyTransform(rawVal[0], mapping.transformation);
      } else if (mapping.defaultValue !== null) {
        resolved = applyTransform(mapping.defaultValue, mapping.transformation);
      }

      if (!resolved && mapping.required) {
        throw new DomainRuleError(
          `Required external attribute '${mapping.sourceAttribute}' for '${mapping.targetField}' is missing`,
        );
      }

      if (resolved !== undefined) {
        result[mapping.targetField] = resolved;
      }
    }

    return {
      externalId: result.externalId as string | undefined,
      email: result.email as string | undefined,
      givenName: result.givenName as string | undefined,
      familyName: result.familyName as string | undefined,
      displayName: result.displayName as string | undefined,
      department: result.department as string | undefined,
      jobTitle: result.jobTitle as string | undefined,
      employeeId: result.employeeId as string | undefined,
      organization: result.organization as string | undefined,
      groups: result.groups as string[] | undefined,
    };
  }
}
