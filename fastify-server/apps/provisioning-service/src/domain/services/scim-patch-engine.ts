import { ScimProtocolError } from '../errors/scim.errors.js';

export interface ScimPatchOperation {
  readonly op: 'add' | 'remove' | 'replace';
  readonly path?: string | undefined;
  readonly value?: unknown;
}

export interface MutableScimUserState {
  userName: string;
  externalId: string | null;
  active: boolean;
  displayName: string | null;
  givenName: string | null;
  familyName: string | null;
  department: string | null;
  jobTitle: string | null;
  employeeId: string | null;
  organization: string | null;
}

export interface MutableScimGroupState {
  displayName: string;
  externalId: string | null;
  memberIds: string[];
}

const ENTERPRISE_PREFIX = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:user:';

function normalizePath(path: string): string {
  const lower = path.trim().toLowerCase();
  if (lower.startsWith(ENTERPRISE_PREFIX)) {
    return `enterprise.${lower.slice(ENTERPRISE_PREFIX.length)}`;
  }
  return lower;
}

function asStringOrNull(value: unknown, field: string): string | null {
  if (value === null) return null;
  if (typeof value === 'string') return value.trim();
  throw new ScimProtocolError(400, `Expected string value for '${field}'`, 'invalidValue');
}

export function applyScimUserPatch(
  initial: MutableScimUserState,
  operations: readonly ScimPatchOperation[],
): MutableScimUserState {
  const state: MutableScimUserState = { ...initial };

  for (const rawOp of operations) {
    const op: string = rawOp.op.toLowerCase();
    if (op !== 'add' && op !== 'remove' && op !== 'replace') {
      throw new ScimProtocolError(400, `Unsupported PATCH op '${rawOp.op}'`, 'invalidSyntax');
    }

    if (!rawOp.path) {
      if (op === 'remove' || typeof rawOp.value !== 'object' || rawOp.value === null) {
        throw new ScimProtocolError(
          400,
          'PATCH operation without path requires an object value with add/replace',
          'invalidSyntax',
        );
      }
      const entries = Object.entries(rawOp.value as Record<string, unknown>);
      for (const [key, val] of entries) {
        applyUserFieldOp(state, op, normalizePath(key), val);
      }
      continue;
    }

    const norm = normalizePath(rawOp.path);
    applyUserFieldOp(state, op, norm, rawOp.value);
  }

  return state;
}

function applyUserFieldOp(
  state: MutableScimUserState,
  op: 'add' | 'remove' | 'replace',
  normPath: string,
  value: unknown,
): void {
  if (normPath === 'id' || normPath.startsWith('meta')) {
    throw new ScimProtocolError(400, `Attribute '${normPath}' is immutable`, 'mutability');
  }

  if (normPath === 'active') {
    if (op === 'remove') {
      throw new ScimProtocolError(400, "Cannot remove required attribute 'active'", 'invalidValue');
    }
    if (typeof value !== 'boolean') {
      throw new ScimProtocolError(400, "Attribute 'active' must be a boolean", 'invalidValue');
    }
    state.active = value;
    return;
  }

  if (normPath === 'username') {
    if (op === 'remove' || typeof value !== 'string' || value.trim().length === 0) {
      throw new ScimProtocolError(
        400,
        "Attribute 'userName' must be a non-empty string",
        'invalidValue',
      );
    }
    state.userName = value.trim().toLowerCase();
    return;
  }

  if (normPath === 'externalid') {
    state.externalId = op === 'remove' ? null : asStringOrNull(value, 'externalId');
    return;
  }

  if (normPath === 'displayname') {
    state.displayName = op === 'remove' ? null : asStringOrNull(value, 'displayName');
    return;
  }

  if (normPath === 'name.givenname') {
    state.givenName = op === 'remove' ? null : asStringOrNull(value, 'name.givenName');
    return;
  }

  if (normPath === 'name.familyname') {
    state.familyName = op === 'remove' ? null : asStringOrNull(value, 'name.familyName');
    return;
  }

  if (normPath === 'name') {
    if (op === 'remove') {
      state.givenName = null;
      state.familyName = null;
      return;
    }
    if (typeof value === 'object' && value !== null) {
      const obj = value as Record<string, unknown>;
      if ('givenName' in obj) state.givenName = asStringOrNull(obj['givenName'], 'name.givenName');
      if ('familyName' in obj)
        state.familyName = asStringOrNull(obj['familyName'], 'name.familyName');
      return;
    }
    throw new ScimProtocolError(400, "Attribute 'name' must be an object", 'invalidValue');
  }

  if (normPath === 'emails' || normPath.startsWith('emails[')) {
    if (op === 'remove') {
      throw new ScimProtocolError(400, 'Cannot remove primary email', 'invalidValue');
    }
    if (
      normPath === 'emails[type eq "work"].value' ||
      normPath === 'emails[primary eq true].value'
    ) {
      if (typeof value !== 'string' || !value.includes('@')) {
        throw new ScimProtocolError(400, 'Invalid email value', 'invalidValue');
      }
      state.userName = value.trim().toLowerCase();
      return;
    }
    if (Array.isArray(value) && value.length > 0) {
      const first = value[0] as Record<string, unknown>;
      if (typeof first['value'] === 'string' && first['value'].includes('@')) {
        state.userName = first['value'].trim().toLowerCase();
        return;
      }
    }
    throw new ScimProtocolError(400, 'Invalid emails PATCH value', 'invalidValue');
  }

  if (normPath === 'enterprise.department') {
    state.department = op === 'remove' ? null : asStringOrNull(value, 'department');
    return;
  }
  if (normPath === 'enterprise.title' || normPath === 'title') {
    state.jobTitle = op === 'remove' ? null : asStringOrNull(value, 'title');
    return;
  }
  if (normPath === 'enterprise.employeenumber') {
    state.employeeId = op === 'remove' ? null : asStringOrNull(value, 'employeeNumber');
    return;
  }
  if (normPath === 'enterprise.organization') {
    state.organization = op === 'remove' ? null : asStringOrNull(value, 'organization');
    return;
  }

  throw new ScimProtocolError(400, `Unsupported User PATCH path '${normPath}'`, 'invalidPath');
}

export function applyScimGroupPatch(
  initial: MutableScimGroupState,
  operations: readonly ScimPatchOperation[],
): MutableScimGroupState {
  const state: MutableScimGroupState = {
    ...initial,
    memberIds: [...initial.memberIds],
  };

  for (const rawOp of operations) {
    const op: string = rawOp.op.toLowerCase();
    if (op !== 'add' && op !== 'remove' && op !== 'replace') {
      throw new ScimProtocolError(400, `Unsupported PATCH op '${rawOp.op}'`, 'invalidSyntax');
    }

    const normPath = rawOp.path ? rawOp.path.trim().toLowerCase() : '';
    if (!normPath) {
      if (op === 'remove' || typeof rawOp.value !== 'object' || rawOp.value === null) {
        throw new ScimProtocolError(400, 'Invalid Group PATCH without path', 'invalidSyntax');
      }
      const obj = rawOp.value as Record<string, unknown>;
      if ('displayName' in obj && typeof obj['displayName'] === 'string') {
        state.displayName = obj['displayName'].trim();
      }
      if ('externalId' in obj) {
        state.externalId = asStringOrNull(obj['externalId'], 'externalId');
      }
      if ('members' in obj && Array.isArray(obj['members'])) {
        const ids = extractMemberIds(obj['members']);
        state.memberIds = op === 'replace' ? ids : [...new Set([...state.memberIds, ...ids])];
      }
      continue;
    }

    if (normPath === 'id' || normPath.startsWith('meta')) {
      throw new ScimProtocolError(400, `Attribute '${normPath}' is immutable`, 'mutability');
    }

    if (normPath === 'displayname') {
      if (op === 'remove' || typeof rawOp.value !== 'string' || !rawOp.value.trim()) {
        throw new ScimProtocolError(400, 'displayName must be a non-empty string', 'invalidValue');
      }
      state.displayName = rawOp.value.trim();
      continue;
    }

    if (normPath === 'externalid') {
      state.externalId = op === 'remove' ? null : asStringOrNull(rawOp.value, 'externalId');
      continue;
    }

    if (normPath === 'members') {
      if (op === 'remove') {
        if (Array.isArray(rawOp.value)) {
          const toRemove = new Set(extractMemberIds(rawOp.value));
          state.memberIds = state.memberIds.filter((id) => !toRemove.has(id));
        } else {
          state.memberIds = [];
        }
        continue;
      }
      if (!Array.isArray(rawOp.value)) {
        throw new ScimProtocolError(400, 'members value must be an array', 'invalidValue');
      }
      const ids = extractMemberIds(rawOp.value);
      state.memberIds =
        op === 'replace' ? [...new Set(ids)] : [...new Set([...state.memberIds, ...ids])];
      continue;
    }

    const filteredMemberMatch = /^members\[value eq "([^"]+)"\]$/.exec(normPath);
    if (filteredMemberMatch && filteredMemberMatch[1]) {
      const targetId = filteredMemberMatch[1];
      if (op === 'remove') {
        state.memberIds = state.memberIds.filter((id) => id !== targetId);
      } else {
        throw new ScimProtocolError(
          400,
          'Filtered members path supports remove operation',
          'invalidPath',
        );
      }
      continue;
    }

    throw new ScimProtocolError(400, `Unsupported Group PATCH path '${normPath}'`, 'invalidPath');
  }

  return state;
}

function extractMemberIds(items: unknown[]): string[] {
  const ids: string[] = [];
  for (const item of items) {
    if (typeof item === 'object' && item !== null) {
      const val = (item as Record<string, unknown>)['value'];
      if (typeof val === 'string' && val.trim().length > 0) {
        ids.push(val.trim());
        continue;
      }
    }
    throw new ScimProtocolError(
      400,
      'SCIM group member entry must specify string value',
      'invalidValue',
    );
  }
  return ids;
}
