import { and, eq, gt, gte, ilike, isNotNull, lt, lte, ne, not, or, type SQL } from 'drizzle-orm';
import { groups as groupsTable, users as usersTable } from '@eip/database';
import { ScimProtocolError } from '../../domain/errors/scim.errors.js';
import type { ScimFilterAst } from '../../domain/services/scim-filter-parser.js';

function escapeLike(raw: string): string {
  return raw.replace(/[\\%_]/g, '\\$&');
}

export function compileScimUserFilter(ast: ScimFilterAst): SQL {
  if (ast.type === 'logical') {
    const left = compileScimUserFilter(ast.left);
    const right = compileScimUserFilter(ast.right);
    const combined = ast.op === 'and' ? and(left, right) : or(left, right);
    if (!combined) throw new ScimProtocolError(400, 'Invalid logical filter', 'invalidFilter');
    return combined;
  }

  if (ast.type === 'not') {
    return not(compileScimUserFilter(ast.inner));
  }

  if (ast.type === 'present') {
    switch (ast.attribute) {
      case 'externalid':
        return isNotNull(usersTable.externalId);
      case 'displayname':
        return isNotNull(usersTable.displayName);
      case 'name.givenname':
        return isNotNull(usersTable.givenName);
      case 'name.familyname':
        return isNotNull(usersTable.familyName);
      case 'username':
      case 'emails.value':
      case 'id':
      case 'active':
      case 'meta.lastmodified':
        return isNotNull(usersTable.id);
      default:
        throw new ScimProtocolError(
          400,
          `Unsupported filter attribute '${ast.attribute}'`,
          'invalidFilter',
        );
    }
  }

  if (ast.attribute === 'active') {
    if (typeof ast.value !== 'boolean' || (ast.op !== 'eq' && ast.op !== 'ne')) {
      throw new ScimProtocolError(
        400,
        "Attribute 'active' requires boolean eq/ne",
        'invalidFilter',
      );
    }
    const wantsActive = ast.op === 'eq' ? ast.value : !ast.value;
    return wantsActive ? eq(usersTable.status, 'ACTIVE') : ne(usersTable.status, 'ACTIVE');
  }

  if (ast.attribute === 'meta.lastmodified') {
    if (typeof ast.value !== 'string') {
      throw new ScimProtocolError(
        400,
        'meta.lastModified requires ISO timestamp string',
        'invalidFilter',
      );
    }
    const dateVal = new Date(ast.value);
    if (Number.isNaN(dateVal.getTime())) {
      throw new ScimProtocolError(400, 'Invalid date value in filter', 'invalidFilter');
    }
    switch (ast.op) {
      case 'eq':
        return eq(usersTable.updatedAt, dateVal);
      case 'ne':
        return ne(usersTable.updatedAt, dateVal);
      case 'gt':
        return gt(usersTable.updatedAt, dateVal);
      case 'ge':
        return gte(usersTable.updatedAt, dateVal);
      case 'lt':
        return lt(usersTable.updatedAt, dateVal);
      case 'le':
        return lte(usersTable.updatedAt, dateVal);
      default:
        throw new ScimProtocolError(
          400,
          `Unsupported operator '${ast.op}' for date`,
          'invalidFilter',
        );
    }
  }

  if (typeof ast.value !== 'string') {
    throw new ScimProtocolError(
      400,
      `Attribute '${ast.attribute}' requires a string value`,
      'invalidFilter',
    );
  }

  const col =
    ast.attribute === 'id'
      ? usersTable.id
      : ast.attribute === 'externalid'
        ? usersTable.externalId
        : ast.attribute === 'displayname'
          ? usersTable.displayName
          : ast.attribute === 'name.givenname'
            ? usersTable.givenName
            : ast.attribute === 'name.familyname'
              ? usersTable.familyName
              : usersTable.email;

  const val =
    ast.attribute === 'username' || ast.attribute === 'emails.value'
      ? ast.value.trim().toLowerCase()
      : ast.value;

  switch (ast.op) {
    case 'eq':
      return eq(col, val);
    case 'ne':
      return ne(col, val);
    case 'co':
      return ilike(col, `%${escapeLike(val)}%`);
    case 'sw':
      return ilike(col, `${escapeLike(val)}%`);
    case 'ew':
      return ilike(col, `%${escapeLike(val)}`);
    default:
      throw new ScimProtocolError(
        400,
        `Unsupported operator '${ast.op}' for string`,
        'invalidFilter',
      );
  }
}

export function compileScimGroupFilter(ast: ScimFilterAst): SQL {
  if (ast.type === 'logical') {
    const left = compileScimGroupFilter(ast.left);
    const right = compileScimGroupFilter(ast.right);
    const combined = ast.op === 'and' ? and(left, right) : or(left, right);
    if (!combined) throw new ScimProtocolError(400, 'Invalid logical filter', 'invalidFilter');
    return combined;
  }

  if (ast.type === 'not') {
    return not(compileScimGroupFilter(ast.inner));
  }

  if (ast.type === 'present') {
    if (ast.attribute === 'externalid') return isNotNull(groupsTable.externalId);
    return isNotNull(groupsTable.id);
  }

  if (ast.attribute === 'meta.lastmodified') {
    if (typeof ast.value !== 'string') {
      throw new ScimProtocolError(400, 'meta.lastModified requires ISO timestamp', 'invalidFilter');
    }
    const dateVal = new Date(ast.value);
    if (Number.isNaN(dateVal.getTime())) {
      throw new ScimProtocolError(400, 'Invalid date in filter', 'invalidFilter');
    }
    switch (ast.op) {
      case 'gt':
        return gt(groupsTable.updatedAt, dateVal);
      case 'ge':
        return gte(groupsTable.updatedAt, dateVal);
      case 'lt':
        return lt(groupsTable.updatedAt, dateVal);
      case 'le':
        return lte(groupsTable.updatedAt, dateVal);
      case 'eq':
        return eq(groupsTable.updatedAt, dateVal);
      case 'ne':
        return ne(groupsTable.updatedAt, dateVal);
      default:
        throw new ScimProtocolError(400, `Unsupported operator '${ast.op}'`, 'invalidFilter');
    }
  }

  if (typeof ast.value !== 'string') {
    throw new ScimProtocolError(
      400,
      `Attribute '${ast.attribute}' requires string`,
      'invalidFilter',
    );
  }

  const col =
    ast.attribute === 'id'
      ? groupsTable.id
      : ast.attribute === 'externalid'
        ? groupsTable.externalId
        : groupsTable.displayName;

  switch (ast.op) {
    case 'eq':
      return eq(col, ast.value);
    case 'ne':
      return ne(col, ast.value);
    case 'co':
      return ilike(col, `%${escapeLike(ast.value)}%`);
    case 'sw':
      return ilike(col, `${escapeLike(ast.value)}%`);
    case 'ew':
      return ilike(col, `%${escapeLike(ast.value)}`);
    default:
      throw new ScimProtocolError(400, `Unsupported operator '${ast.op}'`, 'invalidFilter');
  }
}
