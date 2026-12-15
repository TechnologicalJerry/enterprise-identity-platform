import { ForbiddenError } from '@eip/shared-kernel';
import type { Role } from '../entities/role.entity.js';

export class PrivilegeGuardService {
  public assertCanGrantPermissions(
    actorPermissions: ReadonlySet<string>,
    requestedPermissions: readonly string[],
  ): void {
    if (actorPermissions.has('*')) {
      return;
    }

    const missing = requestedPermissions.filter((perm) => !actorPermissions.has(perm));
    if (missing.length > 0) {
      throw new ForbiddenError(
        `Privilege escalation denied: actor lacks permissions [${missing.join(', ')}]`,
      );
    }
  }

  public assertCanAssignRole(params: {
    actorPermissions: ReadonlySet<string>;
    role: Role;
    rolePermissionKeys: readonly string[];
    isTenantScopedOperation: boolean;
  }): void {
    if (params.isTenantScopedOperation && params.role.scope === 'PLATFORM') {
      throw new ForbiddenError(
        `Privilege escalation denied: cannot assign platform role '${params.role.slug}' inside tenant scope`,
      );
    }

    this.assertCanGrantPermissions(params.actorPermissions, params.rolePermissionKeys);
  }
}
