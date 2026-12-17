export type Role = "owner" | "admin" | "member" | "viewer";

export type Permission =
  | "tenant:read"
  | "projects:read"
  | "projects:write"
  | "projects:delete"
  | "members:read"
  | "members:role"
  | "apikeys:manage"
  | "audit:read";

const ROLE_MATRIX: Readonly<Record<Role, readonly Permission[]>> = {
  owner: [
    "tenant:read",
    "projects:read",
    "projects:write",
    "projects:delete",
    "members:read",
    "members:role",
    "apikeys:manage",
    "audit:read",
  ],
  admin: [
    "tenant:read",
    "projects:read",
    "projects:write",
    "projects:delete",
    "members:read",
    "members:role",
    "apikeys:manage",
    "audit:read",
  ],
  member: [
    "tenant:read",
    "projects:read",
    "projects:write",
    "members:read",
  ],
  viewer: [
    "tenant:read",
    "projects:read",
    "members:read",
  ],
};

const ALL_PERMISSIONS = new Set<Permission>(ROLE_MATRIX.owner);

export function isValidRole(value: unknown): value is Role {
  return value === "owner" || value === "admin" || value === "member" || value === "viewer";
}

export function isValidPermission(value: unknown): value is Permission {
  return typeof value === "string" && ALL_PERMISSIONS.has(value as Permission);
}

export function getRolePermissions(role: Role): ReadonlySet<Permission> {
  return new Set(ROLE_MATRIX[role]);
}

export function hasPermission(role: Role, permission: Permission): boolean {
  return ROLE_MATRIX[role].includes(permission);
}
