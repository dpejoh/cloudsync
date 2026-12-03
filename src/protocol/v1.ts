export const PROTOCOL_VERSION = 1 as const;

export function userPrefix(username?: string): string {
  return username ? `/v1/u/${encodeURIComponent(username)}` : "/v1";
}

export const endpoints = {
  invitations: "/v1/enrollment/invitations",
  redeem: "/v1/enrollment/redeem",
  authParams: "/v1/auth/params",
  authSetup: "/v1/auth/setup",
  authLogin: "/v1/auth/login",
  authPassword: "/v1/auth/password",
  authRecoveryKey: "/v1/auth/recovery-key",
  authRecover: "/v1/auth/recover",
  authTotpBegin: "/v1/auth/totp/begin",
  authTotpConfirm: "/v1/auth/totp/confirm",
  authTotpDisable: "/v1/auth/totp/disable",
  authDevices: "/v1/auth/devices",
  authDeviceRevoke: (deviceId: string) => `/v1/auth/devices/${deviceId}/revoke`,
  serverInfo: "/v1/server/info",
  adminSetup: "/v1/admin/setup",
  adminLogin: "/v1/admin/login",
  adminLogout: "/v1/admin/logout",
  adminConfig: "/v1/admin/config",
  adminInvites: "/v1/admin/invites",
  adminInvite: (inviteId: string) => `/v1/admin/invites/${encodeURIComponent(inviteId)}`,
  adminUsers: "/v1/admin/users",
  adminUser: (username: string) => `/v1/admin/users/${encodeURIComponent(username)}`,
  adminClaimUsername: "/v1/admin/claim-username",
  userSignup: "/v1/users/signup",
  forUser: (username: string | undefined, path: string) => (username && path.startsWith("/v1/") ? `/v1/u/${encodeURIComponent(username)}${path.slice(3)}` : path),
  vaults: "/v1/vaults",
  vault: (vaultId: string) => `/v1/vaults/${vaultId}`,
  vaultEndpoint: (vaultId: string | undefined, suffix: string) => (vaultId ? `/v1/vaults/${vaultId}${suffix}` : `/v1/vault${suffix}`),
  confirmKey: "/v1/vault/confirm-key",
  limits: "/v1/vault/limits",
  blob: (blobId: string) => `/v1/vault/blobs/${blobId}`,
  commits: "/v1/vault/commits",
  changes: "/v1/vault/changes",
  snapshot: "/v1/vault/snapshot",
  wake: "/v1/vault/wake",
  versions: (fileId: string) => `/v1/vault/files/${fileId}/versions`,
  devices: "/v1/devices",
  device: (deviceId: string) => `/v1/devices/${deviceId}`,
} as const;

export const errorStatus = {
  invalid_input: 400,
  unauthenticated: 401,
  totp_required: 401,
  totp_invalid: 401,
  forbidden: 403,
  key_unconfirmed: 403,
  not_found: 404,
  revision_conflict: 409,
  name_conflict: 409,
  operation_conflict: 409,
  blob_conflict: 409,
  key_conflict: 409,
  stale_operation: 409,
  invitation_invalid: 409,
  cursor_expired: 410,
  limit_exceeded: 413,
  throttled: 429,
  unavailable: 503,
} as const;

export type ErrorCode = keyof typeof errorStatus;

export interface ErrorResponse {
  error: ErrorCode;
  retryAfterSeconds?: number;
  snapshotCursor?: string;
}

const dayMs = 24 * 60 * 60 * 1000;
export const protocolDefaults = {
  maxPlaintextFileBytes: 32 * 1024 * 1024,
  maxCiphertextChunkBytes: 1024 * 1024,
  authenticationTagBytes: 16,
  maxDescriptorCharacters: 32 * 1024,
  maxPageSize: 100,
  invitationTtlMs: 10 * 60 * 1000,
  feedRetentionMs: 30 * dayMs,
  versionRetentionMs: 30 * dayMs,
  operationReplayWindowMs: 30 * dayMs,
  maxOperationClockSkewMs: 5 * 60 * 1000,
  stagedUploadLeaseMs: dayMs,
  snapshotTtlMs: dayMs,
} as const;

export interface VaultLimits {
  maxPlaintextFileBytes: number;
  maxCiphertextChunkBytes: number;
  maxPageSize: number;
  maxVaultCiphertextBytes: number;
  feedRetentionMs: number;
  versionRetentionMs: number;
  operationReplayWindowMs: number;
  stagedUploadLeaseMs: number;
  snapshotTtlMs: number;
}

export interface BlobReference {
  id: string;
  ciphertextBytes: number;
}

export const operationKinds = ["create", "update", "rename", "delete", "restore"] as const;
export type OperationKind = (typeof operationKinds)[number];

interface CommitFields {
  operationId: string;
  issuedAtMs: number;
  fileId: string;
  versionId: string;
  encryptedDescriptor: string;
  blobs: BlobReference[];
}

export type CommitRequest = CommitFields & (
  | { kind: "create"; expectedFileRevision: null; expectedNamespaceRevision: number; pathTag: string }
  | { kind: "update"; expectedFileRevision: number; pathTag: string }
  | { kind: "rename"; expectedFileRevision: number; expectedNamespaceRevision: number; pathTag: string }
  | { kind: "delete"; expectedFileRevision: number; expectedNamespaceRevision: number; pathTag: null }
  | { kind: "restore"; expectedFileRevision: number; expectedNamespaceRevision?: number; pathTag: string; restoredFromRevision: number }
);

export interface VersionDescriptor extends CommitFields {
  kind: OperationKind;
  pathTag: string | null;
  expectedFileRevision: number | null;
  expectedNamespaceRevision?: number;
  restoredFromRevision?: number;
  revision: number;
  namespaceRevision: number;
  committedAtMs: number;
}

export interface CommitResponse {
  generation: string;
  version: VersionDescriptor;
}

export interface PageQuery {
  cursor?: string;
  limit?: number;
}

export interface ChangeQuery extends PageQuery {
  afterRevision?: number;
}

export interface ChangePage {
  generation: string;
  upperRevision: number;
  changes: VersionDescriptor[];
  nextCursor: string | null;
}

export interface SnapshotPage {
  generation: string;
  snapshotId: string;
  revision: number;
  namespaceRevision: number;
  files: VersionDescriptor[]; // Current heads, including authenticated tombstones.
  nextCursor: string | null;
}

export interface VersionsPage {
  generation: string;
  versions: VersionDescriptor[];
  nextCursor: string | null;
}

export interface InvitationResponse {
  invitation: string;
  expiresAtMs: number;
}

export interface RedeemRequest {
  invitation: string;
  deviceName?: string;
}

export interface ConfirmKeyRequest {
  proof: string;
  initialize: boolean;
}

export interface RedeemResponse {
  vaultId: string;
  generation: string;
  deviceId: string;
  deviceCredential: string;
}

export interface Device {
  deviceId: string;
  enrolledAtMs: number;
  revokedAtMs: number | null;
  deviceName?: string | null;
  lastSeenAtMs?: number | null;
}

export interface DevicesResponse {
  devices: Device[];
}

export interface VaultSummary {
  vaultId: string;
  generation: string;
  encryptedName: string | null;
  createdAtMs: number;
  revision: number;
  blobBytes: number;
}

export interface VaultsResponse {
  vaults: VaultSummary[];
}

export interface CreateVaultRequest {
  vaultId?: string;
  encryptedName: string;
}

export interface UpdateVaultRequest {
  encryptedName: string;
}

export interface AuthParamsResponse {
  configured: boolean;
  vaultId: string;
  totpRequired: boolean;
  authSalt?: string;
  recoverySalt?: string;
}

export interface AuthSetupRequest {
  authSalt: string;
  authSecret: string;
  wrappedMasterKey: string;
  recoverySalt: string;
  recoveryAuthSecret: string;
  recoveryWrappedKey: string;
}

export interface AuthLoginRequest {
  authSecret: string;
  totpCode?: string;
  deviceName?: string;
}

export interface AuthLoginResponse extends RedeemResponse {
  wrappedMasterKey: string;
}

export interface AuthPasswordRequest {
  authSalt: string;
  authSecret: string;
  wrappedMasterKey: string;
  totpCode?: string;
  recoverySalt?: string;
  recoveryAuthSecret?: string;
  recoveryWrappedKey?: string;
}

export interface AuthRecoveryKeyRequest {
  recoveryAuthSecret: string;
  totpCode?: string;
}

export interface AuthRecoveryKeyResponse {
  vaultId: string;
  recoveryWrappedKey: string;
}

export interface AuthRecoverRequest {
  recoveryAuthSecret: string;
  totpCode?: string;
  authSalt: string;
  authSecret: string;
  wrappedMasterKey: string;
  deviceName?: string;
}

export interface AuthTotpBeginResponse {
  secret: string;
  uri: string;
}

export interface AuthTotpConfirmRequest {
  code: string;
}

export interface AuthTotpDisableRequest {
  authSecret: string;
  totpCode: string;
}

export interface AuthCredentialRequest {
  authSecret: string;
  totpCode?: string;
}

export type RegistrationMode = "invite" | "open" | "closed";

export interface ServerInfoResponse {
  adminConfigured: boolean;
  setupTokenRequired: boolean;
  registrationMode: RegistrationMode;
  defaultQuotaBytes: number;
}

export interface AdminSetupRequest {
  username: string;
  password: string;
  setupToken?: string;
  registrationMode?: RegistrationMode;
  defaultQuotaBytes?: number;
  maxUsers?: number | null;
}

export interface AdminLoginRequest {
  username: string;
  password: string;
}

export interface AdminSessionResponse {
  token: string;
  username: string;
  expiresAtMs: number;
}

export interface AdminConfigResponse {
  adminConfigured: boolean;
  adminUsername: string | null;
  registrationMode: RegistrationMode;
  defaultQuotaBytes: number;
  maxUsers: number | null;
}

export interface AdminUpdateConfigRequest {
  registrationMode?: RegistrationMode;
  defaultQuotaBytes?: number;
  maxUsers?: number | null;
  newPassword?: string;
}

export interface AdminInviteRequest {
  quotaBytes?: number;
  expiresInHours?: number;
}

export interface AdminInviteResponse {
  inviteId: string;
  inviteCode: string;
  quotaBytes: number;
  expiresAtMs: number;
}

export interface AdminInviteSummary {
  inviteId: string;
  quotaBytes: number;
  expiresAtMs: number;
  createdAtMs: number;
}

export interface AdminInvitesResponse {
  invites: AdminInviteSummary[];
}

export interface AdminUserSummary {
  userId: string;
  username: string;
  isPrimary: boolean;
  quotaBytes: number;
  usedBytes: number;
  vaultCount: number;
  createdAtMs: number;
  disabledAtMs: number | null;
}

export interface AdminUsersResponse {
  users: AdminUserSummary[];
}

export interface AdminUpdateUserRequest {
  quotaBytes?: number;
  disabled?: boolean;
}

export interface AdminClaimUsernameRequest {
  username: string;
}

export interface UserSignupRequest {
  inviteCode?: string;
  username: string;
  vaultId: string;
  keyProof: string;
  authSalt: string;
  authSecret: string;
  wrappedMasterKey: string;
  recoverySalt: string;
  recoveryAuthSecret: string;
  recoveryWrappedKey: string;
  deviceName?: string;
}

export interface UserSignupResponse extends RedeemResponse {
  userId: string;
  username: string;
  quotaBytes: number;
}
