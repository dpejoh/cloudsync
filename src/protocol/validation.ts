import { errorStatus, protocolDefaults } from "./v1.ts";
import type {
  AdminClaimUsernameRequest, AdminConfigResponse, AdminInviteRequest, AdminInviteResponse,
  AdminInviteSummary, AdminInvitesResponse, AdminLoginRequest, AdminSessionResponse,
  AdminSetupRequest, AdminUpdateConfigRequest, AdminUpdateUserRequest, AdminUserSummary,
  AdminUsersResponse, AuthCredentialRequest, AuthLoginRequest, AuthLoginResponse,
  AuthParamsResponse, AuthPasswordRequest, AuthRecoverRequest, AuthRecoveryKeyRequest, AuthRecoveryKeyResponse,
  AuthSetupRequest, AuthTotpBeginResponse, AuthTotpConfirmRequest, AuthTotpDisableRequest,
  BlobReference, ChangePage, ChangeQuery, CommitRequest, CommitResponse, ConfirmKeyRequest, CreateVaultRequest, DevicesResponse,
  ErrorCode, ErrorResponse, InvitationResponse, PageQuery, RedeemRequest, RedeemResponse, RegistrationMode,
  ServerInfoResponse, SnapshotPage, UpdateVaultRequest, UserSignupRequest, UserSignupResponse, VaultLimits,
  VaultSummary, VaultsResponse, VersionDescriptor, VersionsPage,
} from "./v1.ts";

export class ProtocolError extends Error {
  readonly status: (typeof errorStatus)[ErrorCode];
  readonly code: ErrorCode;

  constructor(code: ErrorCode) {
    super(code);
    this.name = "ProtocolError";
    this.code = code;
    this.status = errorStatus[code];
  }
}

type Fields = Record<string, unknown>;

function object(value: unknown): Fields {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return invalid();
  return value as Fields;
}

function invalid(): never {
  throw new ProtocolError("invalid_input");
}

function exactFields(value: Fields, fields: readonly string[]): void {
  if (Object.keys(value).some((key) => !fields.includes(key))) invalid();
}

export function isId(value: unknown): value is string {
  return typeof value === "string" && value.length === 36 && /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/.test(value);
}

function integer(value: unknown, minimum = 0): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= minimum;
}

function base64url(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || /[^A-Za-z0-9_-]/.test(value)) return false;

  const remainder = value.length % 4;
  if (remainder === 2) return /[AQgw]$/.test(value);
  if (remainder === 3) return /[AEIMQUYcgkosw048]$/.test(value);
  return remainder === 0;
}

export function isSecret(value: unknown): value is string {
  return base64url(value) && value.length === 43;
}

function cursor(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= 1024 && !/[^A-Za-z0-9_-]/.test(value);
}

function decimal(value: string): number | undefined {
  const parsed = Number(value);
  return integer(parsed) && String(parsed) === value ? parsed : undefined;
}

function blobReference(value: unknown): BlobReference {
  const fields = object(value);
  exactFields(fields, ["id", "ciphertextBytes"]);
  if (!isId(fields.id) || !integer(fields.ciphertextBytes, protocolDefaults.authenticationTagBytes)) invalid();
  if (fields.ciphertextBytes > protocolDefaults.maxCiphertextChunkBytes) throw new ProtocolError("limit_exceeded");
  return { id: fields.id, ciphertextBytes: fields.ciphertextBytes };
}

const commitFields = [
  "operationId", "issuedAtMs", "fileId", "versionId", "encryptedDescriptor", "blobs",
  "kind", "expectedFileRevision", "expectedNamespaceRevision", "pathTag", "restoredFromRevision",
] as const;

export function parseCommitRequest(value: unknown): CommitRequest {
  const fields = object(value);
  exactFields(fields, commitFields);
  const { operationId, issuedAtMs, fileId, versionId, encryptedDescriptor, kind,
    expectedFileRevision, expectedNamespaceRevision, pathTag, restoredFromRevision } = fields;

  if (!isId(operationId) || !isId(fileId) || !isId(versionId) || !integer(issuedAtMs) ||
      typeof encryptedDescriptor !== "string" || !Array.isArray(fields.blobs)) invalid();
  if (encryptedDescriptor.length > protocolDefaults.maxDescriptorCharacters) throw new ProtocolError("limit_exceeded");
  if (!base64url(encryptedDescriptor)) invalid();

  const maxPlaintextChunkBytes = protocolDefaults.maxCiphertextChunkBytes - protocolDefaults.authenticationTagBytes;
  const maxChunks = Math.ceil(protocolDefaults.maxPlaintextFileBytes / maxPlaintextChunkBytes);
  if (fields.blobs.length > maxChunks) throw new ProtocolError("limit_exceeded");
  const blobs = Array.from(fields.blobs, blobReference);
  if (new Set(blobs.map(({ id }) => id)).size !== blobs.length) invalid();
  const plaintextBytes = blobs.reduce((total, chunk) => total + chunk.ciphertextBytes - protocolDefaults.authenticationTagBytes, 0);
  if (plaintextBytes > protocolDefaults.maxPlaintextFileBytes) throw new ProtocolError("limit_exceeded");

  const shared = { operationId, issuedAtMs, fileId, versionId, encryptedDescriptor, blobs };
  if (kind !== "restore" && Object.hasOwn(fields, "restoredFromRevision")) invalid();

  if (kind === "create") {
    if (expectedFileRevision !== null || !integer(expectedNamespaceRevision) || !isSecret(pathTag)) return invalid();
    return { ...shared, kind, expectedFileRevision, expectedNamespaceRevision, pathTag };
  }

  if (!integer(expectedFileRevision, 1)) return invalid();
  switch (kind) {
    case "update":
      if (Object.hasOwn(fields, "expectedNamespaceRevision") || !isSecret(pathTag)) return invalid();
      return { ...shared, kind, expectedFileRevision, pathTag };
    case "rename":
      if (!integer(expectedNamespaceRevision) || !isSecret(pathTag)) return invalid();
      return { ...shared, kind, expectedFileRevision, expectedNamespaceRevision, pathTag };
    case "delete":
      if (!integer(expectedNamespaceRevision) || pathTag !== null || blobs.length !== 0) return invalid();
      return { ...shared, kind, expectedFileRevision, expectedNamespaceRevision, pathTag };
    case "restore":
      if (!isSecret(pathTag) || !integer(restoredFromRevision, 1)) return invalid();
      if (!Object.hasOwn(fields, "expectedNamespaceRevision")) {
        return { ...shared, kind, expectedFileRevision, pathTag, restoredFromRevision };
      }
      if (!integer(expectedNamespaceRevision)) return invalid();
      return { ...shared, kind, expectedFileRevision, expectedNamespaceRevision, pathTag, restoredFromRevision };
    default:
      return invalid();
  }
}

export function canonicalCommit(request: CommitRequest): string {
  return JSON.stringify(parseCommitRequest(request));
}

function isDeviceName(value: unknown): value is string {
  return typeof value === "string" && value.trim().length >= 1 && value.length <= 64 && !/[\u0000-\u001f\u007f]/.test(value);
}

export function parseRedeemRequest(value: unknown): RedeemRequest {
  const fields = object(value);
  exactFields(fields, ["invitation", "deviceName"]);
  if (!isSecret(fields.invitation)) return invalid();
  if (!Object.hasOwn(fields, "deviceName") || fields.deviceName === undefined) {
    return { invitation: fields.invitation };
  }
  if (!isDeviceName(fields.deviceName)) return invalid();
  return { invitation: fields.invitation, deviceName: fields.deviceName.trim() };
}

export function parseCreateVaultRequest(value: unknown): CreateVaultRequest {
  const fields = object(value);
  exactFields(fields, ["vaultId", "encryptedName"]);
  if (typeof fields.encryptedName !== "string" || fields.encryptedName.length < 22 ||
      fields.encryptedName.length > 2048 || !base64url(fields.encryptedName)) return invalid();
  if (!Object.hasOwn(fields, "vaultId") || fields.vaultId === undefined) {
    return { encryptedName: fields.encryptedName };
  }
  if (!isId(fields.vaultId)) return invalid();
  return { vaultId: fields.vaultId, encryptedName: fields.encryptedName };
}

export function parseUpdateVaultRequest(value: unknown): UpdateVaultRequest {
  const fields = object(value);
  exactFields(fields, ["encryptedName"]);
  if (typeof fields.encryptedName !== "string" || fields.encryptedName.length < 22 ||
      fields.encryptedName.length > 2048 || !base64url(fields.encryptedName)) return invalid();
  return { encryptedName: fields.encryptedName };
}

export function parseVaultSummary(value: unknown): VaultSummary {
  const fields = object(value);
  exactFields(fields, ["vaultId", "generation", "encryptedName", "createdAtMs", "revision", "blobBytes"]);
  const { vaultId, generation, encryptedName, createdAtMs, revision, blobBytes } = fields;
  if (!isId(vaultId) || !isId(generation) || !integer(createdAtMs) || !integer(revision) || !integer(blobBytes)) return invalid();
  if (encryptedName !== null && (typeof encryptedName !== "string" || encryptedName.length < 22 || encryptedName.length > 2048 || !base64url(encryptedName))) {
    return invalid();
  }
  return { vaultId, generation, encryptedName, createdAtMs, revision, blobBytes };
}

export function parseVaultsResponse(value: unknown): VaultsResponse {
  const fields = object(value);
  exactFields(fields, ["vaults"]);
  if (!Array.isArray(fields.vaults) || fields.vaults.length > 100) return invalid();
  return { vaults: Array.from(fields.vaults, parseVaultSummary) };
}

export function parseConfirmKeyRequest(value: unknown): ConfirmKeyRequest {
  const fields = object(value);
  exactFields(fields, ["proof", "initialize"]);
  if (!isSecret(fields.proof) || typeof fields.initialize !== "boolean") return invalid();
  return { proof: fields.proof, initialize: fields.initialize };
}

export function parsePageQuery(query: URLSearchParams, kind: "changes"): ChangeQuery;
export function parsePageQuery(query: URLSearchParams, kind: "snapshot" | "versions"): PageQuery;
export function parsePageQuery(query: URLSearchParams, kind: "changes" | "snapshot" | "versions"): ChangeQuery {
  const result: ChangeQuery = {};
  const seen = new Set<string>();
  for (const [key, value] of query) {
    if (seen.has(key)) invalid();
    seen.add(key);
    const numeric = decimal(value);
    if (key === "cursor" && cursor(value)) {
      result.cursor = value;
    } else if (key === "limit" && numeric !== undefined && numeric > 0) {
      if (numeric > protocolDefaults.maxPageSize) throw new ProtocolError("limit_exceeded");
      result.limit = numeric;
    } else if (key === "afterRevision" && kind === "changes" && numeric !== undefined) {
      result.afterRevision = numeric;
    } else {
      invalid();
    }
  }
  if (result.cursor !== undefined && result.afterRevision !== undefined) invalid();
  return result;
}

export function parseVersionDescriptor(value: unknown): VersionDescriptor {
  const fields = object(value);
  const { revision, namespaceRevision, committedAtMs, ...commit } = fields;
  if (!integer(revision, 1) || !integer(namespaceRevision) || namespaceRevision > revision || !integer(committedAtMs)) return invalid();
  const request = parseCommitRequest(commit);
  if (request.expectedFileRevision !== null && request.expectedFileRevision >= revision) return invalid();
  if (request.kind === "restore" && request.restoredFromRevision > request.expectedFileRevision) return invalid();
  return { ...request, revision, namespaceRevision, committedAtMs };
}

export function parseCommitResponse(value: unknown): CommitResponse {
  const fields = object(value);
  exactFields(fields, ["generation", "version"]);
  if (!isId(fields.generation)) return invalid();
  return { generation: fields.generation, version: parseVersionDescriptor(fields.version) };
}

function readPage(value: unknown, entries: string, metadata: readonly string[]) {
  const fields = object(value);
  exactFields(fields, ["generation", "nextCursor", entries, ...metadata]);
  const { generation, nextCursor } = fields;
  const values = fields[entries];
  if (!isId(generation) || (nextCursor !== null && !cursor(nextCursor)) ||
      !Array.isArray(values) || values.length > protocolDefaults.maxPageSize) return invalid();
  if (nextCursor !== null && values.length === 0) return invalid();
  return { fields, generation, nextCursor, versions: Array.from(values, parseVersionDescriptor) };
}

export function parseChangePage(value: unknown): ChangePage {
  const { fields, generation, nextCursor, versions } = readPage(value, "changes", ["upperRevision"]);
  const { upperRevision } = fields;
  if (!integer(upperRevision)) return invalid();
  let previousRevision: number | undefined;
  for (const change of versions) {
    if (change.revision > upperRevision || (previousRevision !== undefined && change.revision !== previousRevision + 1)) return invalid();
    previousRevision = change.revision;
  }
  if (previousRevision !== undefined && (previousRevision === upperRevision) !== (nextCursor === null)) return invalid();
  return { generation, nextCursor, upperRevision, changes: versions };
}

export function parseSnapshotPage(value: unknown): SnapshotPage {
  const { fields, generation, nextCursor, versions } = readPage(value, "files", ["snapshotId", "revision", "namespaceRevision"]);
  const { snapshotId, revision, namespaceRevision } = fields;
  if (!isId(snapshotId) || !integer(revision) || !integer(namespaceRevision) || namespaceRevision > revision) return invalid();
  if (versions.some((version) => version.revision > revision || version.namespaceRevision > namespaceRevision)) return invalid();
  if (new Set(versions.map(({ fileId }) => fileId)).size !== versions.length) return invalid();
  return { generation, nextCursor, snapshotId, revision, namespaceRevision, files: versions };
}

export function parseVersionsPage(value: unknown): VersionsPage {
  const { generation, nextCursor, versions } = readPage(value, "versions", []);
  return { generation, nextCursor, versions };
}

export function parseInvitationResponse(value: unknown): InvitationResponse {
  const fields = object(value);
  exactFields(fields, ["invitation", "expiresAtMs"]);
  if (!isSecret(fields.invitation) || !integer(fields.expiresAtMs)) return invalid();
  return { invitation: fields.invitation, expiresAtMs: fields.expiresAtMs };
}

export function parseRedeemResponse(value: unknown): RedeemResponse {
  const fields = object(value);
  exactFields(fields, ["vaultId", "generation", "deviceId", "deviceCredential"]);
  const { vaultId, generation, deviceId, deviceCredential } = fields;
  if (!isId(vaultId) || !isId(generation) || !isId(deviceId) || !isSecret(deviceCredential)) return invalid();
  return { vaultId, generation, deviceId, deviceCredential };
}

export function parseDevicesResponse(value: unknown): DevicesResponse {
  const fields = object(value);
  exactFields(fields, ["devices"]);
  if (!Array.isArray(fields.devices)) return invalid();
  const devices = Array.from(fields.devices, (value) => {
    const device = object(value);
    exactFields(device, ["deviceId", "enrolledAtMs", "revokedAtMs", "deviceName", "lastSeenAtMs"]);
    const { deviceId, enrolledAtMs, revokedAtMs, deviceName, lastSeenAtMs } = device;
    if (!isId(deviceId) || !integer(enrolledAtMs) || (revokedAtMs !== null && !integer(revokedAtMs, enrolledAtMs))) return invalid();
    if (deviceName !== undefined && deviceName !== null && !isDeviceName(deviceName)) return invalid();
    if (lastSeenAtMs !== undefined && lastSeenAtMs !== null && !integer(lastSeenAtMs)) return invalid();
    return {
      deviceId,
      enrolledAtMs,
      revokedAtMs,
      ...(deviceName !== undefined ? { deviceName } : {}),
      ...(lastSeenAtMs !== undefined ? { lastSeenAtMs } : {}),
    };
  });
  return { devices };
}

export function parseErrorResponse(value: unknown, status: number): ErrorResponse {
  const fields = object(value);
  exactFields(fields, ["error", "retryAfterSeconds", "snapshotCursor"]);
  if (typeof fields.error !== "string" || !Object.hasOwn(errorStatus, fields.error)) return invalid();
  const error = fields.error as ErrorCode;
  if (errorStatus[error] !== status) return invalid();
  if (error === "throttled") {
    if (!integer(fields.retryAfterSeconds, 1) || Object.hasOwn(fields, "snapshotCursor")) return invalid();
    return { error, retryAfterSeconds: fields.retryAfterSeconds };
  }
  if (error === "cursor_expired" && cursor(fields.snapshotCursor)) {
    if (Object.hasOwn(fields, "retryAfterSeconds")) return invalid();
    return { error, snapshotCursor: fields.snapshotCursor };
  }
  if (Object.hasOwn(fields, "snapshotCursor") || Object.hasOwn(fields, "retryAfterSeconds")) return invalid();
  return { error };
}

export function parseLimits(value: unknown): VaultLimits {
  const fields = object(value);
  exactFields(fields, [
    "maxPlaintextFileBytes", "maxCiphertextChunkBytes", "maxPageSize", "maxVaultCiphertextBytes", "feedRetentionMs",
    "versionRetentionMs", "operationReplayWindowMs", "stagedUploadLeaseMs", "snapshotTtlMs",
  ]);
  const { maxPlaintextFileBytes, maxCiphertextChunkBytes, maxPageSize, maxVaultCiphertextBytes, feedRetentionMs,
    versionRetentionMs, operationReplayWindowMs, stagedUploadLeaseMs, snapshotTtlMs } = fields;
  if (!integer(maxPlaintextFileBytes, 1) || maxPlaintextFileBytes > protocolDefaults.maxPlaintextFileBytes ||
      !integer(maxCiphertextChunkBytes, protocolDefaults.authenticationTagBytes + 1) ||
      maxCiphertextChunkBytes > protocolDefaults.maxCiphertextChunkBytes ||
      !integer(maxPageSize, 1) || maxPageSize > protocolDefaults.maxPageSize || !integer(maxVaultCiphertextBytes, 1) ||
      !integer(feedRetentionMs, 1) || !integer(versionRetentionMs, 1) || !integer(operationReplayWindowMs, 1) ||
      !integer(stagedUploadLeaseMs, 1) || !integer(snapshotTtlMs, 1)) return invalid();
  return {
    maxPlaintextFileBytes, maxCiphertextChunkBytes, maxPageSize, maxVaultCiphertextBytes, feedRetentionMs,
    versionRetentionMs, operationReplayWindowMs, stagedUploadLeaseMs, snapshotTtlMs,
  };
}

function isSalt(value: unknown): value is string {
  return base64url(value) && value.length === 22;
}

function isWrappedBlob(value: unknown): value is string {
  return base64url(value) && value.length >= 32 && value.length <= 2048;
}

function isTotpCode(value: unknown): value is string {
  return typeof value === "string" && /^\d{6}$/.test(value.trim());
}

export function parseAuthParamsResponse(value: unknown): AuthParamsResponse {
  const fields = object(value);
  exactFields(fields, ["configured", "vaultId", "totpRequired", "authSalt", "recoverySalt"]);
  const { configured, vaultId, totpRequired, authSalt, recoverySalt } = fields;
  if (typeof configured !== "boolean" || !isId(vaultId) || typeof totpRequired !== "boolean") return invalid();
  if (authSalt !== undefined && !isSalt(authSalt)) return invalid();
  if (recoverySalt !== undefined && !isSalt(recoverySalt)) return invalid();
  return {
    configured,
    vaultId,
    totpRequired,
    ...(authSalt === undefined ? {} : { authSalt }),
    ...(recoverySalt === undefined ? {} : { recoverySalt }),
  };
}

export function parseAuthSetupRequest(value: unknown): AuthSetupRequest {
  const fields = object(value);
  exactFields(fields, ["authSalt", "authSecret", "wrappedMasterKey", "recoverySalt", "recoveryAuthSecret", "recoveryWrappedKey"]);
  const { authSalt, authSecret, wrappedMasterKey, recoverySalt, recoveryAuthSecret, recoveryWrappedKey } = fields;
  if (!isSalt(authSalt) || !isSecret(authSecret) || !isWrappedBlob(wrappedMasterKey) ||
      !isSalt(recoverySalt) || !isSecret(recoveryAuthSecret) || !isWrappedBlob(recoveryWrappedKey)) {
    return invalid();
  }
  return { authSalt, authSecret, wrappedMasterKey, recoverySalt, recoveryAuthSecret, recoveryWrappedKey };
}

export function parseAuthLoginRequest(value: unknown): AuthLoginRequest {
  const fields = object(value);
  exactFields(fields, ["authSecret", "totpCode", "deviceName"]);
  const { authSecret, totpCode, deviceName } = fields;
  if (!isSecret(authSecret)) return invalid();
  if (totpCode !== undefined && !isTotpCode(totpCode)) return invalid();
  if (deviceName !== undefined && !isDeviceName(deviceName)) return invalid();
  return {
    authSecret,
    ...(totpCode === undefined ? {} : { totpCode: totpCode.trim() }),
    ...(deviceName === undefined ? {} : { deviceName: deviceName.trim() }),
  };
}

export function parseAuthLoginResponse(value: unknown): AuthLoginResponse {
  const fields = object(value);
  exactFields(fields, ["vaultId", "generation", "deviceId", "deviceCredential", "wrappedMasterKey"]);
  const { vaultId, generation, deviceId, deviceCredential, wrappedMasterKey } = fields;
  if (!isId(vaultId) || !isId(generation) || !isId(deviceId) || !isSecret(deviceCredential) || !isWrappedBlob(wrappedMasterKey)) {
    return invalid();
  }
  return { vaultId, generation, deviceId, deviceCredential, wrappedMasterKey };
}

export function parseAuthPasswordRequest(value: unknown): AuthPasswordRequest {
  const fields = object(value);
  exactFields(fields, ["authSalt", "authSecret", "wrappedMasterKey", "totpCode", "recoverySalt", "recoveryAuthSecret", "recoveryWrappedKey"]);
  const { authSalt, authSecret, wrappedMasterKey, totpCode, recoverySalt, recoveryAuthSecret, recoveryWrappedKey } = fields;
  if (!isSalt(authSalt) || !isSecret(authSecret) || !isWrappedBlob(wrappedMasterKey)) return invalid();
  if (totpCode !== undefined && !isTotpCode(totpCode)) return invalid();
  const hasAnyRecovery = recoverySalt !== undefined || recoveryAuthSecret !== undefined || recoveryWrappedKey !== undefined;
  if (hasAnyRecovery && (!isSalt(recoverySalt) || !isSecret(recoveryAuthSecret) || !isWrappedBlob(recoveryWrappedKey))) {
    return invalid();
  }
  return {
    authSalt,
    authSecret,
    wrappedMasterKey,
    ...(totpCode === undefined ? {} : { totpCode: totpCode.trim() }),
    ...(hasAnyRecovery ? {
      recoverySalt: recoverySalt as string,
      recoveryAuthSecret: recoveryAuthSecret as string,
      recoveryWrappedKey: recoveryWrappedKey as string,
    } : {}),
  };
}

export function parseAuthRecoveryKeyRequest(value: unknown): AuthRecoveryKeyRequest {
  const fields = object(value);
  exactFields(fields, ["recoveryAuthSecret", "totpCode"]);
  const { recoveryAuthSecret, totpCode } = fields;
  if (!isSecret(recoveryAuthSecret)) return invalid();
  if (totpCode !== undefined && !isTotpCode(totpCode)) return invalid();
  return { recoveryAuthSecret, ...(totpCode === undefined ? {} : { totpCode: totpCode.trim() }) };
}

export function parseAuthRecoveryKeyResponse(value: unknown): AuthRecoveryKeyResponse {
  const fields = object(value);
  exactFields(fields, ["vaultId", "recoveryWrappedKey"]);
  const { vaultId, recoveryWrappedKey } = fields;
  if (!isId(vaultId) || !isWrappedBlob(recoveryWrappedKey)) return invalid();
  return { vaultId, recoveryWrappedKey };
}

export function parseAuthRecoverRequest(value: unknown): AuthRecoverRequest {
  const fields = object(value);
  exactFields(fields, ["recoveryAuthSecret", "totpCode", "authSalt", "authSecret", "wrappedMasterKey", "deviceName"]);
  const { recoveryAuthSecret, totpCode, authSalt, authSecret, wrappedMasterKey, deviceName } = fields;
  if (!isSecret(recoveryAuthSecret) || !isSalt(authSalt) || !isSecret(authSecret) || !isWrappedBlob(wrappedMasterKey)) return invalid();
  if (totpCode !== undefined && !isTotpCode(totpCode)) return invalid();
  if (deviceName !== undefined && !isDeviceName(deviceName)) return invalid();
  return {
    recoveryAuthSecret,
    authSalt,
    authSecret,
    wrappedMasterKey,
    ...(totpCode === undefined ? {} : { totpCode: totpCode.trim() }),
    ...(deviceName === undefined ? {} : { deviceName: deviceName.trim() }),
  };
}

export function parseAuthTotpBeginResponse(value: unknown): AuthTotpBeginResponse {
  const fields = object(value);
  exactFields(fields, ["secret", "uri"]);
  const { secret, uri } = fields;
  if (typeof secret !== "string" || secret.length < 16 || secret.length > 64 || typeof uri !== "string" || !uri.startsWith("otpauth://totp/")) {
    return invalid();
  }
  return { secret, uri };
}

export function parseAuthTotpConfirmRequest(value: unknown): AuthTotpConfirmRequest {
  const fields = object(value);
  exactFields(fields, ["code"]);
  if (!isTotpCode(fields.code)) return invalid();
  return { code: fields.code.trim() };
}

export function parseAuthTotpDisableRequest(value: unknown): AuthTotpDisableRequest {
  const fields = object(value);
  exactFields(fields, ["authSecret", "totpCode"]);
  const { authSecret, totpCode } = fields;
  if (!isSecret(authSecret) || !isTotpCode(totpCode)) return invalid();
  return { authSecret, totpCode: totpCode.trim() };
}

export function parseAuthCredentialRequest(value: unknown): AuthCredentialRequest {
  const fields = object(value);
  exactFields(fields, ["authSecret", "totpCode"]);
  const { authSecret, totpCode } = fields;
  if (!isSecret(authSecret)) return invalid();
  if (totpCode !== undefined && !isTotpCode(totpCode)) return invalid();
  return { authSecret, ...(totpCode === undefined ? {} : { totpCode: totpCode.trim() }) };
}

const reservedUsernames = new Set([
  "admin", "root", "system", "vault", "vaults", "auth", "users", "user", "u", "enrollment", "devices", "readyz", "metrics",
]);
const minUserQuotaBytes = 1024 * 1024;
const maxUserQuotaBytes = 1024 * 1024 ** 3;
export const defaultUserQuotaBytes = 1024 * 1024 * 1024;
export const defaultUserInviteHours = 72;

export function normalizeUsername(value: string): string {
  return value.trim().toLowerCase();
}

export function isUsername(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (value !== normalizeUsername(value)) return false;
  return /^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/.test(value) && !reservedUsernames.has(value);
}

function isQuotaBytes(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= minUserQuotaBytes && value <= maxUserQuotaBytes;
}

export function isRegistrationMode(value: unknown): value is RegistrationMode {
  return value === "invite" || value === "open" || value === "closed";
}

function isAdminUsername(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const normalized = normalizeUsername(value);
  return /^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/.test(normalized);
}

function isAdminPassword(value: unknown): value is string {
  return typeof value === "string" && value.length >= 12 && value.length <= 256;
}

export function parseServerInfoResponse(value: unknown): ServerInfoResponse {
  const fields = object(value);
  exactFields(fields, ["adminConfigured", "setupTokenRequired", "registrationMode", "defaultQuotaBytes"]);
  const { adminConfigured, setupTokenRequired, registrationMode, defaultQuotaBytes } = fields;
  if (typeof adminConfigured !== "boolean" || typeof setupTokenRequired !== "boolean" ||
      !isRegistrationMode(registrationMode) || !isQuotaBytes(defaultQuotaBytes)) {
    return invalid();
  }
  return { adminConfigured, setupTokenRequired, registrationMode, defaultQuotaBytes };
}

export function parseAdminSetupRequest(value: unknown): AdminSetupRequest {
  const fields = object(value);
  exactFields(fields, ["username", "password", "setupToken", "registrationMode", "defaultQuotaBytes", "maxUsers"]);
  const { username, password, setupToken, registrationMode, defaultQuotaBytes, maxUsers } = fields;
  if (!isAdminUsername(username) || !isAdminPassword(password)) return invalid();
  if (setupToken !== undefined && (typeof setupToken !== "string" || setupToken.trim().length === 0 || setupToken.length > 256)) return invalid();
  if (registrationMode !== undefined && !isRegistrationMode(registrationMode)) return invalid();
  if (defaultQuotaBytes !== undefined && !isQuotaBytes(defaultQuotaBytes)) return invalid();
  if (maxUsers !== undefined && maxUsers !== null && (!integer(maxUsers, 1) || maxUsers > 100_000)) return invalid();
  return {
    username: normalizeUsername(username),
    password,
    ...(setupToken === undefined ? {} : { setupToken: setupToken.trim() }),
    ...(registrationMode === undefined ? {} : { registrationMode }),
    ...(defaultQuotaBytes === undefined ? {} : { defaultQuotaBytes }),
    ...(maxUsers === undefined ? {} : { maxUsers }),
  };
}

export function parseAdminLoginRequest(value: unknown): AdminLoginRequest {
  const fields = object(value);
  exactFields(fields, ["username", "password"]);
  const { username, password } = fields;
  if (typeof username !== "string" || typeof password !== "string" || !username.trim() || !password || password.length > 256) {
    return invalid();
  }
  return { username: normalizeUsername(username), password };
}

export function parseAdminSessionResponse(value: unknown): AdminSessionResponse {
  const fields = object(value);
  exactFields(fields, ["token", "username", "expiresAtMs"]);
  const { token, username, expiresAtMs } = fields;
  if (!isSecret(token) || typeof username !== "string" || !integer(expiresAtMs)) return invalid();
  return { token, username, expiresAtMs };
}

export function parseAdminConfigResponse(value: unknown): AdminConfigResponse {
  const fields = object(value);
  exactFields(fields, ["adminConfigured", "adminUsername", "registrationMode", "defaultQuotaBytes", "maxUsers"]);
  const { adminConfigured, adminUsername, registrationMode, defaultQuotaBytes, maxUsers } = fields;
  if (typeof adminConfigured !== "boolean" || (adminUsername !== null && typeof adminUsername !== "string") ||
      !isRegistrationMode(registrationMode) || !isQuotaBytes(defaultQuotaBytes) ||
      (maxUsers !== null && !integer(maxUsers, 1))) {
    return invalid();
  }
  return { adminConfigured, adminUsername, registrationMode, defaultQuotaBytes, maxUsers };
}

export function parseAdminUpdateConfigRequest(value: unknown): AdminUpdateConfigRequest {
  const fields = object(value);
  exactFields(fields, ["registrationMode", "defaultQuotaBytes", "maxUsers", "newPassword"]);
  const { registrationMode, defaultQuotaBytes, maxUsers, newPassword } = fields;
  if (registrationMode === undefined && defaultQuotaBytes === undefined && maxUsers === undefined && newPassword === undefined) {
    return invalid();
  }
  if (registrationMode !== undefined && !isRegistrationMode(registrationMode)) return invalid();
  if (defaultQuotaBytes !== undefined && !isQuotaBytes(defaultQuotaBytes)) return invalid();
  if (maxUsers !== undefined && maxUsers !== null && (!integer(maxUsers, 1) || maxUsers > 100_000)) return invalid();
  if (newPassword !== undefined && !isAdminPassword(newPassword)) return invalid();
  return {
    ...(registrationMode === undefined ? {} : { registrationMode }),
    ...(defaultQuotaBytes === undefined ? {} : { defaultQuotaBytes }),
    ...(maxUsers === undefined ? {} : { maxUsers }),
    ...(newPassword === undefined ? {} : { newPassword }),
  };
}

export function parseAdminInviteRequest(value: unknown): AdminInviteRequest {
  const fields = object(value);
  exactFields(fields, ["quotaBytes", "expiresInHours"]);
  const { quotaBytes, expiresInHours } = fields;
  if (quotaBytes !== undefined && !isQuotaBytes(quotaBytes)) return invalid();
  if (expiresInHours !== undefined && (!integer(expiresInHours, 1) || expiresInHours > 720)) return invalid();
  return {
    ...(quotaBytes === undefined ? {} : { quotaBytes }),
    ...(expiresInHours === undefined ? {} : { expiresInHours }),
  };
}

export function parseAdminInviteResponse(value: unknown): AdminInviteResponse {
  const fields = object(value);
  exactFields(fields, ["inviteId", "inviteCode", "quotaBytes", "expiresAtMs"]);
  const { inviteId, inviteCode, quotaBytes, expiresAtMs } = fields;
  if (typeof inviteId !== "string" || !inviteId || !isSecret(inviteCode) || !isQuotaBytes(quotaBytes) || !integer(expiresAtMs)) return invalid();
  return { inviteId, inviteCode, quotaBytes, expiresAtMs };
}

export function parseAdminInviteSummary(value: unknown): AdminInviteSummary {
  const fields = object(value);
  exactFields(fields, ["inviteId", "quotaBytes", "expiresAtMs", "createdAtMs"]);
  const { inviteId, quotaBytes, expiresAtMs, createdAtMs } = fields;
  if (typeof inviteId !== "string" || !inviteId || !isQuotaBytes(quotaBytes) || !integer(expiresAtMs) || !integer(createdAtMs)) return invalid();
  return { inviteId, quotaBytes, expiresAtMs, createdAtMs };
}

export function parseAdminInvitesResponse(value: unknown): AdminInvitesResponse {
  const fields = object(value);
  exactFields(fields, ["invites"]);
  if (!Array.isArray(fields.invites)) return invalid();
  return { invites: Array.from(fields.invites, parseAdminInviteSummary) };
}

export function parseAdminUserSummary(value: unknown): AdminUserSummary {
  const fields = object(value);
  exactFields(fields, ["userId", "username", "isPrimary", "quotaBytes", "usedBytes", "vaultCount", "createdAtMs", "disabledAtMs"]);
  const { userId, username, isPrimary, quotaBytes, usedBytes, vaultCount, createdAtMs, disabledAtMs } = fields;
  if (!isId(userId) || !isUsername(username) || typeof isPrimary !== "boolean" || !isQuotaBytes(quotaBytes) ||
      !integer(usedBytes) || !integer(vaultCount) || !integer(createdAtMs) || (disabledAtMs !== null && !integer(disabledAtMs))) {
    return invalid();
  }
  return { userId, username, isPrimary, quotaBytes, usedBytes, vaultCount, createdAtMs, disabledAtMs };
}

export function parseAdminUsersResponse(value: unknown): AdminUsersResponse {
  const fields = object(value);
  exactFields(fields, ["users"]);
  if (!Array.isArray(fields.users)) return invalid();
  return { users: Array.from(fields.users, parseAdminUserSummary) };
}

export function parseAdminUpdateUserRequest(value: unknown): AdminUpdateUserRequest {
  const fields = object(value);
  exactFields(fields, ["quotaBytes", "disabled"]);
  const { quotaBytes, disabled } = fields;
  if (quotaBytes === undefined && disabled === undefined) return invalid();
  if (quotaBytes !== undefined && !isQuotaBytes(quotaBytes)) return invalid();
  if (disabled !== undefined && typeof disabled !== "boolean") return invalid();
  return {
    ...(quotaBytes === undefined ? {} : { quotaBytes }),
    ...(disabled === undefined ? {} : { disabled }),
  };
}

export function parseAdminClaimUsernameRequest(value: unknown): AdminClaimUsernameRequest {
  const fields = object(value);
  exactFields(fields, ["username"]);
  if (typeof fields.username !== "string") return invalid();
  const normalized = normalizeUsername(fields.username);
  if (!isUsername(normalized)) return invalid();
  return { username: normalized };
}

export function parseUserSignupRequest(value: unknown): UserSignupRequest {
  const fields = object(value);
  exactFields(fields, [
    "inviteCode", "username", "vaultId", "keyProof", "authSalt", "authSecret", "wrappedMasterKey",
    "recoverySalt", "recoveryAuthSecret", "recoveryWrappedKey", "deviceName",
  ]);
  const {
    inviteCode, username, vaultId, keyProof, authSalt, authSecret, wrappedMasterKey,
    recoverySalt, recoveryAuthSecret, recoveryWrappedKey, deviceName,
  } = fields;
  if (typeof username !== "string") return invalid();
  const normalized = normalizeUsername(username);
  const trimmedInvite = typeof inviteCode === "string" ? inviteCode.trim() : undefined;
  if (inviteCode !== undefined && trimmedInvite !== "" && !isSecret(trimmedInvite)) return invalid();
  if (!isUsername(normalized) || !isId(vaultId) || !base64url(keyProof) || keyProof.length !== 43 ||
      !isSalt(authSalt) || !isSecret(authSecret) || !isWrappedBlob(wrappedMasterKey) ||
      !isSalt(recoverySalt) || !isSecret(recoveryAuthSecret) || !isWrappedBlob(recoveryWrappedKey)) {
    return invalid();
  }
  if (deviceName !== undefined && !isDeviceName(deviceName)) return invalid();
  return {
    ...(trimmedInvite ? { inviteCode: trimmedInvite } : {}),
    username: normalized,
    vaultId,
    keyProof,
    authSalt,
    authSecret,
    wrappedMasterKey,
    recoverySalt,
    recoveryAuthSecret,
    recoveryWrappedKey,
    ...(deviceName === undefined ? {} : { deviceName: deviceName.trim() }),
  };
}

export function parseUserSignupResponse(value: unknown): UserSignupResponse {
  const fields = object(value);
  exactFields(fields, ["userId", "username", "quotaBytes", "vaultId", "generation", "deviceId", "deviceCredential"]);
  const { userId, username, quotaBytes, vaultId, generation, deviceId, deviceCredential } = fields;
  if (!isId(userId) || !isUsername(username) || !isQuotaBytes(quotaBytes) ||
      !isId(vaultId) || !isId(generation) || !isId(deviceId) || !isSecret(deviceCredential)) {
    return invalid();
  }
  return { userId, username, quotaBytes, vaultId, generation, deviceId, deviceCredential };
}
