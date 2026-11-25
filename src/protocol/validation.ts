import { errorStatus, protocolDefaults } from "./v1.ts";
import type {
  BlobReference, ChangePage, ChangeQuery, CommitRequest, CommitResponse, DevicesResponse,
  ErrorCode, ErrorResponse, InvitationResponse, PageQuery, RedeemRequest, RedeemResponse,
  SnapshotPage, VaultLimits, VersionDescriptor, VersionsPage,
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

export function parseRedeemRequest(value: unknown): RedeemRequest {
  const fields = object(value);
  exactFields(fields, ["invitation"]);
  if (!isSecret(fields.invitation)) return invalid();
  return { invitation: fields.invitation };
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
  if (versions.some((version) => version.revision > revision || version.namespaceRevision > namespaceRevision || version.kind === "delete")) return invalid();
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
    exactFields(device, ["deviceId", "enrolledAtMs", "revokedAtMs"]);
    const { deviceId, enrolledAtMs, revokedAtMs } = device;
    if (!isId(deviceId) || !integer(enrolledAtMs) || (revokedAtMs !== null && !integer(revokedAtMs, enrolledAtMs))) return invalid();
    return { deviceId, enrolledAtMs, revokedAtMs };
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
