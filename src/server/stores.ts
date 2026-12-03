import type {
  ChangePage, ChangeQuery, CommitRequest, CommitResponse, Device, PageQuery,
  RegistrationMode, SnapshotPage, VaultLimits, VaultSummary, VersionsPage,
} from "../protocol/v1.ts";

export type Awaitable<T> = T | Promise<T>;

export interface VaultIdentity {
  vaultId: string;
  generation: string;
}

export type Authority = { kind: "owner" } | { kind: "device"; deviceId: string; keyConfirmed: boolean };

export interface BlobObject {
  id: string;
  objectKey: string;
  ciphertextBytes: number;
  digest: string;
}

export interface StagedBlob extends BlobObject {
  ready: boolean;
}

export interface AccountRecord {
  authSalt: string;
  authVerifier: string;
  wrappedMasterKey: string;
  recoverySalt: string;
  recoveryVerifier: string;
  recoveryWrappedKey: string;
  totpSecret: string | null;
  totpPendingSecret: string | null;
  totpEnabled: boolean;
  totpLastStep: number;
  updatedAtMs: number;
}

export interface UserRecord {
  userId: string;
  username: string;
  isPrimary: boolean;
  quotaBytes: number;
  createdAtMs: number;
  disabledAtMs: number | null;
}

export interface UserInviteRecord {
  inviteId: string;
  verifier: string;
  quotaBytes: number;
  expiresAtMs: number;
  createdAtMs: number;
}

export interface ServerConfigRecord {
  adminUsername: string | null;
  adminSalt: string | null;
  adminHash: string | null;
  registrationMode: RegistrationMode;
  defaultQuotaBytes: number;
  maxUsers: number | null;
  setupAtMs: number | null;
}

export interface VaultStore {
  readonly limits: VaultLimits;
  checkReady(): Awaitable<void>;
  headRevision?(): Awaitable<{ revision: number; generation: string }>;
  vaultSummary?(): Awaitable<VaultSummary>;
  setEncryptedName?(encryptedName: string): Awaitable<VaultSummary>;
  setQuotaBytes?(quotaBytes: number): Awaitable<void>;
  setTenantDisabled?(disabled: boolean): Awaitable<void>;
  isTenantDisabled?(): Awaitable<boolean>;
  ownerVerifier?(): Awaitable<string>;
  getServerConfig?(): Awaitable<ServerConfigRecord>;
  setupAdmin?(record: {
    username: string;
    salt: string;
    hash: string;
    registrationMode: RegistrationMode;
    defaultQuotaBytes: number;
    maxUsers: number | null;
    now: number;
  }): Awaitable<ServerConfigRecord>;
  updateServerConfig?(patch: {
    registrationMode?: RegistrationMode;
    defaultQuotaBytes?: number;
    maxUsers?: number | null;
    adminSalt?: string;
    adminHash?: string;
  }): Awaitable<ServerConfigRecord>;
  createAdminSession?(tokenHash: string, expiresAtMs: number, now: number): Awaitable<void>;
  verifyAdminSession?(tokenHash: string, now: number): Awaitable<boolean>;
  deleteAdminSession?(tokenHash: string): Awaitable<void>;
  issueUserInvite?(inviteId: string, verifier: string, quotaBytes: number, expiresAtMs: number, now: number): Awaitable<void>;
  listUserInvites?(now: number): Awaitable<UserInviteRecord[]>;
  revokeUserInvite?(inviteId: string): Awaitable<boolean>;
  consumeUserInvite?(verifier: string, now: number): Awaitable<{ quotaBytes: number }>;
  createUser?(record: UserRecord): Awaitable<void>;
  getUserByUsername?(username: string): Awaitable<UserRecord | null>;
  listUsers?(): Awaitable<UserRecord[]>;
  updateUser?(username: string, patch: { quotaBytes?: number; disabledAtMs?: number | null }): Awaitable<UserRecord>;
  claimPrimaryUsername?(username: string, quotaBytes: number, now: number): Awaitable<UserRecord>;
  authenticate(verifier: string): Awaitable<Authority | null>;
  isDeviceKeyConfirmed?(deviceId: string): Awaitable<boolean>;
  recordRequest(bucket: string, now: number, requestsPerMinute: number): Awaitable<number | null>;
  issueInvitation(verifier: string, expiresAtMs: number, now: number): Awaitable<void>;
  redeemInvitation(invitationVerifier: string, deviceId: string, deviceVerifier: string, now: number, deviceName?: string): Awaitable<VaultIdentity>;
  enrollDirectDevice?(deviceId: string, deviceVerifier: string, now: number, deviceName?: string): Awaitable<VaultIdentity>;
  getAccount?(): Awaitable<AccountRecord | null>;
  saveAccount?(account: AccountRecord): Awaitable<void>;
  setTotpPending?(secret: string, now: number): Awaitable<void>;
  enableTotp?(secret: string, lastStep: number, now: number): Awaitable<void>;
  disableTotp?(now: number): Awaitable<void>;
  recordTotpStep?(step: number): Awaitable<void>;
  confirmDeviceKey(deviceId: string, proofVerifier: string, initialize: boolean, delegated?: boolean): Awaitable<void>;
  recordCheckpointHint?(deviceId: string, revision: number): Awaitable<void>;
  listDevices(): Awaitable<Device[]>;
  revokeDevice(deviceId: string, now: number): Awaitable<void>;
  beginStage(blob: BlobObject, now: number): Awaitable<StagedBlob>;
  finishStage(blob: BlobObject): Awaitable<void>;
  readBlob(id: string, now: number): Awaitable<BlobObject>;
  replayCommit(operationId: string, digest: string, now: number): Awaitable<CommitResponse | null>;
  commit(request: CommitRequest, digest: string, now: number): Awaitable<CommitResponse>;
  changes(query: ChangeQuery, now: number): Awaitable<ChangePage | { snapshotCursor: string }>;
  snapshot(query: PageQuery, now: number): Awaitable<SnapshotPage>;
  versions(fileId: string, query: PageQuery, now: number): Awaitable<VersionsPage>;
  claimReclamation(now: number, protectedObjects: readonly string[]): Awaitable<BlobObject[]>;
  finishReclamation(blob: BlobObject): Awaitable<void>;
}

export interface BlobStore {
  checkReady(): Awaitable<void>;
  install(objectKey: string, bytes: Uint8Array<ArrayBuffer>): Awaitable<void>;
  read(objectKey: string): Awaitable<Uint8Array<ArrayBuffer>>;
  readStream?(objectKey: string, expectedBytes: number): Awaitable<ReadableStream<Uint8Array> | null>;
  remove(objectKey: string): Awaitable<void>;
}
