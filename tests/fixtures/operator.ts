import type { FakeClock } from "./protocol.ts";
import type { TestDevice } from "./client.ts";

export interface VerifiedBackup {
  vaultRevision: number;
  ciphertextDigestById: Record<string, string>;
  fileVersions: readonly { fileId: string; revision: number }[];
}

export interface OperatorFixture {
  addInitialDevice(): Promise<TestDevice>;
  exportIndependentRecoveryKit(): Promise<unknown>;
  stopAndBackUp(): Promise<unknown>;
  verifyBackup(archive: unknown): Promise<VerifiedBackup>;
  restartOriginalService(): Promise<void>;
  restoreIntoCleanInstance(archive: unknown): Promise<void>;
  verifyRestoredInstance(): Promise<VerifiedBackup>;
  enrollOnRestore(recoveryKit: unknown): Promise<TestDevice>;
  close(): Promise<void>;
}

export type OpenOperator = (options: { clock: FakeClock }) => Promise<OperatorFixture>;
