import type { FakeClock } from "./protocol.ts";

export interface ServiceFixture {
  ownerCredential: string;
  fetch(request: Request): Promise<Response>;
  restart(): Promise<void>;
  close(): Promise<void>;
  collectGarbage(): Promise<void>;
  setStoreAvailable(store: "metadata" | "blobs", available: boolean): void;
  pauseBlobReclamation(blobId: string): { claimed: Promise<void>; release(): void };
}

export interface ServiceFixtureOptions {
  clock: FakeClock;
  maxVaultCiphertextBytes?: number;
  requestsPerMinute?: number;
}

export type OpenService = (options: ServiceFixtureOptions) => Promise<ServiceFixture>;
