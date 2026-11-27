import { endpoints } from "../../src/protocol/v1.ts";
import type { CommitRequest } from "../../src/protocol/v1.ts";

export class FakeClock {
  #now = Date.UTC(2026, 0, 1);

  now = (): number => this.#now;

  advance(ms: number): void {
    if (!Number.isSafeInteger(ms) || ms < 0) throw new RangeError("invalid clock advance");
    this.#now += ms;
  }
}

export function testId(index: number): string {
  return `00000000-0000-4000-8000-${index.toString(16).padStart(12, "0")}`;
}

export function testTag(byte: number): string {
  return Buffer.alloc(32, byte).toString("base64url");
}

export function createRequest(index = 1, clock = new FakeClock()): Extract<CommitRequest, { kind: "create" }> {
  return {
    operationId: testId(index),
    issuedAtMs: clock.now(),
    fileId: testId(10_000 + index),
    versionId: testId(20_000 + index),
    encryptedDescriptor: "AA",
    kind: "create",
    expectedFileRevision: null,
    expectedNamespaceRevision: 0,
    pathTag: testTag(index),
    blobs: [],
  };
}

export function updateRequest(previous: CommitRequest, revision: number, operation: number,
  clock = new FakeClock()): Extract<CommitRequest, { kind: "update" }> {
  return {
    operationId: testId(operation),
    issuedAtMs: clock.now(),
    fileId: previous.fileId,
    versionId: testId(20_000 + operation),
    encryptedDescriptor: "AQ",
    kind: "update",
    expectedFileRevision: revision,
    pathTag: previous.pathTag ?? testTag(operation),
    blobs: previous.blobs,
  };
}

export function request(path: string, options: { method?: string; credential?: string; body?: object | Uint8Array<ArrayBuffer> } = {}): Request {
  const headers = new Headers();
  if (options.credential !== undefined) headers.set("authorization", `Bearer ${options.credential}`);
  let body: BodyInit | null = null;
  if (options.body instanceof Uint8Array) {
    headers.set("content-type", "application/octet-stream");
    body = options.body;
  } else if (options.body !== undefined) {
    headers.set("content-type", "application/json");
    body = JSON.stringify(options.body);
  }
  return new Request(new URL(path, "https://cloudsync.test"), { method: options.method ?? "GET", headers, body });
}

export function commitRequest(body: CommitRequest, credential: string): Request {
  return request(endpoints.commits, { method: "POST", credential, body });
}

export function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}

export class ControlledTransport {
  readonly #send: (request: Request) => Promise<Response>;
  #next: ((response: Response) => Promise<Response>) | undefined;
  #last: Response | undefined;

  constructor(send: (request: Request) => Promise<Response>) {
    this.#send = send;
  }

  fetch = async (request: Request): Promise<Response> => {
    const interception = this.#next;
    this.#next = undefined;
    const response = await this.#send(request);
    this.#last = response.clone();
    return interception ? interception(response) : response;
  };

  dropNextResponse(): void {
    this.#next = async (response) => {
      await response.arrayBuffer();
      throw new Error("synthetic transport lost response");
    };
  }

  delayNextResponse() {
    const arrived = deferred();
    const released = deferred();
    this.#next = async (response) => {
      arrived.resolve();
      await released.promise;
      return response;
    };
    return { arrived: arrived.promise, release: released.resolve };
  }

  replayLastResponse(): void {
    const last = this.#last?.clone();
    if (!last) throw new Error("no response to replay");
    this.#next = async (response) => {
      await response.arrayBuffer();
      return last;
    };
  }
}
