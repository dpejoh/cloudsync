import { createHash } from "node:crypto";
import type { IncomingMessage, Server } from "node:http";
import type { Duplex } from "node:stream";
import { endpoints } from "../../protocol/v1.ts";
import type { CommitNotification, ProtocolService } from "../service.ts";

const websocketGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const maxFrameBytes = 4096;
const authTimeoutMs = 5_000;

interface WakeSession {
  socket: Duplex;
  deviceId: string | null;
  buffer: Buffer;
  authTimer: ReturnType<typeof setTimeout> | undefined;
}

function encodeFrame(opcode: number, payload: Buffer): Buffer {
  const length = payload.byteLength;
  let header: Buffer;
  if (length < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = length;
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(length, 2);
  }
  return Buffer.concat([header, payload]);
}

function sendText(socket: Duplex, text: string): void {
  if (!socket.destroyed && socket.writable) {
    socket.write(encodeFrame(0x1, Buffer.from(text, "utf8")));
  }
}

function sendClose(socket: Duplex, code: number): void {
  if (socket.destroyed) return;
  const body = Buffer.alloc(2);
  body.writeUInt16BE(code, 0);
  if (socket.writable) socket.write(encodeFrame(0x8, body));
  socket.end();
}

function rejectUpgrade(socket: Duplex, status: number, text: string): void {
  if (!socket.destroyed && socket.writable) {
    socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  }
  socket.destroy();
}

export interface WakeTargetResolver {
  resolveWake(pathname: string): Promise<{ service: ProtocolService; wakeHub: NodeWakeHub } | null>;
  closeAllWake(): void;
}

export function attachWakeRouter(server: Server, resolver: WakeTargetResolver, allowedOrigins: ReadonlySet<string>): void {
  server.on("upgrade", (request: IncomingMessage, socket: Duplex, head: Buffer) => {
    void (async () => {
      const targetPath = request.url;
      if (!targetPath) {
        rejectUpgrade(socket, 404, "Not Found");
        return;
      }
      const origin = request.headers.origin;
      if (origin !== undefined && !allowedOrigins.has(origin)) {
        rejectUpgrade(socket, 403, "Forbidden");
        return;
      }
      const upgrade = request.headers.upgrade?.toLowerCase();
      const key = request.headers["sec-websocket-key"];
      const version = request.headers["sec-websocket-version"];
      if (upgrade !== "websocket" || typeof key !== "string" || version !== "13") {
        rejectUpgrade(socket, 400, "Bad Request");
        return;
      }
      const resolved = await resolver.resolveWake(targetPath);
      if (!resolved) {
        rejectUpgrade(socket, 404, "Not Found");
        return;
      }
      resolved.wakeHub.acceptUpgrade(socket, key, head, resolved.service);
    })().catch(() => {
      rejectUpgrade(socket, 500, "Internal Server Error");
    });
  });
}

export class NodeWakeHub {
  readonly #sessions = new Set<WakeSession>();

  attach(server: Server, service: ProtocolService, allowedOrigins: ReadonlySet<string>): void {
    attachWakeRouter(server, {
      resolveWake: async (pathname) => pathname === endpoints.wake ? { service, wakeHub: this } : null,
      closeAllWake: () => this.closeAll(),
    }, allowedOrigins);
  }

  acceptUpgrade(socket: Duplex, key: string, head: Buffer, service: ProtocolService): void {
    const accept = createHash("sha1").update(key + websocketGuid).digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );

    const session: WakeSession = {
      socket,
      deviceId: null,
      buffer: head.byteLength > 0 ? Buffer.from(head) : Buffer.alloc(0),
      authTimer: undefined,
    };
    this.#sessions.add(session);

    const cleanup = () => {
      if (session.authTimer !== undefined) {
        clearTimeout(session.authTimer);
        session.authTimer = undefined;
      }
      const removed = this.#sessions.delete(session);
      if (removed && session.deviceId !== null) {
        const goneId = session.deviceId;
        const stillOnline = [...this.#sessions].some((other) => other.deviceId === goneId);
        if (!stillOnline) {
          const payload = JSON.stringify({ type: "presence_gone", deviceId: goneId });
          for (const other of this.#sessions) {
            if (other.deviceId !== null && other.deviceId !== goneId) sendText(other.socket, payload);
          }
          this.#broadcastPeerCounts();
        }
      }
    };

    session.authTimer = setTimeout(() => {
      if (session.deviceId === null) sendClose(socket, 1008);
    }, authTimeoutMs);

    socket.on("close", cleanup);
    socket.on("error", cleanup);
    socket.on("data", (chunk: Buffer) => {
      session.buffer = session.buffer.byteLength === 0 ? chunk : Buffer.concat([session.buffer, chunk]);
      this.#drain(session, service);
    });
    if (session.buffer.byteLength > 0) this.#drain(session, service);
  }

  #drain(session: WakeSession, service: ProtocolService): void {
    while (session.buffer.byteLength >= 2) {
      const first = session.buffer[0]!;
      const second = session.buffer[1]!;
      const fin = (first & 0x80) !== 0;
      const opcode = first & 0x0f;
      const masked = (second & 0x80) !== 0;
      let length = second & 0x7f;
      let offset = 2;

      if (!fin || !masked) {
        sendClose(session.socket, 1002);
        return;
      }
      if (length === 126) {
        if (session.buffer.byteLength < 4) return;
        length = session.buffer.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        sendClose(session.socket, 1009);
        return;
      }
      if (length > maxFrameBytes) {
        sendClose(session.socket, 1009);
        return;
      }
      const frameEnd = offset + 4 + length;
      if (session.buffer.byteLength < frameEnd) return;

      const mask = session.buffer.subarray(offset, offset + 4);
      const payload = Buffer.allocUnsafe(length);
      for (let index = 0; index < length; index++) {
        payload[index] = session.buffer[offset + 4 + index]! ^ mask[index % 4]!;
      }
      session.buffer = session.buffer.subarray(frameEnd);

      if (opcode === 0x8) {
        sendClose(session.socket, 1000);
        return;
      }
      if (opcode === 0x9) {
        if (!session.socket.destroyed && session.socket.writable) {
          session.socket.write(encodeFrame(0xa, payload));
        }
        continue;
      }
      if (opcode === 0xa) continue;
      if (opcode !== 0x1) {
        sendClose(session.socket, 1003);
        return;
      }
      const message = payload.toString("utf8");
      void this.#handleText(session, service, message);
    }
  }

  async #handleText(session: WakeSession, service: ProtocolService, message: string): Promise<void> {
    if (message === "ping") {
      if (session.deviceId !== null) sendText(session.socket, "pong");
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(message);
    } catch {
      if (session.deviceId === null) sendClose(session.socket, 1008);
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      if (session.deviceId === null) sendClose(session.socket, 1008);
      return;
    }
    const { type, credential, ciphertext } = parsed as Record<string, unknown>;
    if (session.deviceId !== null) {
      if (type === "presence" && typeof ciphertext === "string" && ciphertext.length > 0 && ciphertext.length <= 2048) {
        const payload = JSON.stringify({ type: "presence", deviceId: session.deviceId, ciphertext });
        for (const other of this.#sessions) {
          if (other.deviceId !== null && other.deviceId !== session.deviceId) {
            sendText(other.socket, payload);
          }
        }
      }
      return;
    }
    if (type !== "auth") {
      sendClose(session.socket, 1008);
      return;
    }
    const authenticated = await service.authenticateWakeDevice(credential);
    if (!authenticated || session.socket.destroyed) {
      sendClose(session.socket, 1008);
      return;
    }
    if (session.authTimer !== undefined) {
      clearTimeout(session.authTimer);
      session.authTimer = undefined;
    }
    const wasOnline = [...this.#sessions].some((other) => other !== session && other.deviceId === authenticated.deviceId);
    session.deviceId = authenticated.deviceId;
    const distinctCount = this.#distinctDeviceCount();
    sendText(session.socket, JSON.stringify({
      type: "ready",
      revision: authenticated.revision,
      generation: authenticated.generation,
      peers: Math.max(0, distinctCount - 1),
    }));
    if (!wasOnline) {
      this.#broadcastPeerCounts(authenticated.deviceId);
    }
  }

  #distinctDeviceCount(): number {
    const ids = new Set<string>();
    for (const session of this.#sessions) {
      if (session.deviceId !== null) ids.add(session.deviceId);
    }
    return ids.size;
  }

  #broadcastPeerCounts(excludeDeviceId?: string): void {
    const distinctCount = this.#distinctDeviceCount();
    const peerCount = Math.max(0, distinctCount - 1);
    const payload = JSON.stringify({ type: "peers", count: peerCount });
    for (const session of this.#sessions) {
      if (session.deviceId !== null && session.deviceId !== excludeDeviceId) {
        sendText(session.socket, payload);
      }
    }
  }

  notifyCommit(event: CommitNotification): void {
    const payload = JSON.stringify({
      type: "changed",
      revision: event.revision,
      generation: event.generation,
    });
    for (const session of this.#sessions) {
      if (session.deviceId !== null && session.deviceId !== event.deviceId) {
        sendText(session.socket, payload);
      }
    }
  }

  revokeDevice(deviceId: string): void {
    for (const session of this.#sessions) {
      if (session.deviceId === deviceId) sendClose(session.socket, 1008);
    }
  }

  kickAll(code = 1008): void {
    for (const session of [...this.#sessions]) {
      if (session.authTimer !== undefined) clearTimeout(session.authTimer);
      sendClose(session.socket, code);
    }
    this.#sessions.clear();
  }

  closeAll(): void {
    for (const session of [...this.#sessions]) {
      if (session.authTimer !== undefined) clearTimeout(session.authTimer);
      session.socket.destroy();
    }
    this.#sessions.clear();
  }
}
