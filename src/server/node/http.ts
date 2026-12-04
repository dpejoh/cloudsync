import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { ProtocolService } from "../service.ts";
import type { NodeMetrics } from "./metrics.ts";
import { attachWakeRouter } from "./wake.ts";
import type { NodeWakeHub, WakeTargetResolver } from "./wake.ts";

const obsidianOrigins = ["app://obsidian.md", "capacitor://localhost", "http://localhost", "https://localhost"];
const browserHeaders = ["authorization", "content-type"];
const browserMethods = ["GET", "POST", "PUT", "PATCH", "DELETE"];

export interface RequestHandler {
  handle(request: Request, clientAddress?: string): Promise<Response>;
}

function bodyStream(message: IncomingMessage): ReadableStream<Uint8Array> {
  const chunks = message.iterator({ destroyOnReturn: false });
  return new ReadableStream({
    async pull(controller) {
      const next = await chunks.next();
      if (next.done) controller.close();
      else controller.enqueue(next.value as Uint8Array);
    },
    async cancel() {
      await chunks.return?.();
    },
  });
}

function fromIncoming(message: IncomingMessage): Request {
  const target = message.url;
  if (!target?.startsWith("/") || target.startsWith("//") || target.includes("\\")) throw new Error("Invalid request target");
  const method = message.method ?? "GET";
  const headers = new Headers();
  for (const [name, value] of Object.entries(message.headers)) {
    if (value === undefined) continue;
    for (const item of Array.isArray(value) ? value : [value]) headers.append(name, item);
  }
  const bodyPresent = headers.has("transfer-encoding") || (headers.has("content-length") && headers.get("content-length") !== "0");
  if ((method === "GET" || method === "HEAD") && bodyPresent) throw new Error("Unexpected request body");
  const options: RequestInit & { duplex?: "half" } = { method, headers };
  if (bodyPresent) {
    options.body = bodyStream(message);
    options.duplex = "half";
  }
  return new Request(new URL(target, "https://cloudsync.internal"), options);
}

async function writeResponse(outgoing: ServerResponse, response: Response): Promise<void> {
  outgoing.writeHead(response.status, Object.fromEntries(response.headers));
  if (response.body === null) {
    outgoing.end();
    return;
  }
  const reader = response.body.getReader();
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      if (!outgoing.write(next.value)) {
        await new Promise<void>((resolve) => outgoing.once("drain", resolve));
      }
    }
  } finally {
    reader.releaseLock();
  }
  outgoing.end();
}

function clientAddress(incoming: IncomingMessage, trustProxy: boolean): string {
  const peer = incoming.socket.remoteAddress ?? "local";
  if (!trustProxy) return peer;
  const forwarded = incoming.headers["x-forwarded-for"];
  const raw = Array.isArray(forwarded) ? forwarded.at(-1) : forwarded;
  const candidate = raw?.split(",").at(-1)?.trim();
  return candidate && candidate.length <= 64 && /^[0-9a-fA-F:.\[\]]+$/.test(candidate) ? candidate : peer;
}

export function createHttpServer(
  service: RequestHandler,
  allowedOrigins: readonly string[] = obsidianOrigins,
  metrics?: NodeMetrics,
  trustProxy = false,
  wakeHub?: NodeWakeHub | WakeTargetResolver,
): Server {
  const origins = new Set(allowedOrigins);
  const server = createServer({
    joinDuplicateHeaders: true,
    headersTimeout: 10_000,
    requestTimeout: 30_000,
    connectionsCheckingInterval: 1_000,
    keepAliveTimeout: 5_000,
  }, (incoming, outgoing) => {
    const path = incoming.url;
    if (path?.startsWith("/v1/")) outgoing.once("finish", () => metrics?.observe(outgoing.statusCode));
    void (async () => {
      if (incoming.method === "GET" && path === "/metrics" && metrics &&
          (incoming.socket.remoteAddress === "127.0.0.1" || incoming.socket.remoteAddress === "::1" ||
            incoming.socket.remoteAddress === "::ffff:127.0.0.1")) {
        try {
          await writeResponse(outgoing, new Response(await metrics.responses(), {
            headers: { "content-type": "text/plain; version=0.0.4; charset=utf-8", "cache-control": "no-store" },
          }));
        } catch { await writeResponse(outgoing, Response.json({ error: "unavailable" }, { status: 503 })); }
        return;
      }
      let request: Request;
      try {
        request = fromIncoming(incoming);
      } catch {
        outgoing.setHeader("connection", "close");
        await writeResponse(outgoing, Response.json({ error: "invalid_input" }, { status: 400 }));
        return;
      }
      if (new URL(request.url).pathname.startsWith("/v1/")) {
        outgoing.setHeader("vary", "Origin");
        const origin = request.headers.get("origin");
        const host = request.headers.get("host");
        const isSameOrigin = origin !== null && host !== null && (origin === `https://${host}` || origin === `http://${host}`);
        if (origin !== null && !isSameOrigin && !origins.has(origin)) {
          await writeResponse(outgoing, Response.json({ error: "forbidden" }, { status: 403 }));
          return;
        }
        if (origin !== null) {
          outgoing.setHeader("access-control-allow-origin", origin);
          outgoing.setHeader("access-control-expose-headers", "Retry-After");
        }
        if (request.method === "OPTIONS" && origin !== null) {
          const method = request.headers.get("access-control-request-method") ?? "";
          const headers = (request.headers.get("access-control-request-headers") ?? "").split(",").map((header) => header.trim().toLowerCase()).filter(Boolean);
          if (!browserMethods.includes(method) || headers.some((header) => !browserHeaders.includes(header))) {
            await writeResponse(outgoing, Response.json({ error: "forbidden" }, { status: 403 }));
            return;
          }
          outgoing.setHeader("access-control-allow-methods", browserMethods.join(", "));
          outgoing.setHeader("access-control-allow-headers", browserHeaders.join(", "));
          outgoing.setHeader("access-control-max-age", "7200");
          await writeResponse(outgoing, new Response(null, { status: 204 }));
          return;
        }
      }
      const response = await service.handle(request, clientAddress(incoming, trustProxy));
      if (!incoming.complete) outgoing.setHeader("connection", "close");
      await writeResponse(outgoing, response);
    })().catch(() => outgoing.destroy());
  });
  server.setTimeout(40_000);
  if (wakeHub) {
    if ("attach" in wakeHub) {
      wakeHub.attach(server, service as ProtocolService, origins);
      server.once("close", () => wakeHub.closeAll());
    } else {
      attachWakeRouter(server, wakeHub, origins);
      server.once("close", () => wakeHub.closeAllWake());
    }
  }
  return server;
}

export async function listen(server: Server, host: string, port: number): Promise<number> {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("HTTP server has no TCP address");
  return address.port;
}
