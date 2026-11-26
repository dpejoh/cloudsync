import { readFile } from "node:fs/promises";
import { endpoints } from "../../protocol/v1.ts";
import { isId, isSecret, parseDevicesResponse, parseErrorResponse, parseInvitationResponse } from "../../protocol/validation.ts";

function parseOrigin(raw: string): URL {
  const url = new URL(raw);
  const loopback = url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "::1" || url.hostname === "[::1]";
  const allowHttp = process.env.CLOUDSYNC_ALLOW_LOOPBACK_HTTP === "1" && loopback;
  if ((url.protocol !== "https:" && !(allowHttp && url.protocol === "http:")) || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Owner commands require an HTTPS service origin");
  }
  return url;
}

async function readOwnerCredential(filePath: string): Promise<string> {
  const parsed: unknown = JSON.parse(await readFile(filePath, "utf8"));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Invalid owner credential file");
  const credential = (parsed as Record<string, unknown>).ownerCredential;
  if (!isSecret(credential)) throw new Error("Owner credential file is missing a valid ownerCredential");
  return credential;
}

async function ownerRequest(origin: URL, path: string, credential: string, method: "GET" | "POST" | "DELETE"): Promise<Response> {
  const response = await fetch(new URL(path, origin), {
    method,
    headers: { authorization: `Bearer ${credential}` },
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  if (response.ok) return response;
  let message = `HTTP ${response.status}`;
  try {
    const body = parseErrorResponse(await response.json(), response.status);
    message = `${message} (${body.error})`;
  } catch {
    // Keep status summary when server returned a non-protocol error body.
  }
  throw new Error(`Owner request failed: ${message}`);
}

export async function issueInvitationCli(originInput: string, ownerFile: string) {
  const origin = parseOrigin(originInput);
  const credential = await readOwnerCredential(ownerFile);
  const response = await ownerRequest(origin, endpoints.invitations, credential, "POST");
  if (response.status !== 201) throw new Error(`Unexpected response status ${response.status}`);
  return parseInvitationResponse(await response.json());
}

export async function listDevicesCli(originInput: string, ownerFile: string) {
  const origin = parseOrigin(originInput);
  const credential = await readOwnerCredential(ownerFile);
  const response = await ownerRequest(origin, endpoints.devices, credential, "GET");
  if (response.status !== 200) throw new Error(`Unexpected response status ${response.status}`);
  return parseDevicesResponse(await response.json());
}

export async function revokeDeviceCli(originInput: string, ownerFile: string, deviceId: string) {
  if (!isId(deviceId)) throw new Error("Invalid device ID");
  const origin = parseOrigin(originInput);
  const credential = await readOwnerCredential(ownerFile);
  const response = await ownerRequest(origin, endpoints.device(deviceId), credential, "DELETE");
  if (response.status !== 204) throw new Error(`Unexpected response status ${response.status}`);
  return { revoked: deviceId };
}
