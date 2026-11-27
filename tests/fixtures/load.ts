import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

export async function fixtureFactory<T>(environmentName: string, exportName: string, fallback?: string): Promise<T> {
  const location = process.env[environmentName] ?? fallback;
  if (!location) throw new Error(`Set ${environmentName} to run this adapter's conformance suite`);
  const loaded: Record<string, unknown> = await import(pathToFileURL(resolve(location)).href);
  if (typeof loaded[exportName] !== "function") throw new Error(`${location} must export ${exportName}`);
  return loaded[exportName] as T;
}
