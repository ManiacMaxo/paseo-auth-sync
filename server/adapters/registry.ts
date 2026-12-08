import { AntigravityAuthAdapter } from "./antigravity";
import { ClaudeAuthAdapter } from "./claude";
import type { ProviderAuthAdapter } from "./interface";
import { MistralVibeAuthAdapter } from "./mistral-vibe";
import { PiAuthAdapter } from "./pi";

export interface AdapterRegistryOptions {
  originServerId: () => string;
  getSyncPiEnvRefs: () => boolean;
  env?: NodeJS.ProcessEnv;
}

export class AdapterRegistry {
  private readonly adapters = new Map<string, ProviderAuthAdapter>();

  constructor(adapters: readonly ProviderAuthAdapter[]) {
    for (const adapter of adapters) {
      this.adapters.set(adapter.providerId, adapter);
    }
  }

  get(providerId: string): ProviderAuthAdapter | undefined {
    return this.adapters.get(providerId);
  }

  list(): ProviderAuthAdapter[] {
    return [...this.adapters.values()];
  }

  providerIds(): string[] {
    return [...this.adapters.keys()];
  }
}

export function createDefaultAdapterRegistry(
  options: AdapterRegistryOptions,
): AdapterRegistry {
  return new AdapterRegistry([
    new ClaudeAuthAdapter({
      env: options.env,
      originServerId: options.originServerId,
    }),
    new PiAuthAdapter({
      env: options.env,
      originServerId: options.originServerId,
      getSyncPiEnvRefs: options.getSyncPiEnvRefs,
    }),
    new AntigravityAuthAdapter({
      env: options.env,
      originServerId: options.originServerId,
    }),
    new MistralVibeAuthAdapter({
      env: options.env,
      originServerId: options.originServerId,
    }),
  ]);
}
