import type { PluginServerContext } from "@getpaseo/plugin/server";
import {
  meshChannelStream,
  meshDigestRpc,
  meshForwardRpc,
  meshPeerStateRpc,
  meshPullRpc,
  meshPushRpc,
  meshRefreshRpc,
  meshReplyRpc,
  uiPushLocalRpc,
  uiRefreshNowRpc,
  uiStatusRpc,
  uiStatusStream,
  uiSyncNowRpc,
} from "./shared/contracts";
import {
  DEFAULT_AUTH_SYNC_SETTINGS,
  authSyncSettings,
} from "./shared/settings";
import { createDefaultAdapterRegistry } from "./server/adapters/registry";
import { AuthJournal } from "./server/journal";
import { AuthSyncPluginEngine } from "./server/plugin";
import { redactError } from "./server/redact";
import { PaseoRelayTransport } from "./server/transport/paseo-relay";

export default function contribute(server: PluginServerContext) {
  const settingsStore = server.registerSettings(authSyncSettings);
  let currentSettings = DEFAULT_AUTH_SYNC_SETTINGS;

  const transport = new PaseoRelayTransport({
    getExcludedProviders: () => currentSettings.excludeProviders,
  });

  const adapters = createDefaultAdapterRegistry({
    originServerId: () => transport.selfServerId || "local",
    getSyncPiEnvRefs: () => currentSettings.syncPiEnvRefs,
  });

  const journal = new AuthJournal();

  const engine = new AuthSyncPluginEngine({
    transport,
    adapters,
    journal,
    notifications: server.notifications,
    initialSettings: currentSettings,
  });

  const unsubSettings = settingsStore.subscribe((state) => {
    if (state.status === "ready") {
      currentSettings = state.values;
      engine.updateSettings(state.values);
    }
  });

  server.handle(meshChannelStream, (input, context) =>
    transport.handleMeshChannel(input, context),
  );
  server.handle(meshPeerStateRpc, (input) =>
    transport.handleMeshPeerState(input),
  );
  server.handle(meshReplyRpc, (input) => transport.handleMeshReply(input));
  server.handle(meshForwardRpc, (input) => transport.handleMeshForward(input));
  server.handle(meshDigestRpc, (input) => engine.handleMeshDigest(input));
  server.handle(meshPullRpc, (input) => engine.handleMeshPull(input));
  server.handle(meshPushRpc, (input) => engine.handleMeshPush(input));
  server.handle(meshRefreshRpc, (input) => engine.handleMeshRefresh(input));

  server.handle(uiStatusRpc, () => engine.getUiStatus());
  server.handle(uiSyncNowRpc, (input) => engine.handleUiSyncNow(input));
  server.handle(uiRefreshNowRpc, (input) => engine.handleUiRefreshNow(input));
  server.handle(uiPushLocalRpc, (input) => engine.handleUiPushLocal(input));

  server.handle(uiStatusStream, (_input, { push, signal }) => {
    const unsubscribe = engine.subscribeStatus((snapshot) => {
      if (!signal.aborted) {
        void push(snapshot);
      }
    });
    signal.addEventListener("abort", unsubscribe, { once: true });
  });

  const unsubHook = server.addHook("agent.open.before", async ({ request }) => {
    await engine.handleAgentOpenBefore(request.provider);
  });

  void settingsStore
    .read()
    .then((state) => {
      if (state.status === "ready") {
        currentSettings = state.values;
        engine.updateSettings(state.values);
      }
    })
    .catch((error) => {
      console.error(
        `[paseo-auth-sync] Failed to read settings: ${redactError(error)}`,
      );
    })
    .finally(() => {
      void engine.start().catch((error) => {
        console.error(
          `[paseo-auth-sync] Engine startup failed: ${redactError(error)}`,
        );
      });
    });

  return async () => {
    unsubHook();
    await unsubSettings();
    await engine.stop();
  };
}
