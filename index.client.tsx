import type { PluginClientContext } from "@getpaseo/plugin/client";
import { SettingsScreen } from "./client/settings-screen";
import { AuthSyncSidebarItem } from "./client/sidebar-item";
import { StatusScreen } from "./client/status-screen";
import { uiSyncNowRpc } from "./shared/contracts";

export default function contribute(client: PluginClientContext) {
  const removeScreen = client.addScreen({
    id: "status",
    title: "Auth Sync",
    Component: StatusScreen,
  });

  const removeSidebar = client.addSidebarFooterItem({
    id: "auth-sync",
    title: "Auth Sync",
    Component: AuthSyncSidebarItem,
  });

  const removeOpenCommand = client.addCommandCenterItem({
    id: "open-auth-sync",
    title: "Open Auth Sync",
    icon: "Key",
    context: "global",
    keywords: ["auth", "sync", "credentials", "tokens"],
    onSelect({ openScreen }) {
      openScreen({ screenId: "status" });
    },
  });

  const removeSyncCommand = client.addCommandCenterItem({
    id: "sync-provider-auth-now",
    title: "Sync Provider Auth Now",
    icon: "RefreshCw",
    context: "global",
    keywords: ["auth", "sync", "refresh", "credentials"],
    async onSelect({ rpc }) {
      await rpc(uiSyncNowRpc, {});
    },
  });

  const removeSettings = client.addSettingsScreen({
    id: "auth-sync-settings",
    title: "Auth Sync",
    icon: "Key",
    Component: SettingsScreen,
  });

  return () => {
    removeSettings();
    removeSyncCommand();
    removeOpenCommand();
    removeSidebar();
    removeScreen();
  };
}
