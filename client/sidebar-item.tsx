import {
  type PluginSidebarItemProps,
  useSubscription,
} from "@getpaseo/plugin/client";
import { SidebarRow } from "@getpaseo/plugin/client/ui";
import { useCallback, useState } from "react";
import { Text, View } from "react-native";
import { uiStatusStream } from "../shared/contracts";
import type { UiStatusSnapshot } from "../shared/types";

function countAlerts(snapshot: UiStatusSnapshot | null): {
  danger: number;
  warning: number;
} {
  if (!snapshot) return { danger: 0, warning: 0 };
  let danger = snapshot.incompleteMeshPeers.length;
  let warning = 0;
  for (const group of snapshot.providers) {
    for (const slot of group.slots) {
      if (slot.health === "reauth_required") {
        danger += 1;
      } else if (slot.health === "account_mismatch") {
        warning += 1;
      }
    }
  }
  return { danger, warning };
}

export function AuthSyncSidebarItem({
  theme,
  currentScreen,
  openScreen,
}: PluginSidebarItemProps) {
  const [snapshot, setSnapshot] = useState<UiStatusSnapshot | null>(null);

  const handleEvent = useCallback((event: UiStatusSnapshot) => {
    setSnapshot(event);
  }, []);

  useSubscription(uiStatusStream, {}, handleEvent);

  const alerts = countAlerts(snapshot);
  const totalAlerts = alerts.danger + alerts.warning;
  const badgeColor =
    alerts.danger > 0 ? theme.colors.statusDanger : theme.colors.statusWarning;

  return (
    <SidebarRow
      icon="Key"
      label="Auth Sync"
      active={currentScreen?.screenId === "status"}
      onPress={() => openScreen({ screenId: "status" })}
      trailing={
        totalAlerts > 0 ? (
          <View
            style={{
              backgroundColor: badgeColor,
              borderRadius: 999,
              minWidth: 18,
              paddingHorizontal: 5,
              paddingVertical: 1,
              alignItems: "center",
              justifyContent: "center",
            }}
          >
            <Text
              style={{
                color: theme.colors.surface0,
                fontSize: 11,
                fontWeight: "700",
              }}
            >
              {totalAlerts}
            </Text>
          </View>
        ) : undefined
      }
    />
  );
}
