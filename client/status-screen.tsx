import {
  type PluginScreenProps,
  useRpc,
  useSubscription,
} from "@getpaseo/plugin/client";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import { Pressable, ScrollView, Text, View } from "react-native";
import {
  uiPushLocalRpc,
  uiRefreshNowRpc,
  uiStatusRpc,
  uiStatusStream,
  uiSyncNowRpc,
} from "../shared/contracts";
import type {
  PeerStatus,
  SlotHealth,
  UiStatusSnapshot,
} from "../shared/types";

function formatCountdown(expiresAtMs: number | undefined, nowMs: number): string {
  if (expiresAtMs === undefined) return "No expiry";
  const diffSec = Math.floor((expiresAtMs - nowMs) / 1000);
  if (diffSec <= 0) {
    const agoMin = Math.max(1, Math.floor(Math.abs(diffSec) / 60));
    return `Expired ${agoMin}m ago`;
  }
  const hours = Math.floor(diffSec / 3600);
  const minutes = Math.floor((diffSec % 3600) / 60);
  if (hours > 0) return `Expires in ${hours}h ${minutes}m`;
  return `Expires in ${Math.max(1, minutes)}m`;
}

function formatRelativeTime(timestampMs: number | undefined, nowMs: number): string {
  if (timestampMs === undefined) return "Never";
  const diffSec = Math.max(0, Math.floor((nowMs - timestampMs) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHours = Math.floor(diffMin / 60);
  return `${diffHours}h ago`;
}

function peerBadgeColor(
  status: PeerStatus,
  colors: PluginScreenProps["theme"]["colors"],
): string {
  if (status === "online") return colors.statusSuccess;
  if (status === "incomplete_mesh") return colors.statusDanger;
  if (status === "no_plugin") return colors.statusWarning;
  return colors.foregroundMuted;
}

function slotBadgeColor(
  health: SlotHealth,
  colors: PluginScreenProps["theme"]["colors"],
): string {
  if (health === "ok") return colors.statusSuccess;
  if (health === "expiring" || health === "account_mismatch") {
    return colors.statusWarning;
  }
  if (health === "reauth_required" || health === "expired" || health === "error") {
    return colors.statusDanger;
  }
  return colors.foregroundMuted;
}

type OptionalText = string | null;

export function StatusScreen({ theme, layout }: PluginScreenProps) {
  const fetchStatus = useRpc(uiStatusRpc);
  const runSyncNow = useRpc(uiSyncNowRpc);
  const runRefreshNow = useRpc(uiRefreshNowRpc);
  const runPushLocal = useRpc(uiPushLocalRpc);

  const [streamSnapshot, setStreamSnapshot] = useState<UiStatusSnapshot | null>(
    null,
  );
  const [feedback, setFeedback] = useState<OptionalText>(null);

  const query = useQuery({
    queryKey: ["paseo-auth-sync", "status"],
    queryFn: () => fetchStatus({}),
  });

  const handleEvent = useCallback((event: UiStatusSnapshot) => {
    setStreamSnapshot(event);
  }, []);

  useSubscription(uiStatusStream, {}, handleEvent);

  const syncMutation = useMutation({
    mutationFn: (provider?: string) => runSyncNow(provider ? { provider } : {}),
    onSuccess: (res) => {
      setFeedback(
        res.ok
          ? `Synced ${res.syncedPeers} peer(s), updated ${res.updatedSlots} slot(s).`
          : `Sync completed with errors: ${res.errors.join(", ")}`,
      );
      void query.refetch();
    },
    onError: (error) => {
      setFeedback(error instanceof Error ? error.message : String(error));
    },
  });

  const refreshMutation = useMutation({
    mutationFn: (input: { provider: string; slot: string }) =>
      runRefreshNow(input),
    onSuccess: (res, input) => {
      setFeedback(
        res.ok
          ? `Refreshed ${input.provider}/${input.slot} (${res.status}).`
          : `Refresh ${input.provider}/${input.slot} failed: ${res.error ?? res.status}`,
      );
      void query.refetch();
    },
    onError: (error) => {
      setFeedback(error instanceof Error ? error.message : String(error));
    },
  });

  const pushMutation = useMutation({
    mutationFn: (input: {
      provider: string;
      slot: string;
      forceAccountMismatch?: boolean;
    }) => runPushLocal(input),
    onSuccess: (res, input) => {
      setFeedback(
        res.ok
          ? `Pushed ${input.provider}/${input.slot} (gen ${res.generation ?? "?"}) to ${res.pushedPeers} peer(s).`
          : `Push ${input.provider}/${input.slot} failed: ${res.error ?? "unknown error"}`,
      );
      void query.refetch();
    },
    onError: (error) => {
      setFeedback(error instanceof Error ? error.message : String(error));
    },
  });

  const status = streamSnapshot ?? query.data ?? null;
  const nowMs = status?.updatedAtMs ?? Date.now();

  const styles = useMemo(
    () => ({
      screen: {
        flex: 1,
        backgroundColor: theme.colors.surface0,
      },
      content: {
        padding: layout.compact ? 14 : 24,
        gap: 16,
      },
      headerRow: {
        flexDirection: (layout.compact ? "column" : "row") as "column" | "row",
        justifyContent: "space-between" as const,
        alignItems: (layout.compact ? "flex-start" : "center") as
          | "flex-start"
          | "center",
        gap: 12,
      },
      title: {
        color: theme.colors.foreground,
        fontSize: layout.compact ? 20 : 24,
        fontWeight: "600" as const,
      },
      subtitle: {
        color: theme.colors.foregroundMuted,
        fontSize: 13,
      },
      sectionTitle: {
        color: theme.colors.foreground,
        fontSize: 16,
        fontWeight: "600" as const,
      },
      card: {
        backgroundColor: theme.colors.surface1,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 10,
        padding: layout.compact ? 12 : 16,
        gap: 10,
      },
      alertBanner: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.statusDanger,
        borderWidth: 1,
        borderRadius: 10,
        padding: 12,
        gap: 4,
      },
      alertTitle: {
        color: theme.colors.statusDanger,
        fontWeight: "600" as const,
        fontSize: 14,
      },
      feedbackBanner: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 8,
        padding: 10,
      },
      primaryButton: {
        backgroundColor: theme.colors.accent,
        paddingHorizontal: 14,
        paddingVertical: 8,
        borderRadius: 8,
      },
      primaryButtonText: {
        color: theme.colors.accentForeground,
        fontWeight: "600" as const,
        fontSize: 13,
      },
      secondaryButton: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.border,
        borderWidth: 1,
        paddingHorizontal: 10,
        paddingVertical: 6,
        borderRadius: 6,
      },
      secondaryButtonText: {
        color: theme.colors.foreground,
        fontSize: 12,
        fontWeight: "500" as const,
      },
      row: {
        flexDirection: (layout.compact ? "column" : "row") as "column" | "row",
        justifyContent: "space-between" as const,
        alignItems: (layout.compact ? "flex-start" : "center") as
          | "flex-start"
          | "center",
        gap: 8,
      },
      inlineRow: {
        flexDirection: "row" as const,
        flexWrap: "wrap" as const,
        alignItems: "center" as const,
        gap: 8,
      },
      slotCard: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 8,
        padding: 10,
        gap: 6,
      },
      bodyText: {
        color: theme.colors.foreground,
        fontSize: 13,
      },
      mutedText: {
        color: theme.colors.foregroundMuted,
        fontSize: 12,
      },
      badge: {
        paddingHorizontal: 8,
        paddingVertical: 2,
        borderRadius: 999,
        borderWidth: 1,
      },
    }),
    [theme, layout.compact],
  );

  if (!status) {
    return (
      <View style={[styles.screen, { padding: layout.compact ? 16 : 24 }]}>
        <Text style={styles.bodyText}>
          {query.isError
            ? `Failed to load Auth Sync status: ${query.error instanceof Error ? query.error.message : String(query.error)}`
            : "Loading Auth Sync status..."}
        </Text>
      </View>
    );
  }

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content}>
      <View style={styles.headerRow}>
        <View style={{ gap: 4 }}>
          <Text style={styles.title}>Provider Auth Sync</Text>
          <Text style={styles.subtitle}>
            Host: {status.selfLabel || status.selfServerId || "initializing"} (
            {status.selfServerId || "pending"})
          </Text>
          <Text style={styles.subtitle}>
            Last sync: {formatRelativeTime(status.lastSyncAtMs, nowMs)} |{" "}
            {status.waking
              ? "Wake sync barrier active"
              : status.enabled
                ? "Active"
                : "Paused"}
          </Text>
        </View>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Sync all providers now"
          disabled={syncMutation.isPending}
          onPress={() => syncMutation.mutate(undefined)}
          style={styles.primaryButton}
        >
          <Text style={styles.primaryButtonText}>
            {syncMutation.isPending ? "Syncing..." : "Sync now"}
          </Text>
        </Pressable>
      </View>

      {status.incompleteMeshPeers.length > 0 && (
        <View style={styles.alertBanner}>
          <Text style={styles.alertTitle}>Incomplete Mesh Detected</Text>
          <Text style={styles.bodyText}>
            Missing direct Paseo link (either direction) to:{" "}
            {status.incompleteMeshPeers.join(", ")}
          </Text>
        </View>
      )}

      {feedback && (
        <View style={styles.feedbackBanner}>
          <Text style={styles.bodyText}>{feedback}</Text>
        </View>
      )}

      <View style={styles.card}>
        <Text style={styles.sectionTitle}>Peers ({status.peers.length})</Text>
        {status.peers.length === 0 ? (
          <Text style={styles.mutedText}>
            No connected peer hosts yet.
          </Text>
        ) : (
          status.peers.map((peer) => {
            const color = peerBadgeColor(peer.status, theme.colors);
            const peerLabelById = new Map(
              status.peers.map((entry) => [entry.serverId, entry.label]),
            );
            const viaText =
              peer.linkDirection === "relayed" &&
              peer.viaServerIds &&
              peer.viaServerIds.length > 0
                ? ` (${peer.hops ?? peer.viaServerIds.length + 1} hops via ${peer.viaServerIds
                    .map((id) => peerLabelById.get(id) ?? id)
                    .join(" -> ")})`
                : "";
            return (
              <View key={peer.serverId} style={styles.slotCard}>
                <View style={styles.row}>
                  <View style={{ gap: 2 }}>
                    <Text style={styles.bodyText}>{peer.label}</Text>
                    <Text style={styles.mutedText}>{peer.serverId}</Text>
                  </View>
                  <View style={[styles.badge, { borderColor: color }]}>
                    <Text style={{ color, fontSize: 12, fontWeight: "600" }}>
                      {peer.status}
                    </Text>
                  </View>
                </View>
                <Text style={styles.mutedText}>
                  {peer.linkDirection !== "none"
                    ? `Link: ${peer.linkDirection}${viaText} | `
                    : ""}
                  Providers:{" "}
                  {peer.enabledProviders.length > 0
                    ? peer.enabledProviders.join(", ")
                    : "none"}
                </Text>
                {peer.missingDirectPeers.length > 0 && (
                  <Text style={{ color: theme.colors.statusDanger, fontSize: 12 }}>
                    Sees missing direct peers: {peer.missingDirectPeers.join(", ")}
                  </Text>
                )}
              </View>
            );
          })
        )}
      </View>

      <View style={{ gap: 12 }}>
        <Text style={styles.sectionTitle}>Providers</Text>
        {status.providers.map((group) => (
          <View key={group.provider} style={styles.card}>
            <View style={styles.row}>
              <View style={styles.inlineRow}>
                <Text style={styles.sectionTitle}>{group.provider}</Text>
                {group.leaderServerId ? (
                  <View
                    style={[
                      styles.badge,
                      {
                        borderColor: group.isSelfLeader
                          ? theme.colors.accent
                          : theme.colors.border,
                      },
                    ]}
                  >
                    <Text
                      style={{
                        color: group.isSelfLeader
                          ? theme.colors.accent
                          : theme.colors.foregroundMuted,
                        fontSize: 11,
                        fontWeight: "600",
                      }}
                    >
                      {group.isSelfLeader
                        ? "Leader: this host"
                        : `Leader: ${group.leaderServerId}`}
                    </Text>
                  </View>
                ) : (
                  <Text style={styles.mutedText}>No active group</Text>
                )}
              </View>
              <View style={styles.inlineRow}>
                {!group.localEnabled && (
                  <Text style={styles.mutedText}>Disabled locally</Text>
                )}
                {group.localExcluded && (
                  <Text style={{ color: theme.colors.statusWarning, fontSize: 12 }}>
                    Excluded
                  </Text>
                )}
                {group.localSuppressed && (
                  <Text style={{ color: theme.colors.statusWarning, fontSize: 12 }}>
                    Env suppressed
                  </Text>
                )}
              </View>
            </View>

            <Text style={styles.mutedText}>
              Sync group:{" "}
              {group.memberServerIds.length > 0
                ? group.memberServerIds.join(", ")
                : "none"}
            </Text>

            {group.slots.length === 0 ? (
              <Text style={styles.mutedText}>No synced credential slots yet.</Text>
            ) : (
              group.slots.map((slot) => {
                const badgeColor = slotBadgeColor(slot.health, theme.colors);
                return (
                  <View key={`${slot.provider}:${slot.slot}`} style={styles.slotCard}>
                    <View style={styles.row}>
                      <View style={styles.inlineRow}>
                        <Text style={[styles.bodyText, { fontWeight: "600" }]}>
                          {slot.slot}
                        </Text>
                        <Text style={styles.mutedText}>{slot.kind}</Text>
                        <View style={[styles.badge, { borderColor: badgeColor }]}>
                          <Text
                            style={{
                              color: badgeColor,
                              fontSize: 11,
                              fontWeight: "600",
                            }}
                          >
                            {slot.health}
                          </Text>
                        </View>
                      </View>
                      <Text style={styles.mutedText}>
                        gen {slot.generation} | hash {slot.payloadHashPrefix}
                      </Text>
                    </View>

                    <Text style={styles.mutedText}>
                      {slot.kind === "oauth"
                        ? formatCountdown(slot.expiresAtMs, nowMs)
                        : "Static API key"}{" "}
                      | Origin: {slot.originServerId}
                      {slot.accountFingerprint
                        ? ` | Account: ${slot.accountFingerprint.slice(0, 8)}`
                        : ""}
                    </Text>

                    {slot.lastError && (
                      <Text style={{ color: theme.colors.statusDanger, fontSize: 12 }}>
                        {slot.lastError}
                      </Text>
                    )}

                    <View style={styles.inlineRow}>
                      {slot.kind === "oauth" && slot.hasRefreshToken && (
                        <Pressable
                          accessibilityRole="button"
                          accessibilityLabel={`Refresh ${slot.provider} ${slot.slot} via leader`}
                          disabled={refreshMutation.isPending}
                          onPress={() =>
                            refreshMutation.mutate({
                              provider: slot.provider,
                              slot: slot.slot,
                            })
                          }
                          style={styles.secondaryButton}
                        >
                          <Text style={styles.secondaryButtonText}>
                            Refresh via leader
                          </Text>
                        </Pressable>
                      )}
                      <Pressable
                        accessibilityRole="button"
                        accessibilityLabel={`Push local ${slot.provider} ${slot.slot}`}
                        disabled={pushMutation.isPending}
                        onPress={() =>
                          pushMutation.mutate({
                            provider: slot.provider,
                            slot: slot.slot,
                            forceAccountMismatch: true,
                          })
                        }
                        style={styles.secondaryButton}
                      >
                        <Text style={styles.secondaryButtonText}>Push local</Text>
                      </Pressable>
                    </View>
                  </View>
                );
              })
            )}
          </View>
        ))}
      </View>
    </ScrollView>
  );
}
