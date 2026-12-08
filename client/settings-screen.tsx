import {
  type PluginSurfaceProps,
  useSettings,
} from "@getpaseo/plugin/client";
import { useEffect, useMemo, useState } from "react";
import { Pressable, ScrollView, Text, TextInput, View } from "react-native";
import {
  type AuthSyncSettings,
  AuthSyncSettingsSchema,
  authSyncSettings,
} from "../shared/settings";
import { SUPPORTED_PROVIDERS } from "../shared/types";

interface DraftNumbers {
  refreshLeadFraction: string;
  refreshLeadMinMinutes: string;
  refreshLeadMaxMinutes: string;
  antiEntropyIntervalSeconds: string;
  keychainPollIntervalSeconds: string;
  startupSyncTimeoutSeconds: string;
  leaderSettleSeconds: string;
}

function numbersFromSettings(values: AuthSyncSettings): DraftNumbers {
  return {
    refreshLeadFraction: String(values.refreshLeadFraction),
    refreshLeadMinMinutes: String(values.refreshLeadMinMinutes),
    refreshLeadMaxMinutes: String(values.refreshLeadMaxMinutes),
    antiEntropyIntervalSeconds: String(values.antiEntropyIntervalSeconds),
    keychainPollIntervalSeconds: String(values.keychainPollIntervalSeconds),
    startupSyncTimeoutSeconds: String(values.startupSyncTimeoutSeconds),
    leaderSettleSeconds: String(values.leaderSettleSeconds),
  };
}

type OptionalText = string | null;

export function SettingsScreen({ theme, layout }: PluginSurfaceProps) {
  const settings = useSettings(authSyncSettings);
  const [enabled, setEnabled] = useState(true);
  const [excludeProviders, setExcludeProviders] = useState<string[]>([]);
  const [syncPiEnvRefs, setSyncPiEnvRefs] = useState(false);
  const [warnOnAccountMismatch, setWarnOnAccountMismatch] = useState(true);
  const [numbers, setNumbers] = useState<DraftNumbers>(() =>
    numbersFromSettings(AuthSyncSettingsSchema.parse({})),
  );
  const [localError, setLocalError] = useState<OptionalText>(null);
  const [savedNotice, setSavedNotice] = useState<OptionalText>(null);

  const readyRevision = settings.status === "ready" ? settings.revision : null;

  useEffect(() => {
    if (settings.status !== "ready") return;
    setEnabled(settings.values.enabled);
    setExcludeProviders([...settings.values.excludeProviders]);
    setSyncPiEnvRefs(settings.values.syncPiEnvRefs);
    setWarnOnAccountMismatch(settings.values.warnOnAccountMismatch);
    setNumbers(numbersFromSettings(settings.values));
  }, [readyRevision, settings.status]);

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
      title: {
        color: theme.colors.foreground,
        fontSize: layout.compact ? 18 : 22,
        fontWeight: "600" as const,
      },
      card: {
        backgroundColor: theme.colors.surface1,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 10,
        padding: layout.compact ? 12 : 16,
        gap: 12,
      },
      row: {
        flexDirection: (layout.compact ? "column" : "row") as "column" | "row",
        justifyContent: "space-between" as const,
        alignItems: (layout.compact ? "flex-start" : "center") as
          | "flex-start"
          | "center",
        gap: 8,
      },
      label: {
        color: theme.colors.foreground,
        fontSize: 14,
        fontWeight: "500" as const,
      },
      hint: {
        color: theme.colors.foregroundMuted,
        fontSize: 12,
      },
      input: {
        backgroundColor: theme.colors.surface2,
        borderColor: theme.colors.border,
        borderWidth: 1,
        borderRadius: 6,
        color: theme.colors.foreground,
        paddingHorizontal: 10,
        paddingVertical: 6,
        minWidth: 110,
      },
      toggleButton: {
        paddingHorizontal: 12,
        paddingVertical: 6,
        borderRadius: 6,
        borderWidth: 1,
      },
      pillRow: {
        flexDirection: "row" as const,
        flexWrap: "wrap" as const,
        gap: 8,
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
        paddingHorizontal: 14,
        paddingVertical: 8,
        borderRadius: 8,
      },
      secondaryButtonText: {
        color: theme.colors.foreground,
        fontWeight: "500" as const,
        fontSize: 13,
      },
    }),
    [theme, layout.compact],
  );

  if (settings.status === "loading") {
    return (
      <View style={[styles.screen, { padding: layout.compact ? 16 : 24 }]}>
        <Text style={styles.label}>Loading Auth Sync settings...</Text>
      </View>
    );
  }

  if (settings.status === "error") {
    return (
      <View style={[styles.screen, { padding: layout.compact ? 16 : 24, gap: 10 }]}>
        <Text style={{ color: theme.colors.statusDanger }}>{settings.error}</Text>
        <Pressable
          accessibilityRole="button"
          onPress={() => void settings.reload()}
          style={styles.secondaryButton}
        >
          <Text style={styles.secondaryButtonText}>Retry</Text>
        </Pressable>
      </View>
    );
  }

  const toggleExcluded = (provider: string) => {
    setExcludeProviders((current) =>
      current.includes(provider)
        ? current.filter((item) => item !== provider)
        : [...current, provider],
    );
  };

  const handleSave = async () => {
    if (settings.status !== "ready") return;
    setLocalError(null);
    setSavedNotice(null);

    const parsed = AuthSyncSettingsSchema.safeParse({
      enabled,
      excludeProviders,
      syncPiEnvRefs,
      warnOnAccountMismatch,
      refreshLeadFraction: Number(numbers.refreshLeadFraction),
      refreshLeadMinMinutes: Number(numbers.refreshLeadMinMinutes),
      refreshLeadMaxMinutes: Number(numbers.refreshLeadMaxMinutes),
      antiEntropyIntervalSeconds: Number(numbers.antiEntropyIntervalSeconds),
      keychainPollIntervalSeconds: Number(numbers.keychainPollIntervalSeconds),
      startupSyncTimeoutSeconds: Number(numbers.startupSyncTimeoutSeconds),
      leaderSettleSeconds: Number(numbers.leaderSettleSeconds),
    });

    if (!parsed.success) {
      setLocalError(parsed.error.issues.map((i) => i.message).join("; "));
      return;
    }

    const ok = await settings.save(parsed.data, settings.revision);
    if (ok) {
      setSavedNotice("Settings saved for this host.");
    }
  };

  const renderToggle = (
    title: string,
    hint: string,
    value: boolean,
    onToggle: () => void,
  ) => (
    <View style={styles.row}>
      <View style={{ flex: 1, gap: 2 }}>
        <Text style={styles.label}>{title}</Text>
        <Text style={styles.hint}>{hint}</Text>
      </View>
      <Pressable
        accessibilityRole="switch"
        accessibilityState={{ checked: value }}
        onPress={onToggle}
        style={[
          styles.toggleButton,
          {
            backgroundColor: value
              ? theme.colors.accent
              : theme.colors.surface2,
            borderColor: value ? theme.colors.accent : theme.colors.border,
          },
        ]}
      >
        <Text
          style={{
            color: value
              ? theme.colors.accentForeground
              : theme.colors.foreground,
            fontSize: 12,
            fontWeight: "600",
          }}
        >
          {value ? "On" : "Off"}
        </Text>
      </Pressable>
    </View>
  );

  const renderNumberField = (
    key: keyof DraftNumbers,
    title: string,
    hint: string,
  ) => (
    <View style={styles.row}>
      <View style={{ flex: 1, gap: 2 }}>
        <Text style={styles.label}>{title}</Text>
        <Text style={styles.hint}>{hint}</Text>
      </View>
      <TextInput
        accessibilityLabel={title}
        value={numbers[key]}
        onChangeText={(text) =>
          setNumbers((current) => ({ ...current, [key]: text }))
        }
        keyboardType="numeric"
        style={styles.input}
      />
    </View>
  );

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content}>
      <Text style={styles.title}>Auth Sync Settings (Host)</Text>

      <View style={styles.card}>
        {renderToggle(
          "Enable Auth Sync",
          "Participate in provider sync groups on this host.",
          enabled,
          () => setEnabled((v) => !v),
        )}
        {renderToggle(
          "Sync Pi Environment References",
          "Allow syncing $VAR references in Pi auth.json api_key entries.",
          syncPiEnvRefs,
          () => setSyncPiEnvRefs((v) => !v),
        )}
        {renderToggle(
          "Warn on Account Mismatch",
          "Hold automatic push when a local login uses a different account.",
          warnOnAccountMismatch,
          () => setWarnOnAccountMismatch((v) => !v),
        )}
      </View>

      <View style={styles.card}>
        <Text style={styles.label}>Excluded Providers</Text>
        <Text style={styles.hint}>
          Select providers to exclude from sync on this host.
        </Text>
        <View style={styles.pillRow}>
          {SUPPORTED_PROVIDERS.map((provider) => {
            const excluded = excludeProviders.includes(provider);
            return (
              <Pressable
                key={provider}
                accessibilityRole="checkbox"
                accessibilityState={{ checked: excluded }}
                onPress={() => toggleExcluded(provider)}
                style={[
                  styles.toggleButton,
                  {
                    backgroundColor: excluded
                      ? theme.colors.statusWarning
                      : theme.colors.surface2,
                    borderColor: excluded
                      ? theme.colors.statusWarning
                      : theme.colors.border,
                  },
                ]}
              >
                <Text
                  style={{
                    color: excluded
                      ? theme.colors.surface0
                      : theme.colors.foreground,
                    fontSize: 12,
                    fontWeight: "600",
                  }}
                >
                  {provider}
                </Text>
              </Pressable>
            );
          })}
        </View>
      </View>

      <View style={styles.card}>
        <Text style={styles.label}>Timing and Refresh Policy</Text>
        {renderNumberField(
          "refreshLeadFraction",
          "Refresh Lead Fraction",
          "Fraction of token TTL before expiry to trigger proactive refresh (0.05 to 0.9).",
        )}
        {renderNumberField(
          "refreshLeadMinMinutes",
          "Minimum Lead Minutes",
          "Minimum proactive refresh lead time in minutes.",
        )}
        {renderNumberField(
          "refreshLeadMaxMinutes",
          "Maximum Lead Minutes",
          "Maximum proactive refresh lead time in minutes.",
        )}
        {renderNumberField(
          "antiEntropyIntervalSeconds",
          "Anti-Entropy Interval (s)",
          "Interval between background digest checks with peers.",
        )}
        {renderNumberField(
          "keychainPollIntervalSeconds",
          "Keychain Poll Interval (s)",
          "Interval between macOS/Linux keyring scans for local logins.",
        )}
        {renderNumberField(
          "startupSyncTimeoutSeconds",
          "Startup Sync Timeout (s)",
          "Maximum wait for initial or wake digest barrier before resuming timers.",
        )}
        {renderNumberField(
          "leaderSettleSeconds",
          "Leader Settle Delay (s)",
          "Delay after leader change before scheduled refresh executes.",
        )}
      </View>

      {(localError || settings.saveError) && (
        <Text style={{ color: theme.colors.statusDanger, fontSize: 13 }}>
          {localError ?? settings.saveError}
        </Text>
      )}

      {savedNotice && (
        <Text style={{ color: theme.colors.statusSuccess, fontSize: 13 }}>
          {savedNotice}
        </Text>
      )}

      <View style={styles.pillRow}>
        <Pressable
          accessibilityRole="button"
          disabled={settings.saving || settings.status !== "ready"}
          onPress={() => void handleSave()}
          style={styles.primaryButton}
        >
          <Text style={styles.primaryButtonText}>
            {settings.saving ? "Saving..." : "Save Settings"}
          </Text>
        </Pressable>
        <Pressable
          accessibilityRole="button"
          disabled={settings.saving}
          onPress={() => {
            setLocalError(null);
            setSavedNotice(null);
            void settings.reset();
          }}
          style={styles.secondaryButton}
        >
          <Text style={styles.secondaryButtonText}>Reset Defaults</Text>
        </Pressable>
      </View>
    </ScrollView>
  );
}
