import { defineSettings } from "@getpaseo/plugin";
import { z } from "zod";

export const AuthSyncSettingsSchema = z.object({
  enabled: z.boolean().default(true),
  excludeProviders: z.array(z.string()).default([]),
  syncPiEnvRefs: z.boolean().default(false),
  refreshLeadFraction: z.number().min(0.05).max(0.9).default(0.4),
  refreshLeadMinMinutes: z.number().min(1).max(240).default(30),
  refreshLeadMaxMinutes: z.number().min(1).max(1440).default(120),
  antiEntropyIntervalSeconds: z.number().int().min(15).max(86400).default(300),
  keychainPollIntervalSeconds: z.number().int().min(5).max(3600).default(30),
  startupSyncTimeoutSeconds: z.number().int().min(1).max(300).default(20),
  leaderSettleSeconds: z.number().int().min(0).max(120).default(5),
  warnOnAccountMismatch: z.boolean().default(true),
});

export type AuthSyncSettings = z.infer<typeof AuthSyncSettingsSchema>;

export const DEFAULT_AUTH_SYNC_SETTINGS: AuthSyncSettings =
  AuthSyncSettingsSchema.parse({});

export const authSyncSettings = defineSettings({
  id: "auth-sync",
  scope: "host",
  version: 1,
  schema: AuthSyncSettingsSchema,
});
