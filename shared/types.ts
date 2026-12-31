export const PLUGIN_ID = "paseo-auth-sync";

export const PLUGIN_VERSION = "0.2.0";

export const SUPPORTED_PROVIDERS = [
  "claude",
  "pi",
  "antigravity",
  "mistral-vibe",
] as const;

export type SupportedProviderId = (typeof SUPPORTED_PROVIDERS)[number];

export type RecordKind = "oauth" | "api_key";

export type RecordSource = "refresh" | "login" | "import";

export type RevisionDecision = "apply" | "advance_meta_only" | "ignore";

export type PeerStatus = "online" | "offline" | "no_plugin" | "incomplete_mesh";

export type PeerLinkDirection = "outbound" | "inbound" | "both" | "relayed" | "none";

export type SlotHealth =
  | "ok"
  | "expiring"
  | "expired"
  | "reauth_required"
  | "account_mismatch"
  | "suppressed"
  | "error";

export interface SlotRef {
  provider: string;
  slot: string;
}

export interface AuthRecordMeta {
  provider: string;
  slot: string;
  kind: RecordKind;
  generation: number;
  updatedAtMs: number;
  expiresAtMs?: number;
  hasRefreshToken: boolean;
  originServerId: string;
  accountFingerprint: string;
  payloadHash: string;
  source: RecordSource;
}

export interface AuthRecordEnvelope {
  meta: AuthRecordMeta;
  payload: Record<string, unknown>;
}

export interface LinkStateEntry {
  serverId: string;
  label: string;
  epoch: number;
  seq: number;
  enabledProviders: string[];
  excludedProviders: string[];
  directPeerIds: string[];
}

export interface UiPeerStatus {
  serverId: string;
  label: string;
  status: PeerStatus;
  online: boolean;
  hasPlugin: boolean;
  channelReady: boolean;
  linkDirection: PeerLinkDirection;
  hops?: number;
  viaServerIds?: string[];
  enabledProviders: string[];
  missingDirectPeers: string[];
}

export interface UiSlotStatus {
  provider: string;
  slot: string;
  kind: RecordKind;
  health: SlotHealth;
  generation: number;
  updatedAtMs: number;
  expiresAtMs?: number;
  hasRefreshToken: boolean;
  originServerId: string;
  accountFingerprint: string;
  payloadHashPrefix: string;
  lastSyncAtMs?: number;
  lastError?: string;
}

export interface UiProviderGroupStatus {
  provider: string;
  localEnabled: boolean;
  localSuppressed: boolean;
  localExcluded: boolean;
  leaderServerId: string | null;
  isSelfLeader: boolean;
  memberServerIds: string[];
  slots: UiSlotStatus[];
}

export interface UiStatusSnapshot {
  selfServerId: string;
  selfLabel: string;
  pluginVersion: string;
  waking: boolean;
  enabled: boolean;
  incompleteMeshPeers: string[];
  peers: UiPeerStatus[];
  providers: UiProviderGroupStatus[];
  lastSyncAtMs?: number;
  updatedAtMs: number;
}

export function slotKey(provider: string, slot: string): string {
  return `${provider}::${slot}`;
}
