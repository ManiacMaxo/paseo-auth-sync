import { defineRpc, defineSubscription } from "@getpaseo/plugin";
import { z } from "zod";

export const RecordKindSchema = z.enum(["oauth", "api_key"]);

export const RecordSourceSchema = z.enum(["refresh", "login", "import"]);

export const RevisionDecisionSchema = z.enum([
  "apply",
  "advance_meta_only",
  "ignore",
]);

export const PeerStatusSchema = z.enum([
  "online",
  "offline",
  "no_plugin",
  "incomplete_mesh",
]);

export const PeerLinkDirectionSchema = z.enum([
  "outbound",
  "inbound",
  "both",
  "relayed",
  "none",
]);

export const MeshPayloadRpcMethodSchema = z.enum([
  "mesh.digest",
  "mesh.pull",
  "mesh.push",
  "mesh.refresh",
]);

export const MeshSyncRpcMethodSchema = z.enum([
  "mesh.digest",
  "mesh.pull",
  "mesh.push",
  "mesh.refresh",
  "mesh.forward",
]);

export const SlotHealthSchema = z.enum([
  "ok",
  "expiring",
  "expired",
  "reauth_required",
  "account_mismatch",
  "suppressed",
  "error",
]);

export const SlotRefSchema = z.object({
  provider: z.string().min(1),
  slot: z.string().min(1),
});

export const AuthRecordMetaSchema = z.object({
  provider: z.string().min(1),
  slot: z.string().min(1),
  kind: RecordKindSchema,
  generation: z.number().int().nonnegative(),
  updatedAtMs: z.number().finite(),
  expiresAtMs: z.number().finite().optional(),
  hasRefreshToken: z.boolean(),
  originServerId: z.string().min(1),
  accountFingerprint: z.string(),
  payloadHash: z.string().min(1),
  source: RecordSourceSchema,
});

export const AuthRecordEnvelopeSchema = z.object({
  meta: AuthRecordMetaSchema,
  payload: z.record(z.string(), z.unknown()),
});

export const LinkStateEntrySchema = z.object({
  serverId: z.string().min(1),
  label: z.string(),
  epoch: z.number().int().nonnegative(),
  seq: z.number().int().nonnegative(),
  enabledProviders: z.array(z.string()),
  excludedProviders: z.array(z.string()),
  directPeerIds: z.array(z.string()),
});

export const PeerStateFieldsSchema = z.object({
  label: z.string(),
  enabledProviders: z.array(z.string()),
  excludedProviders: z.array(z.string()),
  knownPeerIds: z.array(z.string()),
  topology: z.array(LinkStateEntrySchema).optional(),
});

export const MeshChannelInputSchema = PeerStateFieldsSchema.extend({
  channelId: z.string().min(1),
  serverId: z.string().min(1),
  pluginVersion: z.string().min(1),
  os: z.string().min(1),
});

export const MeshChannelEventSchema = z.discriminatedUnion("type", [
  PeerStateFieldsSchema.extend({
    type: z.literal("welcome"),
    serverId: z.string().min(1),
    pluginVersion: z.string().min(1),
    os: z.string().min(1),
  }),
  PeerStateFieldsSchema.extend({
    type: z.literal("peer_state"),
  }),
  z.object({
    type: z.literal("rpc_request"),
    callId: z.string().min(1),
    method: MeshSyncRpcMethodSchema,
    input: z.unknown(),
  }),
]);

export const meshChannelStream = defineSubscription({
  name: "mesh.channel",
  input: MeshChannelInputSchema,
  event: MeshChannelEventSchema,
});

export const meshPeerStateRpc = defineRpc({
  name: "mesh.peer_state",
  input: PeerStateFieldsSchema.extend({
    channelId: z.string().min(1),
    serverId: z.string().min(1),
  }),
  output: z.object({
    accepted: z.boolean(),
  }),
});

export const meshReplyRpc = defineRpc({
  name: "mesh.reply",
  input: z.discriminatedUnion("ok", [
    z.object({
      channelId: z.string().min(1),
      callId: z.string().min(1),
      ok: z.literal(true),
      output: z.unknown(),
    }),
    z.object({
      channelId: z.string().min(1),
      callId: z.string().min(1),
      ok: z.literal(false),
      error: z.string(),
    }),
  ]),
  output: z.object({
    accepted: z.boolean(),
  }),
});

export const meshDigestRpc = defineRpc({
  name: "mesh.digest",
  input: z.object({
    fromServerId: z.string().min(1),
    records: z.array(AuthRecordMetaSchema),
  }),
  output: z.object({
    serverId: z.string().min(1),
    records: z.array(AuthRecordMetaSchema),
    requestedSlots: z.array(SlotRefSchema),
  }),
});

export const meshPullRpc = defineRpc({
  name: "mesh.pull",
  input: z.object({
    fromServerId: z.string().min(1),
    slots: z.array(SlotRefSchema),
  }),
  output: z.object({
    serverId: z.string().min(1),
    envelopes: z.array(AuthRecordEnvelopeSchema),
  }),
});

export const meshPushRpc = defineRpc({
  name: "mesh.push",
  input: z.object({
    fromServerId: z.string().min(1),
    envelopes: z.array(AuthRecordEnvelopeSchema),
  }),
  output: z.object({
    serverId: z.string().min(1),
    results: z.array(
      z.object({
        provider: z.string(),
        slot: z.string(),
        decision: RevisionDecisionSchema,
      }),
    ),
  }),
});

export const meshRefreshRpc = defineRpc({
  name: "mesh.refresh",
  input: z.object({
    fromServerId: z.string().min(1),
    provider: z.string().min(1),
    slot: z.string().min(1),
    minExpiresAtMs: z.number().finite().optional(),
  }),
  output: z.object({
    envelope: AuthRecordEnvelopeSchema.nullable(),
    status: z.enum([
      "refreshed",
      "fresh",
      "not_leader",
      "reauth_required",
      "unsupported",
      "error",
    ]),
    error: z.string().optional(),
  }),
});

export const meshForwardRpc = defineRpc({
  name: "mesh.forward",
  input: z.object({
    originServerId: z.string().min(1),
    targetServerId: z.string().min(1),
    method: MeshPayloadRpcMethodSchema,
    input: z.unknown(),
    ttl: z.number().int().min(0).max(16),
    visited: z.array(z.string().min(1)).max(16),
  }),
  output: z.object({
    output: z.unknown(),
  }),
});

export const MESH_PAYLOAD_RPCS = {
  "mesh.digest": meshDigestRpc,
  "mesh.pull": meshPullRpc,
  "mesh.push": meshPushRpc,
  "mesh.refresh": meshRefreshRpc,
} as const;

export type MeshPayloadRpcMethod = keyof typeof MESH_PAYLOAD_RPCS;

export const MESH_SYNC_RPCS = {
  "mesh.digest": meshDigestRpc,
  "mesh.pull": meshPullRpc,
  "mesh.push": meshPushRpc,
  "mesh.refresh": meshRefreshRpc,
  "mesh.forward": meshForwardRpc,
} as const;

export type MeshSyncRpcMethod = keyof typeof MESH_SYNC_RPCS;

export const UiPeerStatusSchema = z.object({
  serverId: z.string(),
  label: z.string(),
  status: PeerStatusSchema,
  online: z.boolean(),
  hasPlugin: z.boolean(),
  channelReady: z.boolean(),
  linkDirection: PeerLinkDirectionSchema,
  hops: z.number().int().positive().optional(),
  viaServerIds: z.array(z.string()).optional(),
  enabledProviders: z.array(z.string()),
  missingDirectPeers: z.array(z.string()),
});

export const UiSlotStatusSchema = z.object({
  provider: z.string(),
  slot: z.string(),
  kind: RecordKindSchema,
  health: SlotHealthSchema,
  generation: z.number().int().nonnegative(),
  updatedAtMs: z.number().finite(),
  expiresAtMs: z.number().finite().optional(),
  hasRefreshToken: z.boolean(),
  originServerId: z.string(),
  accountFingerprint: z.string(),
  payloadHashPrefix: z.string(),
  lastSyncAtMs: z.number().finite().optional(),
  lastError: z.string().optional(),
});

export const UiProviderGroupStatusSchema = z.object({
  provider: z.string(),
  localEnabled: z.boolean(),
  localSuppressed: z.boolean(),
  localExcluded: z.boolean(),
  leaderServerId: z.string().nullable(),
  isSelfLeader: z.boolean(),
  memberServerIds: z.array(z.string()),
  slots: z.array(UiSlotStatusSchema),
});

export const UiStatusSnapshotSchema = z.object({
  selfServerId: z.string(),
  selfLabel: z.string(),
  pluginVersion: z.string(),
  waking: z.boolean(),
  enabled: z.boolean(),
  incompleteMeshPeers: z.array(z.string()),
  peers: z.array(UiPeerStatusSchema),
  providers: z.array(UiProviderGroupStatusSchema),
  lastSyncAtMs: z.number().finite().optional(),
  updatedAtMs: z.number().finite(),
});

export const uiStatusRpc = defineRpc({
  name: "ui.status",
  input: z.object({}),
  output: UiStatusSnapshotSchema,
});

export const uiStatusStream = defineSubscription({
  name: "ui.status_stream",
  input: z.object({}),
  event: UiStatusSnapshotSchema,
});

export const uiSyncNowRpc = defineRpc({
  name: "ui.sync_now",
  input: z.object({
    provider: z.string().optional(),
  }),
  output: z.object({
    ok: z.boolean(),
    syncedPeers: z.number().int().nonnegative(),
    updatedSlots: z.number().int().nonnegative(),
    errors: z.array(z.string()),
  }),
});

export const uiRefreshNowRpc = defineRpc({
  name: "ui.refresh_now",
  input: z.object({
    provider: z.string().min(1),
    slot: z.string().min(1),
  }),
  output: z.object({
    ok: z.boolean(),
    status: z.string(),
    error: z.string().optional(),
  }),
});

export const uiPushLocalRpc = defineRpc({
  name: "ui.push_local",
  input: z.object({
    provider: z.string().min(1),
    slot: z.string().min(1),
    forceAccountMismatch: z.boolean().optional(),
  }),
  output: z.object({
    ok: z.boolean(),
    pushedPeers: z.number().int().nonnegative(),
    generation: z.number().int().nonnegative().optional(),
    error: z.string().optional(),
  }),
});
