import {
  type AuthRecordMeta,
  type RevisionDecision,
  type SlotRef,
  slotKey,
} from "../shared/types";
import { compareAscii } from "./election";

export function isStrictlyNewer(
  received: AuthRecordMeta,
  local: AuthRecordMeta,
): boolean {
  if (received.generation !== local.generation) {
    return received.generation > local.generation;
  }

  if (
    received.kind === "oauth" &&
    local.kind === "oauth" &&
    received.expiresAtMs !== local.expiresAtMs
  ) {
    const receivedExpiry = received.expiresAtMs ?? -1;
    const localExpiry = local.expiresAtMs ?? -1;
    return receivedExpiry > localExpiry;
  }

  if (received.updatedAtMs !== local.updatedAtMs) {
    return received.updatedAtMs > local.updatedAtMs;
  }

  if (received.originServerId !== local.originServerId) {
    return compareAscii(received.originServerId, local.originServerId) < 0;
  }

  return false;
}

export function compareRevision(
  received: AuthRecordMeta,
  local: AuthRecordMeta | undefined | null,
): RevisionDecision {
  if (!local) {
    return "apply";
  }

  if (!isStrictlyNewer(received, local)) {
    return "ignore";
  }

  if (received.payloadHash === local.payloadHash) {
    return "advance_meta_only";
  }

  return "apply";
}

export interface DigestDiff {
  toPull: SlotRef[];
  toPush: SlotRef[];
  advanceMetaOnly: AuthRecordMeta[];
}

export function computeDigestDiff(
  localMetas: readonly AuthRecordMeta[],
  remoteMetas: readonly AuthRecordMeta[],
): DigestDiff {
  const localByKey = new Map<string, AuthRecordMeta>();
  for (const meta of localMetas) {
    localByKey.set(slotKey(meta.provider, meta.slot), meta);
  }

  const remoteByKey = new Map<string, AuthRecordMeta>();
  for (const meta of remoteMetas) {
    remoteByKey.set(slotKey(meta.provider, meta.slot), meta);
  }

  const toPull: SlotRef[] = [];
  const toPush: SlotRef[] = [];
  const advanceMetaOnly: AuthRecordMeta[] = [];

  for (const [key, remote] of remoteByKey.entries()) {
    const local = localByKey.get(key);
    const decision = compareRevision(remote, local);
    if (decision === "apply") {
      toPull.push({ provider: remote.provider, slot: remote.slot });
    } else if (decision === "advance_meta_only") {
      advanceMetaOnly.push(remote);
    }
  }

  for (const [key, local] of localByKey.entries()) {
    const remote = remoteByKey.get(key);
    const decision = compareRevision(local, remote);
    if (decision === "apply" || decision === "advance_meta_only") {
      toPush.push({ provider: local.provider, slot: local.slot });
    }
  }

  return { toPull, toPush, advanceMetaOnly };
}

export function filterMetasForProviders(
  metas: readonly AuthRecordMeta[],
  allowedProviders: ReadonlySet<string>,
): AuthRecordMeta[] {
  return metas.filter((meta) => allowedProviders.has(meta.provider));
}
