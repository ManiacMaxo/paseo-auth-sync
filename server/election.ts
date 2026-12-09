import type { PeerDescriptor } from "./transport/interface";

export function compareAscii(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export interface ProviderSyncGroupInput {
  provider: string;
  selfServerId: string;
  selfEnabledProviders: readonly string[];
  selfExcludedProviders: readonly string[];
  supportedProviders: readonly string[];
  peers: readonly PeerDescriptor[];
}

export function buildProviderSyncGroup(input: ProviderSyncGroupInput): string[] {
  const {
    provider,
    selfServerId,
    selfEnabledProviders,
    selfExcludedProviders,
    supportedProviders,
    peers,
  } = input;

  if (!supportedProviders.includes(provider)) {
    return [];
  }

  const members = new Set<string>();

  if (
    selfServerId &&
    selfEnabledProviders.includes(provider) &&
    !selfExcludedProviders.includes(provider)
  ) {
    members.add(selfServerId);
  }

  for (const peer of peers) {
    if (!peer.serverId || peer.serverId === selfServerId) continue;
    if (!peer.online || !peer.hasPlugin || !peer.channelReady) continue;
    if (!peer.enabledProviders.includes(provider)) continue;
    if (peer.excludedProviders?.includes(provider)) continue;
    members.add(peer.serverId);
  }

  return [...members].sort(compareAscii);
}

export function electProviderLeader(members: readonly string[]): string | null {
  if (members.length === 0) return null;
  let leader = members[0];
  for (let i = 1; i < members.length; i += 1) {
    const candidate = members[i];
    if (compareAscii(candidate, leader) < 0) {
      leader = candidate;
    }
  }
  return leader;
}

export interface IncompleteMeshReport {
  missingDirectPeers: string[];
  byReportingPeer: Map<string, string[]>;
}

export function detectIncompleteMesh(
  selfServerId: string,
  peers: readonly PeerDescriptor[],
): IncompleteMeshReport {
  const directPeerIds = new Set<string>();
  const missingAll = new Set<string>();
  const byReportingPeer = new Map<string, string[]>();

  for (const peer of peers) {
    if (!peer.serverId || peer.serverId === selfServerId) continue;
    if (
      (peer.online && peer.hasPlugin && peer.channelReady) ||
      (peer.inHostDirectory === true && peer.hasPlugin !== false)
    ) {
      directPeerIds.add(peer.serverId);
    }
  }

  for (const peer of peers) {
    if (!peer.online || !peer.hasPlugin || !peer.channelReady) continue;
    const missingForPeer: string[] = [];
    for (const remoteKnownId of peer.knownPeerIds) {
      if (!remoteKnownId || remoteKnownId === selfServerId) continue;
      if (!directPeerIds.has(remoteKnownId)) {
        missingAll.add(remoteKnownId);
        if (!missingForPeer.includes(remoteKnownId)) {
          missingForPeer.push(remoteKnownId);
        }
      }
    }
    if (missingForPeer.length > 0) {
      missingForPeer.sort(compareAscii);
      byReportingPeer.set(peer.serverId, missingForPeer);
    }
  }

  return {
    missingDirectPeers: [...missingAll].sort(compareAscii),
    byReportingPeer,
  };
}
