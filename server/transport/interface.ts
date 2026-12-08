export interface ProviderSnapshotEntry {
  id: string;
  enabled: boolean;
  status: string;
}

export interface PeerDescriptor {
  serverId: string;
  label: string;
  online: boolean;
  hasPlugin: boolean;
  mutualHello: boolean;
  inHostDirectory?: boolean;
  enabledProviders: string[];
  excludedProviders?: string[];
  knownPeerIds: string[];
}

export interface MeshTransport {
  readonly selfServerId: string;
  readonly selfLabel: string;
  start(): Promise<void>;
  stop(): Promise<void>;
  listPeers(): PeerDescriptor[];
  listLocalProviders(): Promise<ProviderSnapshotEntry[]>;
  invoke<TInput, TOutput>(
    targetServerId: string,
    method: string,
    input: TInput,
  ): Promise<TOutput>;
  onPeersChanged(listener: () => void): () => void;
  onProvidersChanged(listener: () => void): () => void;
  recordInboundHello?(peer: {
    serverId: string;
    label: string;
    excludedProviders: string[];
    knownPeerIds: string[];
  }): void;
  broadcastHello?(): Promise<void>;
}

export function isProviderActiveInSnapshot(
  entry: ProviderSnapshotEntry,
): boolean {
  return entry.enabled === true && entry.status !== "unavailable";
}
