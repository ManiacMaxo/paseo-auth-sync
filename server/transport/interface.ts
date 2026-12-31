import type { MeshPayloadRpcMethod } from "../../shared/contracts";
import type { PeerLinkDirection } from "../../shared/types";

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
  channelReady: boolean;
  linkDirection: PeerLinkDirection;
  hops?: number;
  viaServerIds?: string[];
  inHostDirectory?: boolean;
  enabledProviders: string[];
  excludedProviders?: string[];
  knownPeerIds: string[];
}

export type ReverseRpcHandler = (
  fromServerId: string,
  method: MeshPayloadRpcMethod,
  input: unknown,
) => Promise<unknown>;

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
  setReverseRpcHandler?(handler: ReverseRpcHandler): void;
  updateLocalPeerState?(state: {
    enabledProviders: string[];
    excludedProviders: string[];
  }): Promise<void>;
}

export function isProviderActiveInSnapshot(
  entry: ProviderSnapshotEntry,
): boolean {
  return entry.enabled === true && entry.status !== "unavailable";
}
