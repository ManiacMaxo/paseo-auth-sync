import type { LinkStateEntry } from "../shared/types";
import { compareAscii } from "./election";

export const MAX_FORWARD_TTL = 8;

export interface RouteEntry {
  serverId: string;
  nextHopServerId: string;
  hops: number;
  viaServerIds: string[];
}

function dedupeSorted(values: readonly string[]): string[] {
  return [...new Set(values.filter(Boolean))].sort(compareAscii);
}

export function normalizeLinkStateEntry(entry: LinkStateEntry): LinkStateEntry {
  return {
    serverId: entry.serverId,
    label: entry.label,
    epoch: entry.epoch,
    seq: entry.seq,
    enabledProviders: dedupeSorted(entry.enabledProviders),
    excludedProviders: dedupeSorted(entry.excludedProviders),
    directPeerIds: dedupeSorted(entry.directPeerIds),
  };
}

function arraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function linkStateContentEquals(
  a: LinkStateEntry,
  b: LinkStateEntry,
): boolean {
  return (
    a.serverId === b.serverId &&
    a.label === b.label &&
    arraysEqual(a.enabledProviders, b.enabledProviders) &&
    arraysEqual(a.excludedProviders, b.excludedProviders) &&
    arraysEqual(a.directPeerIds, b.directPeerIds)
  );
}

export function isNewerLinkState(
  incoming: LinkStateEntry,
  existing: LinkStateEntry | undefined,
): boolean {
  if (!existing) return true;
  if (incoming.epoch !== existing.epoch) {
    return incoming.epoch > existing.epoch;
  }
  return incoming.seq > existing.seq;
}

export function mergeTopologyIntoLinkState(
  selfServerId: string,
  directSenderServerId: string,
  incoming: readonly LinkStateEntry[],
  table: Map<string, LinkStateEntry>,
  options?: { forceReplaceDirectSender?: boolean },
): boolean {
  let changed = false;
  for (const raw of incoming) {
    if (!raw.serverId || raw.serverId === selfServerId) continue;
    const entry = normalizeLinkStateEntry(raw);
    const existing = table.get(entry.serverId);

    if (
      options?.forceReplaceDirectSender &&
      entry.serverId === directSenderServerId
    ) {
      if (
        !existing ||
        existing.epoch !== entry.epoch ||
        existing.seq !== entry.seq ||
        !linkStateContentEquals(existing, entry)
      ) {
        table.set(entry.serverId, entry);
        changed = true;
      }
      continue;
    }

    if (isNewerLinkState(entry, existing)) {
      table.set(entry.serverId, entry);
      changed = true;
    }
  }
  return changed;
}

export function computeRoutingTable(
  selfServerId: string,
  directReadyPeerIds: ReadonlySet<string>,
  linkState: ReadonlyMap<string, LinkStateEntry>,
): Map<string, RouteEntry> {
  const routes = new Map<string, RouteEntry>();
  if (!selfServerId) return routes;

  const queue: string[] = [];
  const directSorted = [...directReadyPeerIds]
    .filter((id) => Boolean(id) && id !== selfServerId)
    .sort(compareAscii);

  for (const neighborId of directSorted) {
    routes.set(neighborId, {
      serverId: neighborId,
      nextHopServerId: neighborId,
      hops: 1,
      viaServerIds: [],
    });
    queue.push(neighborId);
  }

  let head = 0;
  while (head < queue.length) {
    const currentId = queue[head];
    head += 1;
    const currentEntry = linkState.get(currentId);
    const currentRoute = routes.get(currentId);
    if (!currentEntry || !currentRoute) continue;
    if (currentRoute.hops >= MAX_FORWARD_TTL) continue;

    const neighbors = [...currentEntry.directPeerIds].sort(compareAscii);
    for (const nextId of neighbors) {
      if (!nextId || nextId === selfServerId || routes.has(nextId)) continue;
      const nextEntry = linkState.get(nextId);
      if (!nextEntry || !nextEntry.directPeerIds.includes(currentId)) {
        continue;
      }
      routes.set(nextId, {
        serverId: nextId,
        nextHopServerId: currentRoute.nextHopServerId,
        hops: currentRoute.hops + 1,
        viaServerIds: [...currentRoute.viaServerIds, currentId],
      });
      queue.push(nextId);
    }
  }

  return routes;
}

export function pruneUnreachableLinkState(
  selfServerId: string,
  routes: ReadonlyMap<string, RouteEntry>,
  linkState: Map<string, LinkStateEntry>,
): boolean {
  let pruned = false;
  for (const id of [...linkState.keys()]) {
    if (id === selfServerId) continue;
    if (!routes.has(id)) {
      linkState.delete(id);
      pruned = true;
    }
  }
  return pruned;
}

export function exportReachableTopology(
  selfServerId: string,
  routes: ReadonlyMap<string, RouteEntry>,
  linkState: ReadonlyMap<string, LinkStateEntry>,
): LinkStateEntry[] {
  const entries: LinkStateEntry[] = [];
  const selfEntry = linkState.get(selfServerId);
  if (selfEntry) {
    entries.push(normalizeLinkStateEntry(selfEntry));
  }
  const reachableIds = [...routes.keys()].sort(compareAscii);
  for (const id of reachableIds) {
    const entry = linkState.get(id);
    if (entry) {
      entries.push(normalizeLinkStateEntry(entry));
    }
  }
  return entries.sort((a, b) => compareAscii(a.serverId, b.serverId));
}
