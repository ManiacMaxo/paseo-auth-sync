import { describe, expect, it } from "vitest";
import type { LinkStateEntry } from "../shared/types";
import {
  computeRoutingTable,
  exportReachableTopology,
  mergeTopologyIntoLinkState,
  pruneUnreachableLinkState,
} from "../server/routing";

function makeLsa(
  serverId: string,
  directPeerIds: string[],
  overrides: Partial<LinkStateEntry> = {},
): LinkStateEntry {
  return {
    serverId,
    label: `Host ${serverId}`,
    epoch: 1000,
    seq: 1,
    enabledProviders: ["claude"],
    excludedProviders: [],
    directPeerIds,
    ...overrides,
  };
}

describe("link-state routing", () => {
  it("computes shortest paths across a 4-node daisy chain A - B - C - D", () => {
    const table = new Map<string, LinkStateEntry>([
      ["srv_A", makeLsa("srv_A", ["srv_B"])],
      ["srv_B", makeLsa("srv_B", ["srv_A", "srv_C"])],
      ["srv_C", makeLsa("srv_C", ["srv_B", "srv_D"])],
      ["srv_D", makeLsa("srv_D", ["srv_C"])],
    ]);

    const routes = computeRoutingTable("srv_A", new Set(["srv_B"]), table);
    expect(routes.get("srv_B")).toEqual({
      serverId: "srv_B",
      nextHopServerId: "srv_B",
      hops: 1,
      viaServerIds: [],
    });
    expect(routes.get("srv_C")).toEqual({
      serverId: "srv_C",
      nextHopServerId: "srv_B",
      hops: 2,
      viaServerIds: ["srv_B"],
    });
    expect(routes.get("srv_D")).toEqual({
      serverId: "srv_D",
      nextHopServerId: "srv_B",
      hops: 3,
      viaServerIds: ["srv_B", "srv_C"],
    });
  });

  it("requires symmetric remote edges so stale ghost links are ignored and pruned", () => {
    const table = new Map<string, LinkStateEntry>([
      ["srv_A", makeLsa("srv_A", ["srv_B"])],
      ["srv_B", makeLsa("srv_B", ["srv_A"], { seq: 2 })],
      ["srv_C", makeLsa("srv_C", ["srv_B"], { seq: 1 })],
    ]);

    const routes = computeRoutingTable("srv_A", new Set(["srv_B"]), table);
    expect(routes.has("srv_B")).toBe(true);
    expect(routes.has("srv_C")).toBe(false);

    const pruned = pruneUnreachableLinkState("srv_A", routes, table);
    expect(pruned).toBe(true);
    expect(table.has("srv_C")).toBe(false);
    expect(exportReachableTopology("srv_A", routes, table).map((e) => e.serverId)).toEqual([
      "srv_A",
      "srv_B",
    ]);
  });

  it("prefers deterministic shortest path in a diamond topology", () => {
    const table = new Map<string, LinkStateEntry>([
      ["srv_A", makeLsa("srv_A", ["srv_B", "srv_C"])],
      ["srv_B", makeLsa("srv_B", ["srv_A", "srv_D"])],
      ["srv_C", makeLsa("srv_C", ["srv_A", "srv_D"])],
      ["srv_D", makeLsa("srv_D", ["srv_B", "srv_C"])],
    ]);

    const routes = computeRoutingTable(
      "srv_A",
      new Set(["srv_B", "srv_C"]),
      table,
    );
    expect(routes.get("srv_D")).toEqual({
      serverId: "srv_D",
      nextHopServerId: "srv_B",
      hops: 2,
      viaServerIds: ["srv_B"],
    });
  });

  it("merges newer epoch/seq entries and allows direct sender reset on reconnect", () => {
    const table = new Map<string, LinkStateEntry>([
      ["srv_B", makeLsa("srv_B", ["srv_A", "srv_C"], { epoch: 2000, seq: 5 })],
    ]);

    expect(
      mergeTopologyIntoLinkState(
        "srv_A",
        "srv_B",
        [makeLsa("srv_B", ["srv_A"], { epoch: 2000, seq: 4 })],
        table,
      ),
    ).toBe(false);

    expect(
      mergeTopologyIntoLinkState(
        "srv_A",
        "srv_B",
        [makeLsa("srv_B", ["srv_A"], { epoch: 2000, seq: 6 })],
        table,
      ),
    ).toBe(true);
    expect(table.get("srv_B")?.seq).toBe(6);

    expect(
      mergeTopologyIntoLinkState(
        "srv_A",
        "srv_B",
        [makeLsa("srv_B", ["srv_A"], { epoch: 1500, seq: 1 })],
        table,
        { forceReplaceDirectSender: true },
      ),
    ).toBe(true);
    expect(table.get("srv_B")?.epoch).toBe(1500);
    expect(table.get("srv_B")?.seq).toBe(1);
  });

  it("caps routes at MAX_FORWARD_TTL hops and prunes farther nodes", () => {
    const ids = Array.from({ length: 10 }, (_, idx) => `srv_${idx}`);
    const table = new Map<string, LinkStateEntry>();
    for (let i = 0; i < ids.length; i += 1) {
      const neighbors: string[] = [];
      if (i > 0) neighbors.push(ids[i - 1]);
      if (i < ids.length - 1) neighbors.push(ids[i + 1]);
      table.set(ids[i], makeLsa(ids[i], neighbors));
    }

    const routes = computeRoutingTable("srv_0", new Set(["srv_1"]), table);
    expect(routes.get("srv_8")?.hops).toBe(8);
    expect(routes.has("srv_9")).toBe(false);

    expect(pruneUnreachableLinkState("srv_0", routes, table)).toBe(true);
    expect(table.has("srv_9")).toBe(false);
  });
});
