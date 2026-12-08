import { describe, expect, it } from "vitest";
import {
  buildProviderSyncGroup,
  compareAscii,
  detectIncompleteMesh,
  electProviderLeader,
} from "../server/election";
import type { PeerDescriptor } from "../server/transport/interface";

function makePeer(overrides: Partial<PeerDescriptor> = {}): PeerDescriptor {
  return {
    serverId: "srv_peer",
    label: "Peer",
    online: true,
    hasPlugin: true,
    mutualHello: true,
    enabledProviders: ["claude", "pi", "antigravity"],
    excludedProviders: [],
    knownPeerIds: [],
    ...overrides,
  };
}

describe("election", () => {
  it("orders server IDs by strict ASCII code-unit order rather than locale", () => {
    const ids = ["srv_jLRbEjJK1oTf", "srv_M6zai4nTBNVD", "srv_H7ALdYzV1r_p"];
    expect([...ids].sort(compareAscii)).toEqual([
      "srv_H7ALdYzV1r_p",
      "srv_M6zai4nTBNVD",
      "srv_jLRbEjJK1oTf",
    ]);
    expect(compareAscii("srv_Z", "srv_a")).toBeLessThan(0);
    expect(electProviderLeader(["srv_a", "srv_Z"])).toBe("srv_Z");
  });

  it("elects per-provider leaders across heterogeneous subsets", () => {
    const lab1 = "srv_H7ALdYzV1r_p";
    const vicarchius = "srv_M6zai4nTBNVD";
    const mac = "srv_jLRbEjJK1oTf";
    const supported = ["claude", "pi", "antigravity", "mistral-vibe"];

    const peersOnMac: PeerDescriptor[] = [
      makePeer({
        serverId: lab1,
        enabledProviders: ["claude", "antigravity"],
        knownPeerIds: [vicarchius, mac],
      }),
      makePeer({
        serverId: vicarchius,
        enabledProviders: ["claude", "pi"],
        knownPeerIds: [lab1, mac],
      }),
    ];

    const antigravityGroup = buildProviderSyncGroup({
      provider: "antigravity",
      selfServerId: mac,
      selfEnabledProviders: ["pi", "antigravity", "mistral-vibe"],
      selfExcludedProviders: [],
      supportedProviders: supported,
      peers: peersOnMac,
    });
    expect(antigravityGroup).toEqual([lab1, mac]);
    expect(electProviderLeader(antigravityGroup)).toBe(lab1);

    const piGroup = buildProviderSyncGroup({
      provider: "pi",
      selfServerId: mac,
      selfEnabledProviders: ["pi", "antigravity", "mistral-vibe"],
      selfExcludedProviders: [],
      supportedProviders: supported,
      peers: peersOnMac,
    });
    expect(piGroup).toEqual([vicarchius, mac]);
    expect(electProviderLeader(piGroup)).toBe(vicarchius);

    const vibeGroup = buildProviderSyncGroup({
      provider: "mistral-vibe",
      selfServerId: mac,
      selfEnabledProviders: ["pi", "antigravity", "mistral-vibe"],
      selfExcludedProviders: [],
      supportedProviders: supported,
      peers: peersOnMac,
    });
    expect(vibeGroup).toEqual([mac]);
    expect(electProviderLeader(vibeGroup)).toBe(mac);
  });

  it("excludes offline, no_plugin, non-mutual-hello, and excluded peers", () => {
    const group = buildProviderSyncGroup({
      provider: "claude",
      selfServerId: "srv_self",
      selfEnabledProviders: ["claude"],
      selfExcludedProviders: [],
      supportedProviders: ["claude"],
      peers: [
        makePeer({ serverId: "srv_1_offline", online: false }),
        makePeer({ serverId: "srv_2_no_plugin", hasPlugin: false }),
        makePeer({ serverId: "srv_3_one_way", mutualHello: false }),
        makePeer({ serverId: "srv_4_excluded", excludedProviders: ["claude"] }),
        makePeer({ serverId: "srv_5_valid" }),
      ],
    });

    expect(group).toEqual(["srv_5_valid", "srv_self"]);
    expect(electProviderLeader(group)).toBe("srv_5_valid");
  });

  it("detects incomplete mesh when a peer knows a host without a direct link", () => {
    const report = detectIncompleteMesh("srv_A", [
      makePeer({
        serverId: "srv_B",
        knownPeerIds: ["srv_A", "srv_C", "srv_D"],
      }),
    ]);

    expect(report.missingDirectPeers).toEqual(["srv_C", "srv_D"]);
    expect(report.byReportingPeer.get("srv_B")).toEqual(["srv_C", "srv_D"]);
  });

  it("reports complete mesh when all reported peer IDs have direct links", () => {
    const report = detectIncompleteMesh("srv_A", [
      makePeer({ serverId: "srv_B", knownPeerIds: ["srv_A", "srv_C"] }),
      makePeer({ serverId: "srv_C", knownPeerIds: ["srv_A", "srv_B"] }),
    ]);

    expect(report.missingDirectPeers).toEqual([]);
    expect(report.byReportingPeer.size).toBe(0);
  });

  it("does not treat an asymmetric inbound-only peer as a direct link", () => {
    const report = detectIncompleteMesh("srv_A", [
      makePeer({
        serverId: "srv_B",
        inHostDirectory: true,
        knownPeerIds: ["srv_A", "srv_C"],
      }),
      makePeer({
        serverId: "srv_C",
        online: false,
        mutualHello: false,
        inHostDirectory: false,
        knownPeerIds: ["srv_A", "srv_B"],
      }),
    ]);

    expect(report.missingDirectPeers).toEqual(["srv_C"]);
    expect(report.byReportingPeer.get("srv_B")).toEqual(["srv_C"]);
  });
});
