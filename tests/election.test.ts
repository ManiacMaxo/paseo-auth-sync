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
    channelReady: true,
    linkDirection: "outbound",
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

  it("excludes offline, no_plugin, non-channel-ready, and excluded peers", () => {
    const group = buildProviderSyncGroup({
      provider: "claude",
      selfServerId: "srv_self",
      selfEnabledProviders: ["claude"],
      selfExcludedProviders: [],
      supportedProviders: ["claude"],
      peers: [
        makePeer({ serverId: "srv_1_offline", online: false }),
        makePeer({ serverId: "srv_2_no_plugin", hasPlugin: false }),
        makePeer({
          serverId: "srv_3_not_ready",
          channelReady: false,
          linkDirection: "none",
        }),
        makePeer({ serverId: "srv_4_excluded", excludedProviders: ["claude"] }),
        makePeer({ serverId: "srv_5_valid", linkDirection: "inbound" }),
      ],
    });

    expect(group).toEqual(["srv_5_valid", "srv_self"]);
    expect(electProviderLeader(group)).toBe("srv_5_valid");
  });

  it("treats one-link-per-pair DAG (A->B, A->C, B->C) as complete from all perspectives", () => {
    const aPeers = [
      makePeer({
        serverId: "srv_B",
        linkDirection: "outbound",
        inHostDirectory: true,
        knownPeerIds: ["srv_A", "srv_C"],
      }),
      makePeer({
        serverId: "srv_C",
        linkDirection: "outbound",
        inHostDirectory: true,
        knownPeerIds: ["srv_A", "srv_B"],
      }),
    ];
    const bPeers = [
      makePeer({
        serverId: "srv_A",
        linkDirection: "inbound",
        inHostDirectory: false,
        knownPeerIds: ["srv_B", "srv_C"],
      }),
      makePeer({
        serverId: "srv_C",
        linkDirection: "outbound",
        inHostDirectory: true,
        knownPeerIds: ["srv_A", "srv_B"],
      }),
    ];
    const cPeers = [
      makePeer({
        serverId: "srv_A",
        linkDirection: "inbound",
        inHostDirectory: false,
        knownPeerIds: ["srv_B", "srv_C"],
      }),
      makePeer({
        serverId: "srv_B",
        linkDirection: "inbound",
        inHostDirectory: false,
        knownPeerIds: ["srv_A", "srv_C"],
      }),
    ];

    expect(detectIncompleteMesh("srv_A", aPeers).missingDirectPeers).toEqual([]);
    expect(detectIncompleteMesh("srv_B", bPeers).missingDirectPeers).toEqual([]);
    expect(detectIncompleteMesh("srv_C", cPeers).missingDirectPeers).toEqual([]);

    const groupA = buildProviderSyncGroup({
      provider: "claude",
      selfServerId: "srv_A",
      selfEnabledProviders: ["claude"],
      selfExcludedProviders: [],
      supportedProviders: ["claude"],
      peers: aPeers,
    });
    const groupB = buildProviderSyncGroup({
      provider: "claude",
      selfServerId: "srv_B",
      selfEnabledProviders: ["claude"],
      selfExcludedProviders: [],
      supportedProviders: ["claude"],
      peers: bPeers,
    });
    const groupC = buildProviderSyncGroup({
      provider: "claude",
      selfServerId: "srv_C",
      selfEnabledProviders: ["claude"],
      selfExcludedProviders: [],
      supportedProviders: ["claude"],
      peers: cPeers,
    });

    expect(groupA).toEqual(["srv_A", "srv_B", "srv_C"]);
    expect(groupB).toEqual(["srv_A", "srv_B", "srv_C"]);
    expect(groupC).toEqual(["srv_A", "srv_B", "srv_C"]);
    expect(electProviderLeader(groupA)).toBe("srv_A");
    expect(electProviderLeader(groupB)).toBe("srv_A");
    expect(electProviderLeader(groupC)).toBe("srv_A");
  });

  it("treats 3-cycle (A->B, B->C, C->A) as complete", () => {
    const aPeers = [
      makePeer({
        serverId: "srv_B",
        linkDirection: "outbound",
        inHostDirectory: true,
        knownPeerIds: ["srv_A", "srv_C"],
      }),
      makePeer({
        serverId: "srv_C",
        linkDirection: "inbound",
        inHostDirectory: false,
        knownPeerIds: ["srv_A", "srv_B"],
      }),
    ];
    expect(detectIncompleteMesh("srv_A", aPeers).missingDirectPeers).toEqual([]);
  });

  it("detects incomplete graph when B and C have no direct link", () => {
    const reportB = detectIncompleteMesh("srv_B", [
      makePeer({
        serverId: "srv_A",
        linkDirection: "inbound",
        inHostDirectory: false,
        knownPeerIds: ["srv_B", "srv_C"],
      }),
    ]);
    expect(reportB.missingDirectPeers).toEqual(["srv_C"]);
    expect(reportB.byReportingPeer.get("srv_A")).toEqual(["srv_C"]);

    const reportC = detectIncompleteMesh("srv_C", [
      makePeer({
        serverId: "srv_A",
        linkDirection: "inbound",
        inHostDirectory: false,
        knownPeerIds: ["srv_B", "srv_C"],
      }),
    ]);
    expect(reportC.missingDirectPeers).toEqual(["srv_B"]);
    expect(reportC.byReportingPeer.get("srv_A")).toEqual(["srv_B"]);
  });

  it("does not trigger false incomplete mesh warning while configured outbound peer is still handshaking", () => {
    const report = detectIncompleteMesh("srv_A", [
      makePeer({
        serverId: "srv_B",
        linkDirection: "outbound",
        inHostDirectory: true,
        knownPeerIds: ["srv_A", "srv_C"],
      }),
      makePeer({
        serverId: "srv_C",
        online: true,
        hasPlugin: true,
        channelReady: false,
        linkDirection: "none",
        inHostDirectory: true,
        knownPeerIds: [],
      }),
    ]);

    expect(report.missingDirectPeers).toEqual([]);
    expect(report.byReportingPeer.size).toBe(0);
  });
});
