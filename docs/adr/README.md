# Architecture decision records

These record decisions that are expensive to reverse, together with what we gave
up to make them. If you are new to the codebase, read them in order — they
explain more about meshp than the code does.

A decision here is not permanent. It is *recorded*, so that changing it is a
deliberate act with a written reason rather than a drift nobody noticed.

| ADR | Decision |
|---|---|
| [0001](0001-route-groups-not-exit-pools.md) | Route groups, not exit pools |
| [0002](0002-relay-first.md) | Relay-first, with opportunistic direct upgrade |
| [0003](0003-candidate-lists.md) | Desired state carries candidate lists, not single assignments |
| [0004](0004-multi-network-membership.md) | A device may hold memberships in several networks at once |
| [0005](0005-address-space.md) | IPv6 ULA primary, configurable IPv4, never a hardcoded 100.64/10 |
| [0006](0006-identity-key-separate-from-wireguard-key.md) | Device identity key is separate from rotatable WireGuard keys |
| [0007](0007-acl-enforced-at-destination.md) | ACLs are enforced at the destination, in the agent |
| [0008](0008-incremental-lazily-scoped-state.md) | Desired state is delivered as incremental, lazily scoped deltas |
| [0009](0009-licensing-and-commercial-boundary.md) | Apache 2.0 core; the commercial layer is API-separated, not a fork |
| [0010](0010-mobile-clients.md) | Mobile clients wrap the official WireGuard tunnel libraries and are relay-only |
| [0011](0011-fail-closed.md) | Full-tunnel devices fail closed |
| [0012](0012-presence-and-bus-interface.md) | Presence and pub/sub sit behind an interface with in-memory and Redis implementations |
| [0013](0013-commit-generated-code.md) | Generated protobuf and database code is committed |
| [0014](0014-hand-written-migration-runner.md) | A hand-written migration runner that checksums what it applied |
| [0015](0015-data-plane-kernel-first.md) | Kernel WireGuard where it exists, userspace where it does not, and say which |
| [0016](0016-relay-transport.md) | One relay port, multiplexed, with the agent carrying relayed packets |
| [0017](0017-relay-credentials-over-the-control-channel.md) | An agent asks for its relay credential; the server does not push it |
| [0018](0018-mechanisms-must-be-reachable.md) | A mechanism is not done until something running reaches it |
| [0019](0019-egress-routing-overlap-addressing.md) | Egress is a routing problem; overlapping prefixes are an addressing one |
| [0020](0020-colliding-prefixes-are-mapped-on-the-device.md) | Colliding prefixes are mapped, by the control plane that can see them |
| [0021](0021-names-resolve-on-the-device.md) | Names resolve on the device, from desired state |
| [0022](0022-web-view-in-the-control-plane.md) | The web view ships inside the control plane and polls one snapshot |
| [0023](0023-the-overview-says-what-is-wrong.md) | The overview says what is wrong, not only what is true |
| [0024](0024-users-and-the-admin-token.md) | Local user accounts, scoped API tokens, and what becomes of the admin token |
| [0025](0025-the-bus-is-postgresql.md) | The bus is PostgreSQL LISTEN/NOTIFY, not Redis |
| [0026](0026-fail-closed-on-macos.md) | Fail-closed egress on macOS lives in a pf anchor under `com.apple` |
| [0027](0027-sign-in-slows-down-it-does-not-lock-out.md) | A guessed-at account slows down; it is never locked out |
| [0028](0028-the-windows-data-plane-is-wintun.md) | The Windows data plane is WinTun, shipped beside the binary |
| [0029](0029-windows-split-dns-is-nrpt-on-port-53.md) | Windows split DNS is NRPT, and the resolver moves to port 53 there |
| [0030](0030-fail-closed-on-windows.md) | Fail-closed egress on Windows is meshp's own WFP layer |
| [0031](0031-the-cli-signs-in-with-a-token-it-mints.md) | `meshp login` mints an API token and keeps it for one person |
| [0032](0032-parity-is-with-the-api.md) | The UI and the CLI are clients of the API, and parity is measured against it |
| [0033](0033-where-policy-is-enforced-and-who-may-hold-it.md) | Policy is enforced by nftables, WFP and a pf anchor, and a device with none of them is refused rather than placed |
| [0034](0034-a-device-moves-only-to-an-address-it-has-held-a-session-at.md) | A device moves only to a control-plane address it has held a session at |
| [0035](0035-releases-are-signed-with-a-key-install-sh-carries.md) | Releases are signed with a key install.sh carries, and attested by the workflow that built them |
| [0036](0036-the-control-plane-asks-relays-how-they-are.md) | The control plane asks relays how they are; relays do not check in |
| [0037](0037-connected-is-a-lease.md) | Whether a device is connected is a lease its replica renews |

## Format

Copy [`0000-template.md`](0000-template.md). Keep them short. The
**Consequences** section is the one that earns its keep — write down what this
makes harder, not only what it makes possible.
