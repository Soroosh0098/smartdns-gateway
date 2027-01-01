# SmartDNS client diagnostics (0.5 development preview)

The optional `smartdns-check` utility tests a configured private SmartDNS Gateway **from the network where the command runs**. It is separate from the server binary and Docker image; it does not install a DNS resolver or change system, browser, router or VPN settings. It is suitable for diagnosing whether a gateway is reachable and whether the client can use the configured DNS transport, not for granting eligibility for a third-party service. The gateway must already implement the real probe API (0.3 and later).

## Build and run

Use the matching verified release package or compile outside Docker with the repository's Go toolchain:

```sh
go build -o smartdns-check ./cmd/smartdns-check
./smartdns-check -host dns.example.net -ip 203.0.113.10
```

Replace the example hostname and IP with your authorized gateway. On Windows the binary is `smartdns-check.exe`. The client packages are built for Linux, macOS (Darwin) and Windows, amd64/arm64. The cross-builds and real loopback protocol fixtures run on native Linux, Windows and macOS GitHub-hosted CI runners (0.11). Actual physical-device, system DNS configuration and mobile-network compatibility still need separate testing.

Default tests: UDP 53, TCP 53 and DNS-over-TLS port 853. The client first verifies the gateway identity using the HTTPS certificate and the public configuration API on port 443, using the explicit IP and validating the requested hostname with the system trust store. This avoids dependence on the local DNS cache during the test without disabling certificate validation. It does not use HTTP proxy environment settings or fall back to another network path.

Each test reserves its own unpredictable gateway probe, confirms it is not already marked, sends a DNS question directly using the chosen transport, checks the matching intentional NXDOMAIN response, then verifies that the exact probe reached the gateway. A synthetic answer alone cannot mark a check as successful.

## Choose a transport

```sh
./smartdns-check -host dns.example.net -ip 203.0.113.10 -transports tcp,dot
./smartdns-check -host dns.example.net -ip 203.0.113.10 -transports udp,tcp,dot -timeout 8s -json
```

For authenticated DoH, use the device's **separate DoH code**, not its activation or administrator code. DoH is explicitly opt-in: the query renews that device's lease on the client IP and can move a roaming device's grant from its previous IP. The tool does not automatically activate UDP/TCP/DoT or share credentials with an external endpoint. Read the code from a protected private local file through stdin; never pass it as a command argument or print it.

Unix shells:

```sh
./smartdns-check -host dns.example.net -ip 203.0.113.10 -transports doh -doh-code-stdin < private-doh-code.txt
```

PowerShell:

```powershell
Get-Content -Raw -LiteralPath .\private-doh-code.txt | .\smartdns-check.exe -host dns.example.net -ip 203.0.113.10 -transports doh -doh-code-stdin
```

Keep the code file private (0600 on Unix; restrict its Windows ACL to your user). Do not check it into source control. The utility refuses redirects and does not print the credential, credential URL, DNS probe tokens or raw error URLs. Use a trusted terminal; if the code is available only in a client configuration screen, retrieve it privately rather than copying it to an untrusted clipboard or shared shell.

## Interpret results

- **pass:** TLS identity/config checked and the actual unique DNS probe was observed by the gateway.
- **inactive:** the initial gateway status said this network is not activated and the requested transport refused or failed. Open the gateway's genuine HTTPS status page, activate the current network with that device's activation code, then retry. An inactive network is not necessarily a server fault. A timeout alone cannot distinguish an inactive or filtered network.
- **failed:** HTTPS identity, DNS transport, response matching or the real probe verification failed. Check the IP/hostname, ordinary network routing, certificate validity, port access, and client settings. An HTTP 404 on an explicit DoH test may mean its dedicated code is invalid or revoked. This program never weakens TLS to make a test pass.
- Exit 0: all requested transport tests passed; exit 1: a transport failed or was inactive, or HTTPS identity failed; exit 2: invalid arguments/input.

Check the transport intended for the device. A pass for DoH does not prove that the operating system uses the configured resolver, or that a third-party app can reach its service. A gateway can observe an explicit diagnostic test while the browser is configured to use another resolver. The existing website connection test remains useful for checking the browser's actual DNS path.

The automated fixture uses real UDP/TCP/DoT with a locally generated trust root, HTTPS/DoH, unique probe tokens and negative controls for unmarked/reused tokens, response mismatch, inactive network, rejected TLS certificates and blocked redirects. It does not contact a production server or require real credentials.

## Device configuration matrix (documented, not physical-device certification)

| Client | Intended setup | Verification and limitations |
| --- | --- | --- |
| Android native Private DNS | Activate the current network via the gateway's HTTPS portal. Open Network & internet → Private DNS → Private DNS provider hostname; enter only the gateway hostname, e.g. `dns.example.net`. Menus vary by Android version. | This uses DoT, not a DoH URL. A changed carrier IP or expired lease can require activation again. Use the actual browser probe; if strict Private DNS prevents portal access, briefly use Automatic DNS while reconnecting and activating, then restore the intended hostname. See [Android help](https://support.google.com/android/answer/9654714?hl=en). |
| Firefox DoH | In Privacy & Security → DNS over HTTPS settings, select a custom resolver if that option is available and use `https://dns.example.net/dns-query/PRIVATE_DOH_CODE`. | This is browser-scoped DNS; protection modes and network/enterprise settings affect fallback. Verify in that same browser and make sure the code is only stored in your private configuration. See [Mozilla help](https://support.mozilla.org/en-US/kb/firefox-dns-over-https). |
| Microsoft Edge DoH | In supported builds choose the custom secure DNS provider and enter the same placeholder-shaped HTTPS endpoint; managed browsers may use the official URI-template policy. | Browser-scoped; settings and policy applicability vary. A template without a DNS variable uses POST. Verify the browser's real probe; do not assume other apps use its resolver. See [Microsoft DoH URI template policy](https://learn.microsoft.com/en-gb/DeployEdge/microsoft-edge-browser-policies/dnsoverhttpstemplates). |
| iOS/iPadOS/macOS encrypted DNS | Apple documents managed DNS Settings payloads. For a personally managed device, check the supported configuration mechanism for the exact OS version before creating or trusting a profile. | Apple's device-management-installed DNS settings apply to managed Wi-Fi networks; personal mobile-data behavior has not been verified by this project. The tool does not generate or install profiles. See [Apple deployment guide](https://support.apple.com/en-asia/guide/deployment/dep1129ff8d2/1/web/1.0). |
| Windows/Linux/macOS command line | Use the separate diagnostic binary from the same authorized network. | Tests explicit endpoint transport independent of the OS DNS settings. Native configuration and physical device results are not established by cross-compilation alone. |

Use an individual device's separate DoH code in the placeholder only on the device; never put the actual URL into issue reports, screenshots, example profiles or public documentation.


## Optional IPv6 and alias connectivity (0.15 preview)

The default remains an IPv4-only listener. Operators may explicitly stage
the assigned global IPv6 listener and additional validated client hostnames,
using the candidate Caddy renderer and the migration checklist in
[architecture](architecture.md). Static grants remain IPv4-only; roaming
grants are exact address-scoped. The relay outbound destination checks remain
public IPv4-only. The client tool accepts the explicit IPv4 or IPv6 endpoint
and verifies the portal's reported identity, including address family.
Do not publish AAAA records or aliases before verifying listener, firewall,
certificate, authenticated DNS and unactivated negative controls. Physical
mobile, NAT64/DNS64, CGNAT, IPv6-only application behavior, and unrelated
upstream application access remain separate from loopback fixture results.

For a configured global IPv6 resolver, pass its exact address (no brackets,
CIDR prefix or port) via the same `-ip` argument. The diagnostic verifies
HTTPS identity against `addressIPv6` and sends genuine DNS probes over the
selected IPv6 endpoint. The 0.22 native test fixture uses actual IPv6
loopback HTTPS, UDP DNS, TCP DNS, DoT and DoH; runners with no IPv6 loopback
listener are explicitly skipped. A client with no IPv6 default route cannot
reach a public IPv6 resolver simply by changing DNS settings; keep IPv4 DNS
configured on IPv4-only networks.
