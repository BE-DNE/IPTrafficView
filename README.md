# IPTrafficView

WPF app (.NET 11, C#) that shows TCP/UDP traffic between local and remote endpoints on this Windows machine, grouped **per process (PID)**.

## Features

| Requirement | How it works |
|---|---|
| Per-process capture | Kernel ETW provider `NetworkTCPIP` (via `Microsoft.Diagnostics.Tracing.TraceEvent`). Every send/receive event includes PID, local/remote address and port, and size. Covers IPv4 and IPv6. |
| Other protocols | Optional raw socket (`SIO_RCVALL`) for IPv4 ICMP, IGMP, GRE, ESP and so on. Windows does not link this traffic to a process, so it appears under **Raw IP (unattributed)**. |
| Hostnames | Asynchronous, cached reverse DNS lookups. A remote endpoint appears as `hostname:443` when a PTR record exists, otherwise as `52.123.200.37:443`. |
| Tree view | Process (name + PID) → protocol (TCP / UDP / ICMP …) → endpoint (`local:port → remote:port`). Each level shows total bytes, bytes sent and received, and packets. |
| Details grid | Lists every connection under the selected tree node. Click a column header to sort it. Ctrl+C copies the rows. |
| Filters | Endpoint (IP, hostname or `:port`), protocol (All/TCP/UDP/Other), PID (exact match) or part of a process name. Right-click a tree node to filter on its PID or remote address. |
| Start / Stop / Clear | Toolbar, or F5 / F6. |
| Excel export | Ctrl+E. Writes Summary, Processes and Connections sheets (ClosedXML). The export applies the current filter. |
| Scheduling | **Schedule…**: a daily time window (an overnight window such as 22:00 → 06:00 works), with weekday selection, or a single run. Optionally clears data when the capture starts and exports to a folder when it stops. Settings are saved in `%LOCALAPPDATA%\IPTrafficView\settings.json`. |
| Packet inspector | The bottom panel lists the captured packets of whatever is selected in the tree (process, protocol or single connection). For the selected packet it shows a decoded field tree, RFC-style header diagrams, a hex dump and text translations. See below. |
| Encryption detection | Watches handshakes and reports, per connection, which encryption is in use. The result appears in the tree (🔒), the details grid, the packet list and the Excel export. |
| Multi-monitor / DPI | Per-Monitor V2 DPI awareness (`app.manifest`): WPF rescales when you move the window between monitors. On a DPI change, or when a saved position is restored, the window is clamped to the target monitor's work area. Extra user zoom: Ctrl +/-, Ctrl+mouse wheel, or the toolbar. |

## Packet inspector

Turn on **Packet contents** in the toolbar (it is on by default). A raw socket (`SIO_RCVALL`) then keeps a copy of every IPv4 packet, headers and payload included, in a ring buffer: 50,000 packets or 256 MB, after which the oldest packets are dropped. Raw packets carry no PID. They are linked to the ETW rows by conversation: protocol plus local and remote address and port.

| View | Content |
|---|---|
| Packet list | No., time, direction, source, destination, protocol, length, a Wireshark-style *Info* column, and encryption. Encrypted rows are tinted green and cleartext rows red. **Find** filters on any of these columns. **Save as .pcap…** writes the listed packets to a libpcap file (LINKTYPE_RAW) that you can open in Wireshark. |
| Decoded fields | IPv4/IPv6 (DSCP/ECN, flags, TTL …), TCP (every flag, options such as MSS, window scale, SACK and timestamps), UDP, ICMP, then the application layer: TLS/DTLS records and ClientHello/ServerHello (cipher suites, SNI, ALPN, supported versions, key share groups including post-quantum hybrids), QUIC, DNS, HTTP, SSH, SMB2/3, NTP. VPN protocols are decoded too: IPsec ESP/AH, IKEv1/IKEv2 SA proposals, WireGuard, OpenVPN, L2TP, GRE/PPTP. Select a field to highlight its bytes. |
| Hex / ASCII | Classic hex dump: offset, bytes and characters. Bytes can be shown as **Hex, Binary, Octal or Decimal**. Characters can be shown as **ASCII, EBCDIC (IBM 037) or Latin-1**. |
| Header diagram | Each header is drawn as an RFC 791/793-style 32-bit bit diagram with the actual values filled in. Click a box to select the field. **Copy as ASCII art** copies the classic text diagram. |
| Text / translations | Shows the payload as UTF-8 or Latin-1 text, or as Base64. Shows the whole packet as an `xxd` hex dump, a hex stream or a C array. Also has the RFC ASCII diagrams and the decoded field tree as plain text. |

### Encryption detection

| Traffic | What is shown |
|---|---|
| TLS 1.0–1.3 (HTTPS, LDAPS, RDP, SSTP VPN …) | The cipher suite chosen in the ServerHello and its bulk cipher, e.g. `TLS_AES_256_GCM_SHA384 (AES-256-GCM)`. Also the TLS version, key-exchange group, SNI and ALPN. ClientHellos that span several TCP segments (large post-quantum key shares) are reassembled. |
| QUIC / HTTP/3 | Initial packets are **decrypted**: their keys derive from the connection ID (RFC 9001). This reveals the ClientHello and the ServerHello, so you see the negotiated cipher. Later packets stay encrypted. |
| IPsec (IKEv1/IKEv2, ESP, NAT-T) | The SA chosen by the responder, e.g. `AES-GCM-16 256-bit, PRF HMAC-SHA2-256, ECP-256`. The tunnel's ESP packets are labelled with it. The ESP child SA itself is negotiated inside the encrypted IKE_AUTH exchange, so it cannot be seen directly. |
| WireGuard | `ChaCha20-Poly1305`, Curve25519 and BLAKE2s (fixed by the protocol). |
| OpenVPN | The TLS control-channel cipher. Data-channel packets are marked as encrypted with the negotiated data cipher (AES-256-GCM by default). |
| SSH | The algorithms both sides agree on, worked out from the client and server KEXINIT messages: cipher, MAC, key exchange and host key. |
| SMB 3.x | The cipher from the 3.1.1 NEGOTIATE (AES-128/256-CCM/GCM). Encrypted messages are recognised by their transform header. |
| PPTP | MPPE (RC4), flagged as broken. |
| Cleartext | DNS, HTTP, plain GRE, L2TP without IPsec, and readable text on FTP, Telnet, SMTP, POP3, IMAP or LDAP are flagged **⚠ Not encrypted**. |

Encryption is only found when the handshake is captured. Start the capture before the connection or VPN tunnel is opened. For other packets the inspector shows the payload's byte entropy: about 8 bits per byte means encrypted or compressed data.

Limitations: the inspector captures IPv4 only (ETW still counts IPv6) and no loopback traffic. Contents encrypted with session keys (TLS application data, ESP, WireGuard data) cannot be decrypted.

## Requirements

* Windows 10/11 or Windows Server 2016+
* **Administrator rights.** The manifest requests elevation, because kernel ETW and raw sockets need it. To debug from Visual Studio, start Visual Studio as administrator.

## Build

```
dotnet build IPTrafficView.slnx -c Release
```
Or open `IPTrafficView.slnx` in Visual Studio.

## Unattended use on a server (Windows Task Scheduler)

The in-app schedule works only while the app is running in a logged-on session. On a server without anyone logged on, create a Task Scheduler task with **Run with highest privileges**:

```
IPTrafficView.exe --start --duration 480 --export D:\Captures --exit
```

| Option | Meaning |
|---|---|
| `--start` | Start capturing immediately |
| `--duration <min>` | Stop after N minutes |
| `--export <folder>` | Export an .xlsx file to this folder when the capture stops |
| `--exit` | Close the app after the export (requires `--start` and `--duration`) |
| `--minimized` | Start minimized |

## Notes

* "Packets" are ETW send/receive events. TCP segment offload and coalescing mean one event can cover several wire packets. Byte counts are the payload sizes that ETW reports.
* Traffic from kernel components (SMB, http.sys, etc.) appears under **System (PID 4)**.
* Errors are logged to `%LOCALAPPDATA%\IPTrafficView\error.log`.
