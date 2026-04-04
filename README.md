<p align="center">
  <img src="resources/icons/banner.svg" alt="StrikeWire" width="420">
</p>

<p align="center">
  <strong>See what's really happening on your network.</strong><br>
  Capture, intercept, and analyze traffic at the kernel level — all from a single tool.
</p>

<p align="center">
  Windows 10+ (64-bit) &middot; Requires administrator
</p>

---

StrikeWire is a Windows-native network analysis tool that captures live traffic using WinDivert, parses it across 15+ protocols, and supports everything from passive sniffing to active TLS interception with on-the-fly certificate generation.

### Capture & Inspect

Kernel-level packet capture with full protocol dissection — IPv4/v6, TCP, UDP, ICMP, DNS, HTTP/1.1 and HTTP/2, TLS, DHCP, FTP, SMTP, SSH, SMB2, and WebSocket. Stream reassembly, conversation tracking, hex viewer, protocol tree, and a packet timeline provide complete visibility into what's moving across the wire.

### Intercept & Modify

Intercept mode pauses traffic so each packet can be forwarded, dropped, or edited before reaching its destination. The rules engine automates this — match on any protocol field and apply actions automatically.

### TLS Man-in-the-Middle

A built-in proxy decrypts HTTPS and other TLS traffic by generating certificates on the fly. Encrypted payloads become readable plaintext without leaving the app.

### Filter & Export

Flexible capture and display filters with full boolean logic. PCAP export, session save/load, stream and stats dumps. Five built-in themes including light and dark variants.

## Building

Requires Visual Studio 2022, Qt 6, CMake 3.24+, and OpenSSL.

```
build.bat app          # debug build
build.bat release app  # release build
build.bat test         # build and run tests
build.bat installer    # build installer (requires Inno Setup 6)
```

## License

BSD 3-Clause. See [LICENSE](LICENSE).
