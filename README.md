<div align="center">

<img src="assets/rea_logo.png" alt="REA Mobile logo" width="128" />

# REA Mobile — Reverse Engineer Anything (Android)

**An offline-first Android companion and mobile port of [morluto/rea](https://github.com/morluto/rea) (v7.1.0).**

Inspect APKs, installed apps, native binaries, JavaScript/Electron bundles, HAR captures, WebAssembly, EVM smart contracts, SQLite databases, AI models, firmware, and game ROMs right from your phone — plus connect a Remote REA MCP Bridge for PC-only decompilers.

[![Download APK](https://img.shields.io/badge/Download-APK%20Release-4493F8?style=for-the-badge&logo=android)](../../releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-F4C430?style=for-the-badge)](LICENSE)

</div>

---

## Download APK

Go to [**Releases → Latest**](../../releases/latest) and download **`rea-mobile-v1.0.0.apk`**, then tap the file on your Android device (Android 7.0+ / API 24–36) to install.

Verify integrity with the attached `.sha256` checksum on the release page.

---

## What Works On-Device (100% Offline, No Root Required)

| Category | Features & Parsers |
| --- | --- |
| **Android APKs & Installed Apps** | Browse installed device apps (with icons, search, sort, user/system filter), one-tap APK inspection, **binary `AndroidManifest.xml` (AXML) decoder**, **APK Signing Block v2/v3 + v1 JAR certificate & SHA-256 fingerprint parser**, permissions & exported component audit, debuggable/backup/cleartext flags, **Flutter / React Native / Unity / Xamarin / Cordova stack detection**, native `.so` ABI inventory, **DEX bytecode analyzer**, ZIP member browser & **Extract to Inspect / Save to Downloads/REA** |
| **Native Binaries** | **ELF32 / ELF64** (headers, OS/ABI, arch, entry point, program/section headers, per-section entropy, hardening **NX / PIE / RELRO / Stack Canary / RWX**, GNU Build ID, Go buildinfo, Rust markers, Dart AOT snapshot, DWARF), **PE / DLL / EXE** (DOS/COFF/Optional, PE32/PE32+, ASLR/DEP/CFG/SEH, data directories, `.NET` CLR detection, Authenticode presence), **Mach-O & Universal Fat** (CPU slices, load commands, linked dylibs, PIE, code signature) |
| **Web, JS & Network** | **JavaScript / TypeScript / Electron** bundle analyzer (fetch/axios/ws endpoints, routes, Electron IPC channels, imports, `eval()` checks, minified detection), **Source Maps**, **HAR network capture viewer** (host & status stats, interactive request/headers/POST/response inspector), JSON & **Apple IPS** crash reports |
| **VM & Smart Contracts** | **WebAssembly (`.wasm`)** binary section/import/export/custom parser, **EVM bytecode** opcode disassembler & `PUSH4` 4-byte function selector table (ERC-20/ERC-721/Ownable), **JVM `.class`** bytecode header, constant pool & JDK version |
| **Data, AI & GPU** | **SQLite 3** binary header & `CREATE TABLE/INDEX` DDL recovery, **GGUF** AI model metadata KV reader, **Safetensors** header/dtype/shape/parameter inspector, **DDS / GLB / KTX / KTX2** GPU asset headers |
| **Archives, Firmware & ROMs** | **ZIP / APK / AAB / JAR / WAR / EAR / WHL / VSIX / NUPKG / HAP**, **TAR / TAR.GZ**, **Unix `ar` / Debian `.deb`**, **Unity IL2CPP `global-metadata.dat`**, **Godot PCK**, **Flash SWF**, **Android Boot Image / DTBO**, **U-Boot uImage**, **FIT/Devicetree (FDT)**, **UF2**, **Intel HEX**, **Game Boy / GBA / NDS / N64 / PSX / Sega Mega Drive / Switch NSO/NRO**, **Python `.pyc`**, **Lua chunks**, **Erlang BEAM** |
| **Workbench Tools** | **Hashes** (MD5, SHA-1, SHA-256, SHA-512), **Shannon Entropy Chart** (96-chunk packing heatmap), **Strings Extractor** (ASCII + UTF-16LE with offset, category filters & jump-to-hex), **Interactive Virtualized Hex/ASCII Viewer** (8B/16B toggle, Jump-to-Offset, Hex/ASCII search), **Built-in IOC / Secret Scanner** + **Custom YARA-style Regex/Hex Pattern Scanner** |
| **Evidence Vault & Diff** | Persistent on-device **Evidence Vault** (search, notes, tags, JSON & Markdown export via Android Share Sheet), **Binary Diff / Compare Tool** (byte similarity %, 64-chunk diff heatmap, size/entropy delta, added/removed strings, archive & APK permission delta) |
| **Sample Lab & Self-Inspect** | 10 built-in real binary samples (APK, ELF64, PE64, DEX, WASM, EVM, JS/Electron, HAR, SQLite, GGUF) + one-tap **Inspect This App** |
| **OS Integration** | Open APKs, binaries, archives, and scripts straight from any file manager or Share menu via Android `ACTION_VIEW` / `ACTION_SEND` |

## Remote REA Bridge, AI Agent & Full 193-Tool Catalog

Desktop-only engines (Ghidra, IDA, Hopper, Kuna, JADX, Apktool, Frida, GDB, Rizin, TShark, ADB, Chromium capture) cannot run natively inside an unrooted Android APK without a host toolchain. **REA Mobile** bridges that gap cleanly:

- **Remote REA MCP Bridge**: Point to any PC or server running an HTTP/JSON-RPC MCP bridge for REA (with optional Bearer token) to list remote tools and invoke deep desktop analyses right from your phone.
- **Optional AI Investigation Assistant**: Supply your own **OpenAI**, **Google Gemini**, **Anthropic Claude**, or compatible API key (stored locally on-device only) to ask questions grounded in your active Evidence JSON.
- **Complete 193-Tool REA 7.1.0 Catalog**: Searchable offline directory showing every tool's tier (`MOBILE`, `HYBRID`, `BRIDGE`), family, description, and one-tap copy of the exact `npx -y rea-agents@latest ...` CLI command.

---

## Building From Source

```bash
flutter pub get
flutter analyze
flutter test
flutter build apk --release
```

Output APK: `build/app/outputs/flutter-apk/app-release.apk`

For custom release signing, place `android/key.properties` with `storeFile`, `storePassword`, `keyAlias`, and `keyPassword` (never commit your keystore).

---

## Attribution & License

- **Upstream project**: [morluto/rea](https://github.com/morluto/rea) (v7.1.0) — Reverse Engineer Anything
- **License**: [MIT License](LICENSE)
- **Responsible Use**: See [DISCLAIMER.md](DISCLAIMER.md). Use REA Mobile only on software and artifacts you own or are authorized to inspect.
