import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:archive/archive.dart';
import '../models/analysis_models.dart';
import 'storage_service.dart';

class SampleArtifactDef {
  final String id;
  final String fileName;
  final String title;
  final String subtitle;
  final String category;

  const SampleArtifactDef({
    required this.id,
    required this.fileName,
    required this.title,
    required this.subtitle,
    required this.category,
  });
}

class SampleLab {
  static const List<SampleArtifactDef> samples = [
    SampleArtifactDef(
      id: 'apk',
      fileName: 'sample-flutter-demo.apk',
      title: 'Demo Android APK (Flutter)',
      subtitle: 'Manifest, DEX, libapp.so, META-INF signing, URLs',
      category: 'Android',
    ),
    SampleArtifactDef(
      id: 'elf',
      fileName: 'sample-arm64-daemon.elf',
      title: 'ARM64 Linux ELF64 Binary',
      subtitle: 'PT_GNU_STACK, RELRO, .text/.rodata, Build ID, Go info',
      category: 'Native',
    ),
    SampleArtifactDef(
      id: 'pe',
      fileName: 'sample-windows-app.exe',
      title: 'Windows PE64 Executable',
      subtitle: 'ASLR/DEP/CFG mitigations, .text/.rdata/.rsrc, .NET CLR',
      category: 'Native',
    ),
    SampleArtifactDef(
      id: 'dex',
      fileName: 'classes.dex',
      title: 'Dalvik Bytecode (DEX v035)',
      subtitle: 'Classes, strings, sensitive API flags',
      category: 'Android',
    ),
    SampleArtifactDef(
      id: 'wasm',
      fileName: 'sample-math.wasm',
      title: 'WebAssembly Module (.wasm)',
      subtitle: 'Imports, exports, memory & custom sections',
      category: 'VM / Web',
    ),
    SampleArtifactDef(
      id: 'evm',
      fileName: 'sample-erc20.evm',
      title: 'EVM Smart Contract Bytecode',
      subtitle: 'PUSH4 selectors (transfer, balanceOf, approve) + opcodes',
      category: 'VM / Web',
    ),
    SampleArtifactDef(
      id: 'js',
      fileName: 'sample-electron-preload.js',
      title: 'Electron / JS App Bundle',
      subtitle: 'IPC channels, fetch routes, imports, IOC scanner',
      category: 'VM / Web',
    ),
    SampleArtifactDef(
      id: 'har',
      fileName: 'sample-api-session.har',
      title: 'HTTP Archive Capture (.har)',
      subtitle: 'REST API requests, hosts, timings, headers, JSON bodies',
      category: 'Web / Network',
    ),
    SampleArtifactDef(
      id: 'sqlite',
      fileName: 'sample-app-data.sqlite',
      title: 'SQLite 3 Database',
      subtitle: 'DB header, WAL mode, recovered CREATE TABLE DDL',
      category: 'Data',
    ),
    SampleArtifactDef(
      id: 'gguf',
      fileName: 'sample-tiny-llama.gguf',
      title: 'GGUF AI Model Header',
      subtitle: 'GGUF v3 metadata KV pairs, tensor count, architecture',
      category: 'AI / GPU',
    ),
  ];

  static Future<ArtifactTarget> materialize(String sampleId) async {
    final def = samples.firstWhere((s) => s.id == sampleId, orElse: () => samples.first);
    final bytes = buildSampleBytes(sampleId);
    final dir = await StorageService.getCacheExportDir();
    final file = File('$dir/${def.fileName}');
    await file.writeAsBytes(bytes, flush: true);
    return ArtifactTarget(
      path: file.path,
      name: def.fileName,
      size: bytes.length,
      sourceLabel: 'Sample Lab',
    );
  }

  static Uint8List buildSampleBytes(String id) {
    switch (id) {
      case 'elf':
        return _buildSampleElf64();
      case 'pe':
        return _buildSamplePe64();
      case 'dex':
        return _buildSampleDex();
      case 'wasm':
        return _buildSampleWasm();
      case 'evm':
        return _buildSampleEvm();
      case 'js':
        return Uint8List.fromList(utf8.encode(_sampleJs));
      case 'har':
        return Uint8List.fromList(utf8.encode(_sampleHar));
      case 'sqlite':
        return _buildSampleSqlite();
      case 'gguf':
        return _buildSampleGguf();
      case 'apk':
      default:
        return _buildSampleApk();
    }
  }

  static Uint8List _buildSampleElf64() {
    final buf = Uint8List(512);
    final bd = ByteData.sublistView(buf);
    // ELF64 magic + LE + SysV + ET_DYN (PIE) + AArch64
    buf.setAll(0, [0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0]);
    bd.setUint16(16, 3, Endian.little); // ET_DYN
    bd.setUint16(18, 0xB7, Endian.little); // ARM64
    bd.setUint32(20, 1, Endian.little);
    bd.setUint64(24, 0x1040, Endian.little); // e_entry
    bd.setUint64(32, 64, Endian.little); // e_phoff
    bd.setUint16(52, 64, Endian.little); // ehsize
    bd.setUint16(54, 56, Endian.little); // phentsize
    bd.setUint16(56, 3, Endian.little); // phnum

    // PH 0: PT_LOAD (RX)
    bd.setUint32(64, 1, Endian.little);
    bd.setUint32(68, 5, Endian.little);
    bd.setUint64(72, 0, Endian.little);
    bd.setUint64(80, 0x1000, Endian.little);
    bd.setUint64(96, 512, Endian.little);
    bd.setUint64(104, 512, Endian.little);

    // PH 1: PT_GNU_STACK (RW -> NX enabled)
    bd.setUint32(120, 0x6474E551, Endian.little);
    bd.setUint32(124, 6, Endian.little);

    // PH 2: PT_GNU_RELRO
    bd.setUint32(176, 0x6474E552, Endian.little);
    bd.setUint32(180, 4, Endian.little);

    final strings = latin1.encode(
      '__stack_chk_fail\x00BIND_NOW\x00libc.so.6\x00libssl.so.3\x00'
      'https://api.example.invalid/v1/telemetry\x00'
      'http://staging.example.invalid/health\x00'
      '\xff Go buildinf:go1.23.4\x00REA Sample ARM64 Binary\x00',
    );
    buf.setRange(260, 260 + strings.length, strings);
    return buf;
  }

  static Uint8List _buildSamplePe64() {
    final buf = Uint8List(512);
    final bd = ByteData.sublistView(buf);
    buf[0] = 0x4D; // M
    buf[1] = 0x5A; // Z
    bd.setUint32(0x3C, 0x80, Endian.little); // PE header at 0x80
    buf.setAll(0x80, [0x50, 0x45, 0x00, 0x00]); // PE\0\0
    bd.setUint16(0x84, 0x8664, Endian.little); // x86_64
    bd.setUint16(0x86, 2, Endian.little); // 2 sections
    bd.setUint32(0x88, 1735200000, Endian.little); // timestamp
    bd.setUint16(0x94, 240, Endian.little); // optSize
    bd.setUint16(0x96, 0x0022, Endian.little); // characteristics

    const opt = 0x98;
    bd.setUint16(opt, 0x20B, Endian.little); // PE32+
    bd.setUint32(opt + 16, 0x1000, Endian.little); // Entry RVA
    bd.setUint64(opt + 24, 0x140000000, Endian.little); // ImageBase
    bd.setUint16(opt + 68, 3, Endian.little); // CUI console
    bd.setUint16(opt + 70, 0x4140, Endian.little); // ASLR + DEP + CFG
    // CLR (.NET) data dir at opt + 112 + 14*8 = opt + 224
    bd.setUint32(opt + 224, 0x2008, Endian.little);
    bd.setUint32(opt + 228, 72, Endian.little);

    // Section 0: .text
    const s0 = opt + 240;
    buf.setAll(s0, utf8.encode('.text\x00\x00\x00'));
    bd.setUint32(s0 + 8, 0x400, Endian.little);
    bd.setUint32(s0 + 12, 0x1000, Endian.little);
    bd.setUint32(s0 + 16, 128, Endian.little);
    bd.setUint32(s0 + 20, 0x180, Endian.little);
    bd.setUint32(s0 + 36, 0x60000020, Endian.little); // RX
    return buf;
  }

  static Uint8List _buildSampleDex() {
    final strings = [
      'Lcom/demo/rea/MainActivity;',
      'Lcom/demo/rea/CryptoHelper;',
      'Ljavax/crypto/Cipher;',
      'Ldalvik/system/DexClassLoader;',
      'Ljava/lang/Runtime;',
      'https://api.example.invalid/sync',
      'AES/ECB/PKCS5Padding',
    ];
    final buf = Uint8List(512);
    final bd = ByteData.sublistView(buf);
    buf.setAll(0, utf8.encode('dex\n035\x00'));
    bd.setUint32(8, 0x12345678, Endian.little); // checksum
    bd.setUint32(32, buf.length, Endian.little); // fileSize
    bd.setUint32(36, 112, Endian.little); // headerSize
    bd.setUint32(40, 0x12345678, Endian.little); // endianTag
    bd.setUint32(56, strings.length, Endian.little); // string_ids_size
    bd.setUint32(60, 112, Endian.little); // string_ids_off
    bd.setUint32(64, 2, Endian.little); // type_ids_size
    bd.setUint32(68, 160, Endian.little); // type_ids_off
    bd.setUint32(88, 14, Endian.little); // method_ids_size
    bd.setUint32(96, 2, Endian.little); // class_defs_size
    bd.setUint32(100, 176, Endian.little); // class_defs_off

    // Type IDs -> string indices 0 and 1
    bd.setUint32(160, 0, Endian.little);
    bd.setUint32(164, 1, Endian.little);

    // Class defs -> type indices 0 and 1
    bd.setUint32(176, 0, Endian.little);
    bd.setUint32(208, 1, Endian.little);

    // Write strings
    var dataPos = 256;
    for (var i = 0; i < strings.length; i++) {
      bd.setUint32(112 + i * 4, dataPos, Endian.little);
      final encoded = utf8.encode(strings[i]);
      buf[dataPos++] = encoded.length;
      buf.setRange(dataPos, dataPos + encoded.length, encoded);
      dataPos += encoded.length;
      buf[dataPos++] = 0;
    }
    return buf;
  }

  static Uint8List _buildSampleWasm() {
    // Valid minimal WASM v1 with Type, Import, Function, Memory, Export, Code, Custom sections
    return Uint8List.fromList([
      0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, // magic + v1
      // Type section (id=1)
      0x01, 0x07, 0x01, 0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F,
      // Function section (id=3): 1 func of type 0
      0x03, 0x02, 0x01, 0x00,
      // Memory section (id=5): 1 memory min 1 page
      0x05, 0x03, 0x01, 0x00, 0x01,
      // Export section (id=7): "add" (func 0), "memory" (mem 0)
      0x07, 0x10, 0x02,
      0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
      0x06, 0x6D, 0x65, 0x6D, 0x6F, 0x72, 0x79, 0x02, 0x00,
      // Code section (id=10): local.get 0, local.get 1, i32.add, end
      0x0A, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B,
      // Custom section (id=0): "name"
      0x00, 0x09, 0x04, 0x6E, 0x61, 0x6D, 0x65, 0x00, 0x01, 0x02, 0x03,
    ]);
  }

  static Uint8List _buildSampleEvm() {
    // Dispatcher checking ERC-20 selectors: transfer, approve, balanceOf, totalSupply + CALL + REVERT
    return Uint8List.fromList([
      0x60, 0x80, 0x60, 0x40, 0x52, // free memory pointer
      0x36, 0x15, 0x60, 0x35, 0x57, // CALLDATASIZE ISZERO ...
      0x60, 0x00, 0x35, 0x60, 0xE0, 0x1C, // selector extraction
      0x80, 0x63, 0xA9, 0x05, 0x9C, 0xBB, 0x14, 0x57, // transfer(address,uint256)
      0x80, 0x63, 0x70, 0xA0, 0x82, 0x31, 0x14, 0x57, // balanceOf(address)
      0x80, 0x63, 0x09, 0x5E, 0xA7, 0xB3, 0x14, 0x57, // approve(address,uint256)
      0x80, 0x63, 0x18, 0x16, 0x0D, 0xDD, 0x14, 0x57, // totalSupply()
      0x5B, 0x60, 0x00, 0x80, 0xFD, // JUMPDEST REVERT
      0x5B, 0xF4, 0x00, // DELEGATECALL STOP
    ]);
  }

  static Uint8List _buildSampleSqlite() {
    final buf = Uint8List(4096);
    final bd = ByteData.sublistView(buf);
    buf.setAll(0, utf8.encode('SQLite format 3\x00'));
    bd.setUint16(16, 4096, Endian.big); // page size
    buf[18] = 2; // WAL write
    buf[19] = 2; // WAL read
    bd.setUint32(28, 1, Endian.big); // page count
    bd.setUint32(56, 1, Endian.big); // UTF-8
    bd.setUint32(60, 4, Endian.big); // user_version
    bd.setUint32(96, 3046000, Endian.big); // SQLite 3.46.0

    final ddl = utf8.encode(
      'CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, role TEXT);\x00'
      'CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id INTEGER, expires_at INTEGER);\x00'
      'CREATE INDEX idx_sessions_user ON sessions (user_id);\x00',
    );
    buf.setRange(256, 256 + ddl.length, ddl);
    return buf;
  }

  static Uint8List _buildSampleGguf() {
    final b = BytesBuilder();
    void u32(int v) {
      final d = ByteData(4)..setUint32(0, v, Endian.little);
      b.add(d.buffer.asUint8List());
    }
    void u64(int v) {
      final d = ByteData(8)..setUint64(0, v, Endian.little);
      b.add(d.buffer.asUint8List());
    }
    void str(String s) {
      final bytes = utf8.encode(s);
      u64(bytes.length);
      b.add(bytes);
    }

    b.add(utf8.encode('GGUF'));
    u32(3); // version 3
    u64(291); // tensor count
    u64(4); // kv count

    str('general.architecture');
    u32(8); // string
    str('llama');

    str('general.name');
    u32(8);
    str('REA-Sample-TinyLlama-1B');

    str('llama.context_length');
    u32(4); // uint32
    u32(4096);

    str('general.file_type');
    u32(4);
    u32(15); // Q4_K_M

    return b.toBytes();
  }

  static Uint8List _buildSampleApk() {
    final archive = Archive();
    final manifestXml = '''<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.demo.rea.sample" android:versionName="2.4.0" android:versionCode="240" android:minSdkVersion="24" android:targetSdkVersion="35">
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.CAMERA" />
  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
  <application android:label="REA Demo App" android:allowBackup="true" android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true" />
  </application>
</manifest>''';
    archive.addFile(ArchiveFile('AndroidManifest.xml', manifestXml.length, utf8.encode(manifestXml)));

    final dex = _buildSampleDex();
    archive.addFile(ArchiveFile('classes.dex', dex.length, dex));

    final elf = _buildSampleElf64();
    archive.addFile(ArchiveFile('lib/arm64-v8a/libapp.so', elf.length, elf));
    archive.addFile(ArchiveFile('lib/arm64-v8a/libflutter.so', elf.length, elf));

    final mf = utf8.encode('Manifest-Version: 1.0\r\nCreated-By: REA Mobile Sample Lab\r\n');
    archive.addFile(ArchiveFile('META-INF/MANIFEST.MF', mf.length, mf));
    archive.addFile(ArchiveFile('assets/flutter_assets/app.json', 48, utf8.encode('{"endpoint":"https://api.example.invalid/v2"}')));

    return Uint8List.fromList(ZipEncoder().encode(archive));
  }

  static const String _sampleJs = '''
import { contextBridge, ipcRenderer } from "electron";

const BASE_API = "https://api.example.invalid/v2";
const WS_URL = "wss://stream.example.invalid/events";

contextBridge.exposeInMainWorld("reaBridge", {
  copyText: (text) => ipcRenderer.invoke("app:clipboard:write", text),
  openTarget: (path) => ipcRenderer.send("rea:target:open", path),
  onStatus: (cb) => ipcRenderer.on("rea:status", cb),
});

export async function fetchProfile(userId) {
  return fetch("https://api.example.invalid/v2/users/" + userId);
}

export const routes = [
  { path: "/dashboard" },
  { path: "/inspect/binary" },
  { path: "/settings/bridge" },
];
''';

  static const String _sampleHar = '''
{
  "log": {
    "version": "1.2",
    "creator": { "name": "REA Sample Lab", "version": "1.0.0" },
    "entries": [
      {
        "time": 142.5,
        "request": {
          "method": "POST",
          "url": "https://api.example.invalid/v2/auth/session",
          "headers": [{ "name": "Content-Type", "value": "application/json" }],
          "postData": { "text": "{\\"device\\":\\"android\\"}" }
        },
        "response": {
          "status": 200,
          "headers": [{ "name": "Content-Type", "value": "application/json" }],
          "content": { "size": 248, "mimeType": "application/json", "text": "{\\"ok\\":true,\\"tier\\":\\"mobile\\"}" }
        }
      },
      {
        "time": 68.1,
        "request": {
          "method": "GET",
          "url": "https://api.example.invalid/v2/catalog?limit=50",
          "headers": [{ "name": "Accept", "value": "application/json" }]
        },
        "response": {
          "status": 200,
          "headers": [{ "name": "Content-Type", "value": "application/json" }],
          "content": { "size": 4820, "mimeType": "application/json", "text": "{\\"tools\\":193}" }
        }
      },
      {
        "time": 211.0,
        "request": {
          "method": "GET",
          "url": "https://cdn.example.invalid/assets/rea-logo.png",
          "headers": []
        },
        "response": {
          "status": 404,
          "headers": [],
          "content": { "size": 120, "mimeType": "text/plain", "text": "Not Found" }
        }
      }
    ]
  }
}
''';
}
