import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';
import 'package:archive/archive.dart';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';

class DataFirmwareAnalyzers {
  static List<StructureSection> analyzeSqlite(Uint8List bytes) {
    if (bytes.length < 100) return const [];
    final r = ByteReader(bytes);
    var pageSize = r.u16be(16);
    if (pageSize == 1) pageSize = 65536;
    final writeVer = r.u8(18);
    final readVer = r.u8(19);
    final pageCount = r.u32be(28);
    final freelistPages = r.u32be(36);
    final schemaCookie = r.u32be(40);
    final textEnc = r.u32be(56);
    final userVer = r.u32be(60);
    final appId = r.u32be(68);
    final sqliteVerNum = r.u32be(96);

    final encName = switch (textEnc) {
      1 => 'UTF-8',
      2 => 'UTF-16le',
      3 => 'UTF-16be',
      _ => 'Code $textEnc',
    };

    // Safely extract CREATE TABLE / CREATE INDEX DDL strings directly from DB pages
    final text = latin1.decode(
      bytes.length > 2 * 1024 * 1024 ? Uint8List.sublistView(bytes, 0, 2 * 1024 * 1024) : bytes,
    );
    final ddlRegex = RegExp(
      r'CREATE\s+(?:VIRTUAL\s+)?(?:TABLE|INDEX|VIEW|TRIGGER)\s+(?:IF\s+NOT\s+EXISTS\s+)?[A-Za-z0-9_"`.\[\]]+[^;\x00]{0,400}',
      caseSensitive: false,
    );
    final schemas = ddlRegex
        .allMatches(text)
        .map((m) => m.group(0)!.replaceAll(RegExp(r'[\x00-\x08\x0B-\x1F\x7F-\xFF]+'), ' ').trim())
        .where((s) => s.length > 12)
        .toSet()
        .toList();

    final tables = <String>[];
    final nameRe = RegExp(r'CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`\[]?([A-Za-z0-9_]+)', caseSensitive: false);
    for (final s in schemas) {
      final nm = nameRe.firstMatch(s);
      if (nm != null) tables.add(nm.group(1)!);
    }

    return [
      StructureSection(
        title: 'SQLite 3 Database Header',
        iconName: 'storage',
        entries: [
          KeyValueEntry(key: 'Page Size', value: '$pageSize bytes'),
          KeyValueEntry(key: 'Page Count / Freelist', value: '$pageCount / $freelistPages'),
          KeyValueEntry(key: 'Journal Mode', value: writeVer == 2 ? 'WAL' : 'Rollback (Legacy)'),
          KeyValueEntry(key: 'Read/Write Format', value: '$readVer / $writeVer'),
          KeyValueEntry(key: 'Text Encoding', value: encName),
          KeyValueEntry(key: 'User Version / App ID', value: '$userVer / ${FormatUtils.toHex(appId)}'),
          KeyValueEntry(key: 'Schema Cookie', value: '$schemaCookie'),
          KeyValueEntry(key: 'SQLite Version Num', value: '$sqliteVerNum'),
        ],
      ),
      if (tables.isNotEmpty)
        StructureSection(
          title: 'Detected Tables (${tables.length})',
          iconName: 'table',
          chips: tables.toSet().toList()..sort(),
        ),
      if (schemas.isNotEmpty)
        StructureSection(
          title: 'Recovered Schema DDL (${schemas.length})',
          iconName: 'code',
          codeBlock: schemas.take(50).join(';\n\n'),
          codeLanguage: 'sql',
        ),
    ];
  }

  static List<StructureSection> analyzeGguf(Uint8List bytes) {
    if (bytes.length < 24) return const [];
    final r = ByteReader(bytes);
    final version = r.u32le(4);
    final tensorCount = r.u64le(8);
    final kvCount = r.u64le(16);
    r.offset = 24;

    final kvRows = <KeyValueEntry>[];
    String readGgufStr() {
      final len = r.u64le();
      if (len < 0 || len > 4096 || r.offset + len > bytes.length) {
        r.offset = bytes.length;
        return '';
      }
      final s = r.utf8Safe(r.offset, len);
      r.offset += len;
      return s;
    }

    String readVal(int type) {
      switch (type) {
        case 0: return r.u8().toString();
        case 1: return r.u8().toSigned(8).toString();
        case 2: return r.u16le().toString();
        case 3: return r.u16le().toSigned(16).toString();
        case 4: return r.u32le().toString();
        case 5: return r.i32le().toString();
        case 6:
          final v = ByteData.sublistView(bytes, r.offset, math.min(bytes.length, r.offset + 4)).getFloat32(0, Endian.little);
          r.offset += 4;
          return v.toStringAsFixed(4);
        case 7: return r.u8() != 0 ? 'true' : 'false';
        case 8: return readGgufStr();
        case 9:
          final elemType = r.u32le();
          final len = r.u64le();
          r.offset = bytes.length; // Stop walking huge tokenizer arrays safely
          return 'Array(type=$elemType, count=$len)';
        case 10: return r.u64le().toString();
        case 11: return r.u64le().toString();
        case 12:
          final v = ByteData.sublistView(bytes, r.offset, math.min(bytes.length, r.offset + 8)).getFloat64(0, Endian.little);
          r.offset += 8;
          return v.toStringAsFixed(6);
        default:
          r.offset = bytes.length;
          return 'type=$type';
      }
    }

    for (var i = 0; i < math.min(kvCount, 40) && r.offset < bytes.length; i++) {
      final k = readGgufStr();
      if (k.isEmpty || r.offset + 4 > bytes.length) break;
      final t = r.u32le();
      final v = readVal(t);
      kvRows.add(KeyValueEntry(key: k, value: v));
    }

    return [
      StructureSection(
        title: 'GGUF AI Model Header',
        iconName: 'memory',
        entries: [
          KeyValueEntry(key: 'GGUF Version', value: '$version', badge: 'v$version'),
          KeyValueEntry(key: 'Tensor Count', value: '$tensorCount'),
          KeyValueEntry(key: 'Metadata KV Count', value: '$kvCount'),
        ],
      ),
      if (kvRows.isNotEmpty)
        StructureSection(
          title: 'Model Metadata (${kvRows.length} read)',
          iconName: 'layers',
          entries: kvRows,
        ),
    ];
  }

  static List<StructureSection> analyzeSafetensors(Uint8List bytes) {
    if (bytes.length < 16) return const [];
    final r = ByteReader(bytes);
    final headerLen = r.u64le(0);
    if (headerLen <= 2 || 8 + headerLen > bytes.length) return const [];
    final jsonStr = utf8.decode(Uint8List.sublistView(bytes, 8, 8 + headerLen), allowMalformed: true);
    try {
      final map = jsonDecode(jsonStr) as Map;
      final rows = <Map<String, String>>[];
      var totalParams = 0;
      for (final e in map.entries) {
        if (e.key == '__metadata__') continue;
        final info = e.value as Map?;
        if (info == null) continue;
        final shape = (info['shape'] as List?)?.map((x) => (x as num).toInt()).toList() ?? const [];
        var p = shape.isEmpty ? 0 : 1;
        for (final d in shape) {
          p *= d;
        }
        totalParams += p;
        if (rows.length < 80) {
          rows.add({
            'Tensor': e.key.toString(),
            'DType': info['dtype']?.toString() ?? '?',
            'Shape': '[${shape.join(', ')}]',
          });
        }
      }
      return [
        StructureSection(
          title: 'Safetensors AI Model',
          iconName: 'memory',
          entries: [
            KeyValueEntry(key: 'Header Size', value: FormatUtils.formatBytes(headerLen)),
            KeyValueEntry(key: 'Tensors', value: '${map.keys.where((k) => k != '__metadata__').length}'),
            KeyValueEntry(key: 'Total Parameters', value: _fmtParams(totalParams)),
          ],
          tableColumns: const ['Tensor', 'DType', 'Shape'],
          tableRows: rows,
        ),
      ];
    } catch (e) {
      return [StructureSection(title: 'Safetensors', entries: [KeyValueEntry(key: 'Error', value: '$e', isWarning: true)])];
    }
  }

  static String _fmtParams(int p) {
    if (p >= 1000000000) return '${(p / 1e9).toStringAsFixed(2)}B';
    if (p >= 1000000) return '${(p / 1e6).toStringAsFixed(2)}M';
    if (p >= 1000) return '${(p / 1e3).toStringAsFixed(1)}K';
    return '$p';
  }

  static List<StructureSection> analyzeIl2cpp(Uint8List bytes) {
    if (bytes.length < 256) return const [];
    final r = ByteReader(bytes);
    final version = r.u32le(4);
    final strLitOffset = r.u32le(8);
    final strLitSize = r.u32le(12);
    final strLitDataOffset = r.u32le(16);
    final strLitDataSize = r.u32le(20);
    final imagesOffset = r.u32le(168);
    final imagesSize = r.u32le(172);
    return [
      StructureSection(
        title: 'Unity IL2CPP global-metadata.dat',
        iconName: 'layers',
        entries: [
          KeyValueEntry(key: 'Magic', value: '0xFAB11BAF', badge: 'IL2CPP'),
          KeyValueEntry(key: 'Metadata Version', value: '$version', badge: 'v$version'),
          KeyValueEntry(key: 'String Literals Table', value: '${strLitSize ~/ 8} entries @ ${FormatUtils.toHex(strLitOffset)}'),
          KeyValueEntry(key: 'String Literals Data', value: '${FormatUtils.formatBytes(strLitDataSize)} @ ${FormatUtils.toHex(strLitDataOffset)}'),
          if (imagesSize > 0) KeyValueEntry(key: 'Images Table', value: '${FormatUtils.formatBytes(imagesSize)} @ ${FormatUtils.toHex(imagesOffset)}'),
        ],
      ),
    ];
  }

  static List<StructureSection> analyzeGodotPck(Uint8List bytes) {
    if (bytes.length < 32) return const [];
    final r = ByteReader(bytes);
    final formatVer = r.u32le(4);
    final major = r.u32le(8);
    final minor = r.u32le(12);
    final patch = r.u32le(16);
    var pos = formatVer >= 2 ? 96 : 84;
    if (pos + 4 > bytes.length) pos = 20;
    final fileCount = r.has(4, pos) ? r.u32le(pos) : 0;
    return [
      StructureSection(
        title: 'Godot PCK Archive',
        iconName: 'layers',
        entries: [
          KeyValueEntry(key: 'Pack Format', value: 'v$formatVer', badge: 'GDPC'),
          KeyValueEntry(key: 'Godot Version', value: '$major.$minor.$patch'),
          KeyValueEntry(key: 'Declared Files', value: '$fileCount'),
        ],
      ),
    ];
  }

  static List<StructureSection> analyzeSwf(Uint8List bytes) {
    if (bytes.length < 8) return const [];
    final r = ByteReader(bytes);
    final sig = r.ascii(0, 3);
    final ver = r.u8(3);
    final uncompLen = r.u32le(4);
    final compression = sig == 'CWS' ? 'Zlib Compressed' : sig == 'ZWS' ? 'LZMA Compressed' : 'Uncompressed';
    return [
      StructureSection(
        title: 'Adobe Flash SWF',
        iconName: 'code',
        entries: [
          KeyValueEntry(key: 'Signature', value: '$sig ($compression)', badge: sig),
          KeyValueEntry(key: 'SWF Version', value: '$ver'),
          KeyValueEntry(key: 'Uncompressed Length', value: FormatUtils.formatBytes(uncompLen)),
        ],
      ),
    ];
  }

  static ({List<StructureSection> sections, List<ArchiveMember> members}) analyzeTar(Uint8List bytes, {bool gzipped = false}) {
    final members = <ArchiveMember>[];
    try {
      final raw = gzipped ? GZipDecoder().decodeBytes(bytes) : bytes;
      final tar = TarDecoder().decodeBytes(raw);
      for (final f in tar.files.take(500)) {
        members.add(
          ArchiveMember(
            name: f.name,
            compressedSize: f.size,
            uncompressedSize: f.size,
            isDirectory: !f.isFile,
            method: gzipped ? 'tar.gz' : 'tar',
          ),
        );
      }
      return (
        sections: [
          StructureSection(
            title: gzipped ? 'TAR.GZ Archive' : 'TAR Archive',
            iconName: 'archive',
            entries: [
              KeyValueEntry(key: 'Total Entries', value: '${tar.files.length}'),
              KeyValueEntry(key: 'Decompressed Size', value: FormatUtils.formatBytes(raw.length)),
            ],
          ),
        ],
        members: members,
      );
    } catch (e) {
      return (
        sections: [StructureSection(title: 'TAR Archive', entries: [KeyValueEntry(key: 'Error', value: '$e', isWarning: true)])],
        members: members,
      );
    }
  }

  static ({List<StructureSection> sections, List<ArchiveMember> members}) analyzeArOrDeb(Uint8List bytes, {bool isDeb = false}) {
    final members = <ArchiveMember>[];
    var p = 8; // skip "!<arch>\n"
    final r = ByteReader(bytes);
    while (p + 60 <= bytes.length && members.length < 300) {
      final name = r.ascii(p, 16).trim();
      final sizeStr = r.ascii(p + 48, 10).trim();
      final size = int.tryParse(sizeStr) ?? 0;
      members.add(ArchiveMember(name: name, compressedSize: size, uncompressedSize: size, isDirectory: false, method: 'ar'));
      p += 60 + size + (size % 2);
      if (size < 0) break;
    }
    return (
      sections: [
        StructureSection(
          title: isDeb ? 'Debian Package (.deb)' : 'Unix ar Archive',
          iconName: 'archive',
          entries: [
            KeyValueEntry(key: 'Members', value: '${members.length}'),
          ],
          chips: members.map((m) => '${m.name} (${FormatUtils.formatBytes(m.uncompressedSize)})').take(30).toList(),
        ),
      ],
      members: members,
    );
  }

  static List<StructureSection> analyzeRomOrFirmware(String formatId, Uint8List bytes) {
    final r = ByteReader(bytes);
    final entries = <KeyValueEntry>[];
    String title = formatId.toUpperCase();

    switch (formatId) {
      case 'android_boot':
        title = 'Android Boot Image';
        if (bytes.length >= 44) {
          entries.add(KeyValueEntry(key: 'Kernel Size', value: FormatUtils.formatBytes(r.u32le(8))));
          entries.add(KeyValueEntry(key: 'Ramdisk Size', value: FormatUtils.formatBytes(r.u32le(16))));
          entries.add(KeyValueEntry(key: 'Page Size', value: '${r.u32le(36)} bytes'));
          entries.add(KeyValueEntry(key: 'Header Version', value: '${r.u32le(40)}'));
        }
        break;
      case 'android_dtbo':
        title = 'Android DTBO Table';
        if (bytes.length >= 20) {
          entries.add(KeyValueEntry(key: 'Total Size', value: FormatUtils.formatBytes(r.u32be(4))));
          entries.add(KeyValueEntry(key: 'DT Entry Count', value: '${r.u32be(16)}'));
        }
        break;
      case 'uimage':
        title = 'U-Boot uImage Firmware';
        if (bytes.length >= 64) {
          entries.add(KeyValueEntry(key: 'Name', value: r.ascii(32, 32)));
          entries.add(KeyValueEntry(key: 'Data Size', value: FormatUtils.formatBytes(r.u32be(12))));
          entries.add(KeyValueEntry(key: 'Load Address', value: FormatUtils.toHex(r.u32be(16))));
          entries.add(KeyValueEntry(key: 'Entry Point', value: FormatUtils.toHex(r.u32be(20))));
          entries.add(KeyValueEntry(key: 'Timestamp', value: FormatUtils.formatTimestamp(r.u32be(8))));
        }
        break;
      case 'fdt':
        title = 'Flattened Devicetree / FIT';
        if (bytes.length >= 40) {
          entries.add(KeyValueEntry(key: 'Total Size', value: FormatUtils.formatBytes(r.u32be(4))));
          entries.add(KeyValueEntry(key: 'Version', value: '${r.u32be(20)}'));
          entries.add(KeyValueEntry(key: 'Boot CPU ID', value: '${r.u32be(28)}'));
        }
        break;
      case 'uf2':
        title = 'UF2 Firmware Container';
        final blocks = bytes.length ~/ 512;
        entries.add(KeyValueEntry(key: 'UF2 Blocks (512B)', value: '$blocks'));
        if (bytes.length >= 32) {
          entries.add(KeyValueEntry(key: 'First Target Addr', value: FormatUtils.toHex(r.u32le(12))));
          entries.add(KeyValueEntry(key: 'Family ID', value: FormatUtils.toHex(r.u32le(28))));
        }
        break;
      case 'gameboy':
        title = 'Game Boy / Color ROM';
        if (bytes.length >= 0x150) {
          entries.add(KeyValueEntry(key: 'Title', value: r.ascii(0x134, 16)));
          entries.add(KeyValueEntry(key: 'Cartridge Type', value: FormatUtils.toHex(r.u8(0x147), pad: 2)));
          entries.add(KeyValueEntry(key: 'ROM Size Code', value: FormatUtils.toHex(r.u8(0x148), pad: 2)));
          entries.add(KeyValueEntry(key: 'RAM Size Code', value: FormatUtils.toHex(r.u8(0x149), pad: 2)));
        }
        break;
      case 'gba':
        title = 'Game Boy Advance ROM';
        if (bytes.length >= 0xBC) {
          entries.add(KeyValueEntry(key: 'Title', value: r.ascii(0xA0, 12)));
          entries.add(KeyValueEntry(key: 'Game Code', value: r.ascii(0xAC, 4)));
          entries.add(KeyValueEntry(key: 'Maker Code', value: r.ascii(0xB0, 2)));
        }
        break;
      case 'nds':
        title = 'Nintendo DS ROM';
        if (bytes.length >= 0x100) {
          entries.add(KeyValueEntry(key: 'Title', value: r.ascii(0x00, 12)));
          entries.add(KeyValueEntry(key: 'Game Code', value: r.ascii(0x0C, 4)));
          entries.add(KeyValueEntry(key: 'Maker Code', value: r.ascii(0x10, 2)));
        }
        break;
      case 'n64_rom':
        title = 'Nintendo 64 ROM';
        if (bytes.length >= 0x40) {
          entries.add(KeyValueEntry(key: 'Internal Title', value: r.ascii(0x20, 20).trim()));
          entries.add(KeyValueEntry(key: 'Media ID', value: r.ascii(0x3B, 4)));
        }
        break;
      case 'megadrive':
        title = 'Sega Mega Drive / Genesis ROM';
        if (bytes.length >= 0x180) {
          entries.add(KeyValueEntry(key: 'Console', value: r.ascii(0x100, 16).trim()));
          entries.add(KeyValueEntry(key: 'Domestic Title', value: r.ascii(0x120, 48).trim()));
        }
        break;
      case 'switch_nro':
        title = 'Nintendo Switch NSO/NRO';
        entries.add(KeyValueEntry(key: 'Magic', value: r.ascii(0, 4)));
        if (bytes.length >= 0x20) {
          entries.add(KeyValueEntry(key: 'Size / Version', value: FormatUtils.formatBytes(r.u32le(0x18))));
        }
        break;
      case 'dds':
        title = 'DirectDraw Surface (DDS)';
        if (bytes.length >= 28) {
          entries.add(KeyValueEntry(key: 'Dimensions', value: '${r.u32le(16)} × ${r.u32le(12)}'));
          entries.add(KeyValueEntry(key: 'MipMap Count', value: '${r.u32le(28)}'));
        }
        break;
      case 'glb':
        title = 'glTF Binary 3D Asset (GLB)';
        if (bytes.length >= 12) {
          entries.add(KeyValueEntry(key: 'glTF Version', value: '${r.u32le(4)}'));
          entries.add(KeyValueEntry(key: 'Total Length', value: FormatUtils.formatBytes(r.u32le(8))));
        }
        break;
      case 'ktx':
        title = 'Khronos Texture (KTX/KTX2)';
        entries.add(KeyValueEntry(key: 'Variant', value: bytes.length > 5 && bytes[5] == 0x32 ? 'KTX2' : 'KTX1'));
        break;
      case 'pyc':
        title = 'Python Bytecode (.pyc)';
        if (bytes.length >= 16) {
          entries.add(KeyValueEntry(key: 'Magic', value: FormatUtils.toHex(r.u16le(0), pad: 4)));
          entries.add(KeyValueEntry(key: 'Flags', value: FormatUtils.toHex(r.u32le(4))));
          entries.add(KeyValueEntry(key: 'Timestamp / Hash', value: FormatUtils.formatTimestamp(r.u32le(8))));
        }
        break;
      case 'lua_chunk':
        title = 'Lua Precompiled Chunk';
        if (bytes.length >= 6) {
          entries.add(KeyValueEntry(key: 'Lua Version', value: '${bytes[4] >> 4}.${bytes[4] & 0xF}'));
          entries.add(KeyValueEntry(key: 'Format Byte', value: '${bytes[5]}'));
        }
        break;
      case 'beam':
        title = 'Erlang BEAM Bytecode';
        if (bytes.length >= 16) {
          entries.add(KeyValueEntry(key: 'FORM Size', value: FormatUtils.formatBytes(r.u32be(4))));
        }
        break;
      case 'ihex':
        title = 'Intel HEX Firmware Records';
        final lines = utf8.decode(bytes, allowMalformed: true).split('\n').where((l) => l.trim().startsWith(':')).length;
        entries.add(KeyValueEntry(key: 'HEX Records', value: '$lines'));
        break;
      default:
        entries.add(KeyValueEntry(key: 'Format', value: formatId));
    }

    return [StructureSection(title: title, iconName: 'memory', entries: entries)];
  }
}
