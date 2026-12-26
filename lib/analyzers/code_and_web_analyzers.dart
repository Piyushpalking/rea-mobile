import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';

class CodeAndWebAnalyzers {
  static List<StructureSection> analyzeWasm(Uint8List bytes) {
    if (bytes.length < 8) return const [];
    final r = ByteReader(bytes);
    final version = r.u32le(4);
    r.offset = 8;

    const sectionNames = {
      0: 'Custom', 1: 'Type', 2: 'Import', 3: 'Function', 4: 'Table',
      5: 'Memory', 6: 'Global', 7: 'Export', 8: 'Start', 9: 'Element',
      10: 'Code', 11: 'Data', 12: 'DataCount',
    };

    final sectionRows = <Map<String, String>>[];
    final imports = <String>[];
    final exports = <String>[];
    final customSections = <String>[];
    int funcCount = 0;

    while (r.offset < bytes.length) {
      final id = r.u8();
      final size = r.readUleb128();
      final start = r.offset;
      if (start + size > bytes.length || size < 0) break;

      final label = sectionNames[id] ?? 'Section $id';
      sectionRows.add({
        'Section': label,
        'ID': '$id',
        'Offset': FormatUtils.toHex(start, pad: 6),
        'Size': FormatUtils.formatBytes(size),
      });

      final sr = ByteReader(Uint8List.sublistView(bytes, start, start + size));
      if (id == 0 && size > 1) {
        final nameLen = sr.readUleb128();
        if (sr.offset + nameLen <= size) {
          customSections.add(sr.utf8Safe(sr.offset, nameLen));
        }
      } else if (id == 3 && size > 0) {
        funcCount = sr.readUleb128();
      } else if (id == 2 && size > 0) {
        final count = math.min(sr.readUleb128(), 80);
        for (var i = 0; i < count && sr.offset < size; i++) {
          final modLen = sr.readUleb128();
          if (sr.offset + modLen > size) break;
          final mod = sr.utf8Safe(sr.offset, modLen);
          sr.offset += modLen;
          final fLen = sr.readUleb128();
          if (sr.offset + fLen > size) break;
          final field = sr.utf8Safe(sr.offset, fLen);
          sr.offset += fLen;
          if (sr.offset >= size) break;
          final kind = sr.u8();
          imports.add('$mod.$field (${_wasmKind(kind)})');
          // Skip descriptor minimally
          if (kind == 0) {
            sr.readUleb128();
          } else if (kind == 1) {
            sr.u8();
            final limFlags = sr.u8();
            sr.readUleb128();
            if ((limFlags & 1) != 0) sr.readUleb128();
          } else if (kind == 2) {
            final limFlags = sr.u8();
            sr.readUleb128();
            if ((limFlags & 1) != 0) sr.readUleb128();
          } else if (kind == 3) {
            sr.u8();
            sr.u8();
          }
        }
      } else if (id == 7 && size > 0) {
        final count = math.min(sr.readUleb128(), 80);
        for (var i = 0; i < count && sr.offset < size; i++) {
          final nameLen = sr.readUleb128();
          if (sr.offset + nameLen > size) break;
          final name = sr.utf8Safe(sr.offset, nameLen);
          sr.offset += nameLen;
          if (sr.offset >= size) break;
          final kind = sr.u8();
          final idx = sr.readUleb128();
          exports.add('$name (${_wasmKind(kind)} #$idx)');
        }
      }

      r.offset = start + size;
    }

    return [
      StructureSection(
        title: 'WebAssembly Module',
        iconName: 'code',
        entries: [
          KeyValueEntry(key: 'WASM Version', value: '$version', badge: 'v$version'),
          KeyValueEntry(key: 'Sections', value: '${sectionRows.length}'),
          KeyValueEntry(key: 'Functions Declared', value: '$funcCount'),
          KeyValueEntry(key: 'Imports / Exports', value: '${imports.length} / ${exports.length}'),
        ],
      ),
      if (exports.isNotEmpty)
        StructureSection(title: 'Exports (${exports.length})', iconName: 'link', chips: exports),
      if (imports.isNotEmpty)
        StructureSection(title: 'Imports (${imports.length})', iconName: 'download', chips: imports),
      if (customSections.isNotEmpty)
        StructureSection(title: 'Custom Sections', iconName: 'layers', chips: customSections),
      if (sectionRows.isNotEmpty)
        StructureSection(
          title: 'Binary Sections',
          iconName: 'table',
          tableColumns: const ['Section', 'ID', 'Offset', 'Size'],
          tableRows: sectionRows,
        ),
    ];
  }

  static String _wasmKind(int k) {
    switch (k) {
      case 0: return 'func';
      case 1: return 'table';
      case 2: return 'mem';
      case 3: return 'global';
      default: return 'kind$k';
    }
  }

  static List<StructureSection> analyzeEvm(Uint8List rawBytes, {bool isHexText = false}) {
    Uint8List code;
    if (isHexText) {
      var hex = utf8.decode(rawBytes, allowMalformed: true).replaceAll(RegExp(r'\s+'), '');
      if (hex.startsWith('0x') || hex.startsWith('0X')) hex = hex.substring(2);
      final out = <int>[];
      for (var i = 0; i + 1 < hex.length; i += 2) {
        final b = int.tryParse(hex.substring(i, i + 2), radix: 16);
        if (b == null) break;
        out.add(b);
      }
      code = Uint8List.fromList(out);
    } else {
      code = rawBytes;
    }

    const knownSelectors = {
      'a9059cbb': 'transfer(address,uint256)',
      '095ea7b3': 'approve(address,uint256)',
      '23b872dd': 'transferFrom(address,address,uint256)',
      '70a08231': 'balanceOf(address)',
      '18160ddd': 'totalSupply()',
      'dd62ed3e': 'allowance(address,address)',
      '06fdde03': 'name()',
      '95d89b41': 'symbol()',
      '313ce567': 'decimals()',
      '8da5cb5b': 'owner()',
      'f2fde38b': 'transferOwnership(address)',
      '715018a6': 'renounceOwnership()',
      '42842e0e': 'safeTransferFrom(address,address,uint256)',
      '6352211e': 'ownerOf(uint256)',
      'c87b56dd': 'tokenURI(uint256)',
    };

    const ops = {
      0x00: 'STOP', 0x01: 'ADD', 0x02: 'MUL', 0x03: 'SUB', 0x04: 'DIV', 0x06: 'MOD',
      0x0A: 'EXP', 0x10: 'LT', 0x11: 'GT', 0x14: 'EQ', 0x15: 'ISZERO', 0x16: 'AND',
      0x17: 'OR', 0x18: 'XOR', 0x19: 'NOT', 0x1B: 'SHL', 0x1C: 'SHR', 0x20: 'KECCAK256',
      0x30: 'ADDRESS', 0x31: 'BALANCE', 0x33: 'CALLER', 0x34: 'CALLVALUE', 0x35: 'CALLDATALOAD',
      0x36: 'CALLDATASIZE', 0x37: 'CALLDATACOPY', 0x39: 'CODECOPY', 0x3D: 'RETURNDATASIZE',
      0x50: 'POP', 0x51: 'MLOAD', 0x52: 'MSTORE', 0x53: 'MSTORE8', 0x54: 'SLOAD', 0x55: 'SSTORE',
      0x56: 'JUMP', 0x57: 'JUMPI', 0x58: 'PC', 0x59: 'MSIZE', 0x5A: 'GAS', 0x5B: 'JUMPDEST',
      0x5F: 'PUSH0', 0xF0: 'CREATE', 0xF1: 'CALL', 0xF2: 'CALLCODE', 0xF3: 'RETURN',
      0xF4: 'DELEGATECALL', 0xF5: 'CREATE2', 0xFA: 'STATICCALL', 0xFD: 'REVERT', 0xFF: 'SELFDESTRUCT',
    };

    final disasm = StringBuffer();
    final selectors = <Map<String, String>>[];
    final seenSel = <String>{};
    final riskyOps = <String>{};

    var pc = 0;
    var lines = 0;
    while (pc < code.length && lines < 300) {
      final op = code[pc];
      final pcHex = pc.toRadixString(16).toUpperCase().padLeft(4, '0');
      if (op >= 0x60 && op <= 0x7F) {
        final n = op - 0x5F;
        final imm = FormatUtils.bytesToHex(
          Uint8List.sublistView(code, math.min(pc + 1, code.length), math.min(pc + 1 + n, code.length)),
          maxBytes: 32,
          sep: '',
        ).toLowerCase();
        disasm.writeln('$pcHex: PUSH$n 0x$imm');
        if (n == 4 && imm.length == 8 && seenSel.add(imm)) {
          selectors.add({
            'Selector': '0x$imm',
            'Signature': knownSelectors[imm] ?? 'Unknown selector',
            'Offset': '0x$pcHex',
          });
        }
        pc += 1 + n;
      } else if (op >= 0x80 && op <= 0x8F) {
        disasm.writeln('$pcHex: DUP${op - 0x7F}');
        pc++;
      } else if (op >= 0x90 && op <= 0x9F) {
        disasm.writeln('$pcHex: SWAP${op - 0x8F}');
        pc++;
      } else if (op >= 0xA0 && op <= 0xA4) {
        disasm.writeln('$pcHex: LOG${op - 0xA0}');
        pc++;
      } else {
        final name = ops[op] ?? 'INVALID(0x${op.toRadixString(16).toUpperCase()})';
        if (['DELEGATECALL', 'SELFDESTRUCT', 'CREATE2', 'CALLCODE'].contains(name)) riskyOps.add(name);
        disasm.writeln('$pcHex: $name');
        pc++;
      }
      lines++;
    }

    return [
      StructureSection(
        title: 'EVM Smart Contract Bytecode',
        iconName: 'code',
        entries: [
          KeyValueEntry(key: 'Bytecode Length', value: '${code.length} bytes'),
          KeyValueEntry(key: 'PUSH4 Selectors Found', value: '${selectors.length}'),
          KeyValueEntry(key: 'High-Risk Opcodes', value: riskyOps.isEmpty ? 'None' : riskyOps.join(', '), isWarning: riskyOps.isNotEmpty),
        ],
      ),
      if (selectors.isNotEmpty)
        StructureSection(
          title: 'Function Selectors (${selectors.length})',
          iconName: 'table',
          tableColumns: const ['Selector', 'Signature', 'Offset'],
          tableRows: selectors,
        ),
      StructureSection(
        title: 'Disassembly Preview ($lines instructions)',
        iconName: 'code',
        codeBlock: disasm.toString().trim(),
        codeLanguage: 'asm',
      ),
    ];
  }

  static List<StructureSection> analyzeJvmClass(Uint8List bytes) {
    if (bytes.length < 16) return const [];
    final r = ByteReader(bytes);
    final minor = r.u16be(4);
    final major = r.u16be(6);
    final cpCount = r.u16be(8);

    final utf8Pool = <int, String>{};
    final classPool = <int, int>{};
    var p = 10;
    for (var i = 1; i < cpCount && p < bytes.length; i++) {
      final tag = r.u8(p++);
      if (tag == 1) {
        final len = r.u16be(p);
        p += 2;
        if (p + len > bytes.length) break;
        utf8Pool[i] = r.utf8Safe(p, len);
        p += len;
      } else if (tag == 7) {
        classPool[i] = r.u16be(p);
        p += 2;
      } else if (tag == 8 || tag == 16 || tag == 19 || tag == 20) {
        p += 2;
      } else if (tag == 3 || tag == 4 || tag == 9 || tag == 10 || tag == 11 || tag == 12 || tag == 17 || tag == 18) {
        p += 4;
      } else if (tag == 5 || tag == 6) {
        p += 8;
        i++; // double-slot
      } else if (tag == 15) {
        p += 3;
      } else {
        break;
      }
    }

    String className(int cpIdx) {
      final ni = classPool[cpIdx];
      return ni != null ? (utf8Pool[ni] ?? '#$cpIdx') : '#$cpIdx';
    }

    var accessFlags = 0;
    var thisClass = '';
    var superClass = '';
    var ifCount = 0;
    if (p + 8 <= bytes.length) {
      accessFlags = r.u16be(p);
      thisClass = className(r.u16be(p + 2));
      superClass = className(r.u16be(p + 4));
      ifCount = r.u16be(p + 6);
    }

    final javaVer = major >= 45 ? 'Java ${major - 44}' : 'Major $major';
    final interesting = utf8Pool.values
        .where((s) => s.length >= 3 && s.length <= 120 && !s.contains('\n'))
        .take(80)
        .toList();

    return [
      StructureSection(
        title: 'JVM Class File',
        iconName: 'code',
        entries: [
          KeyValueEntry(key: 'Classfile Version', value: '$major.$minor ($javaVer)', badge: javaVer),
          KeyValueEntry(key: 'This Class', value: thisClass.replaceAll('/', '.')),
          KeyValueEntry(key: 'Super Class', value: superClass.replaceAll('/', '.')),
          KeyValueEntry(key: 'Access Flags', value: FormatUtils.toHex(accessFlags, pad: 4)),
          KeyValueEntry(key: 'Constant Pool Entries', value: '${cpCount - 1}'),
          KeyValueEntry(key: 'Interfaces', value: '$ifCount'),
        ],
      ),
      if (interesting.isNotEmpty)
        StructureSection(
          title: 'Constant Pool UTF-8 Preview (${interesting.length})',
          iconName: 'layers',
          codeBlock: interesting.join('\n'),
        ),
    ];
  }

  static ({List<StructureSection> sections, List<HarEntryItem> entries}) analyzeHar(Uint8List bytes) {
    final text = utf8.decode(bytes, allowMalformed: true);
    dynamic parsed;
    try {
      parsed = jsonDecode(text);
    } catch (e) {
      return (
        sections: [
          StructureSection(
            title: 'HAR Parse Error',
            entries: [KeyValueEntry(key: 'Error', value: '$e', isWarning: true)],
          ),
        ],
        entries: const [],
      );
    }
    if (parsed is! Map || parsed['log'] is! Map) {
      return (sections: const [], entries: const []);
    }
    final log = parsed['log'] as Map;
    final rawEntries = (log['entries'] as List?) ?? const [];
    final items = <HarEntryItem>[];
    final hostCounts = <String, int>{};
    final statusCounts = <String, int>{};
    var totalBytes = 0;

    for (final raw in rawEntries.take(500)) {
      if (raw is! Map) continue;
      final req = raw['request'] as Map? ?? const {};
      final resp = raw['response'] as Map? ?? const {};
      final urlStr = req['url']?.toString() ?? '';
      final uri = Uri.tryParse(urlStr);
      final host = uri?.host ?? 'unknown';
      final path = (uri?.path ?? urlStr) + ((uri?.query.isNotEmpty ?? false) ? '?${uri!.query}' : '');
      final status = (resp['status'] as num?)?.toInt() ?? 0;
      final content = resp['content'] as Map? ?? const {};
      final sz = (content['size'] as num?)?.toInt() ?? 0;
      totalBytes += sz > 0 ? sz : 0;

      hostCounts[host] = (hostCounts[host] ?? 0) + 1;
      final bucket = '${status ~/ 100}xx';
      statusCounts[bucket] = (statusCounts[bucket] ?? 0) + 1;

      Map<String, String> toHeaders(dynamic list) {
        final m = <String, String>{};
        if (list is List) {
          for (final h in list) {
            if (h is Map && h['name'] != null) {
              m[h['name'].toString()] = h['value']?.toString() ?? '';
            }
          }
        }
        return m;
      }

      final post = req['postData'] is Map ? (req['postData'] as Map)['text']?.toString() : null;
      items.add(
        HarEntryItem(
          method: req['method']?.toString() ?? 'GET',
          url: urlStr,
          host: host,
          path: path,
          status: status,
          mimeType: content['mimeType']?.toString() ?? '',
          size: sz,
          timeMs: (raw['time'] as num?)?.toDouble() ?? 0,
          requestHeaders: toHeaders(req['headers']),
          responseHeaders: toHeaders(resp['headers']),
          postData: post,
          responseBody: content['text']?.toString(),
        ),
      );
    }

    final topHosts = hostCounts.entries.toList()..sort((a, b) => b.value.compareTo(a.value));
    final sections = <StructureSection>[
      StructureSection(
        title: 'HAR Capture Summary',
        iconName: 'network',
        entries: [
          KeyValueEntry(key: 'Requests Parsed', value: '${items.length} of ${rawEntries.length}'),
          KeyValueEntry(key: 'Unique Hosts', value: '${hostCounts.length}'),
          KeyValueEntry(key: 'Total Response Body Size', value: FormatUtils.formatBytes(totalBytes)),
          KeyValueEntry(key: 'Status Breakdown', value: statusCounts.entries.map((e) => '${e.key}:${e.value}').join('  ')),
          KeyValueEntry(key: 'Creator', value: (log['creator'] is Map ? (log['creator']['name'] ?? 'Unknown') : 'Unknown').toString()),
        ],
      ),
      if (topHosts.isNotEmpty)
        StructureSection(
          title: 'Top Hosts (${topHosts.length})',
          iconName: 'link',
          chips: topHosts.take(20).map((e) => '${e.key} (${e.value})').toList(),
        ),
      if (items.isNotEmpty)
        StructureSection(
          title: 'HTTP Requests (Tap HAR view or expand)',
          iconName: 'table',
          tableColumns: const ['Method', 'Status', 'Host', 'Path', 'Size', 'Time'],
          tableRows: items
              .take(60)
              .map((e) => {
                    'Method': e.method,
                    'Status': '${e.status}',
                    'Host': e.host,
                    'Path': e.path.length > 48 ? '${e.path.substring(0, 48)}...' : e.path,
                    'Size': FormatUtils.formatBytes(e.size),
                    'Time': '${e.timeMs.toStringAsFixed(0)}ms',
                  })
              .toList(),
        ),
    ];

    return (sections: sections, entries: items);
  }

  static List<StructureSection> analyzeJavaScript(Uint8List bytes, {String formatId = 'javascript'}) {
    final text = utf8.decode(bytes, allowMalformed: true);
    final lines = text.split('\n');
    final avgLineLen = lines.isEmpty ? 0.0 : text.length / lines.length;
    final isMinified = avgLineLen > 180 && lines.length < 200;

    final endpoints = RegExp(
      r'''(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|XMLHttpRequest|open)\s*\(\s*['"`]([^'"`\n]{2,160})['"`]''',
    ).allMatches(text).map((m) => m.group(1)!).toSet().toList()
      ..sort();

    final urls = RegExp(r'''https?://[^\s'"`<>\\)]{4,140}|wss?://[^\s'"`<>\\)]{4,140}''')
        .allMatches(text)
        .map((m) => m.group(0)!)
        .toSet()
        .toList()
      ..sort();

    final routes = RegExp(r'''(?:path|route|href)\s*[:=]\s*['"`](/[^'"`\s]{1,80})['"`]''')
        .allMatches(text)
        .map((m) => m.group(1)!)
        .toSet()
        .toList()
      ..sort();

    final ipcChannels = RegExp(
      r'''(?:ipcRenderer|ipcMain)\.(?:invoke|send|sendSync|on|handle|once)\s*\(\s*['"`]([^'"`]{1,80})['"`]''',
    ).allMatches(text).map((m) => m.group(1)!).toSet().toList()
      ..sort();

    final imports = RegExp(r'''(?:import\s+.*?from\s+|require\s*\(\s*)['"`]([^'"`\n]{1,80})['"`]''')
        .allMatches(text)
        .map((m) => m.group(1)!)
        .toSet()
        .toList()
      ..sort();

    final hasEval = RegExp(r'\beval\s*\(|\bnew\s+Function\s*\(').hasMatch(text);
    final hasElectron = text.contains('electron') || ipcChannels.isNotEmpty || text.contains('contextBridge');

    return [
      StructureSection(
        title: 'JavaScript / Web Bundle Analysis',
        iconName: 'code',
        entries: [
          KeyValueEntry(key: 'Lines / Characters', value: '${lines.length} / ${text.length}'),
          KeyValueEntry(key: 'Minified / Bundled', value: isMinified ? 'Likely minified (avg ${avgLineLen.toStringAsFixed(0)} chars/line)' : 'Readable source'),
          KeyValueEntry(key: 'Electron Markers', value: hasElectron ? 'Detected (IPC / Electron APIs)' : 'None', badge: hasElectron ? 'ELECTRON' : null),
          KeyValueEntry(key: 'Dynamic Eval Usage', value: hasEval ? 'Uses eval() or new Function()' : 'Not detected', isWarning: hasEval),
          KeyValueEntry(key: 'API Endpoints / URLs', value: '${endpoints.length} calls / ${urls.length} URLs'),
          KeyValueEntry(key: 'Imports / Routes', value: '${imports.length} modules / ${routes.length} routes'),
        ],
      ),
      if (ipcChannels.isNotEmpty)
        StructureSection(title: 'Electron IPC Channels (${ipcChannels.length})', iconName: 'link', chips: ipcChannels.take(40).toList()),
      if (endpoints.isNotEmpty)
        StructureSection(title: 'HTTP / Fetch Endpoints (${endpoints.length})', iconName: 'network', chips: endpoints.take(40).toList()),
      if (routes.isNotEmpty)
        StructureSection(title: 'App Routes (${routes.length})', iconName: 'layers', chips: routes.take(40).toList()),
      if (urls.isNotEmpty)
        StructureSection(title: 'Discovered URLs (${urls.length})', iconName: 'link', chips: urls.take(40).toList()),
      if (imports.isNotEmpty)
        StructureSection(title: 'Module Imports (${imports.length})', iconName: 'code', chips: imports.take(40).toList()),
      if (formatId == 'sourcemap') _sourceMapSection(text),
    ];
  }

  static StructureSection _sourceMapSection(String text) {
    try {
      final m = jsonDecode(text);
      if (m is Map) {
        final sources = (m['sources'] as List?)?.map((e) => e.toString()).toList() ?? const [];
        return StructureSection(
          title: 'Source Map Metadata',
          iconName: 'layers',
          entries: [
            KeyValueEntry(key: 'Version', value: '${m['version'] ?? '?'}'),
            KeyValueEntry(key: 'Target File', value: '${m['file'] ?? 'Unknown'}'),
            KeyValueEntry(key: 'Original Sources', value: '${sources.length}'),
          ],
          chips: sources.take(40).toList(),
        );
      }
    } catch (_) {}
    return const StructureSection(title: 'Source Map', entries: [KeyValueEntry(key: 'Status', value: 'Invalid JSON')]);
  }

  static List<StructureSection> analyzeJsonOrIps(Uint8List bytes, {bool isIps = false}) {
    final text = utf8.decode(bytes, allowMalformed: true);
    try {
      final data = jsonDecode(text);
      if (isIps && data is Map) {
        final usedImages = (data['usedImages'] as List?) ?? const [];
        return [
          StructureSection(
            title: 'Apple IPS Crash Report',
            iconName: 'warning',
            entries: [
              KeyValueEntry(key: 'Process', value: '${data['procName'] ?? 'Unknown'}'),
              KeyValueEntry(key: 'Bug Type', value: '${data['bug_type'] ?? '?'}'),
              KeyValueEntry(key: 'OS Version', value: '${data['osVersion'] ?? 'Unknown'}'),
              KeyValueEntry(key: 'Bundle ID', value: '${data['bundleInfo']?['CFBundleIdentifier'] ?? 'Unknown'}'),
              KeyValueEntry(key: 'Exception', value: '${data['exception']?['type'] ?? 'Unknown'} (${data['exception']?['signal'] ?? ''})'),
              KeyValueEntry(key: 'Loaded Images', value: '${usedImages.length}'),
            ],
          ),
        ];
      }
      final topKeys = data is Map ? data.keys.take(40).map((e) => e.toString()).toList() : const <String>[];
      final pretty = const JsonEncoder.withIndent('  ').convert(data);
      return [
        StructureSection(
          title: 'JSON Structure',
          iconName: 'code',
          entries: [
            KeyValueEntry(key: 'Root Type', value: data is Map ? 'Object (${data.length} keys)' : data is List ? 'Array (${data.length} items)' : data.runtimeType.toString()),
          ],
          chips: topKeys,
          codeBlock: pretty.length > 6000 ? '${pretty.substring(0, 6000)}\n... (truncated)' : pretty,
          codeLanguage: 'json',
        ),
      ];
    } catch (e) {
      return [
        StructureSection(
          title: 'Text Preview',
          entries: [KeyValueEntry(key: 'JSON Parse Note', value: '$e', isWarning: true)],
          codeBlock: text.length > 4000 ? text.substring(0, 4000) : text,
        ),
      ];
    }
  }
}
