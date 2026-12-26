import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';

class DexSummary {
  final String version;
  final int fileSize;
  final int checksum;
  final String sha1Signature;
  final int stringCount;
  final int typeCount;
  final int protoCount;
  final int fieldCount;
  final int methodCount;
  final int classCount;
  final List<String> sampledClasses;
  final List<String> suspiciousApis;

  const DexSummary({
    required this.version,
    required this.fileSize,
    required this.checksum,
    required this.sha1Signature,
    required this.stringCount,
    required this.typeCount,
    required this.protoCount,
    required this.fieldCount,
    required this.methodCount,
    required this.classCount,
    required this.sampledClasses,
    required this.suspiciousApis,
  });
}

class DexAnalyzer {
  static const List<String> _interestingApis = [
    'Ldalvik/system/DexClassLoader;',
    'Ldalvik/system/PathClassLoader;',
    'Ldalvik/system/InMemoryDexClassLoader;',
    'Ljava/lang/Runtime;',
    'Ljava/lang/ProcessBuilder;',
    'Ljava/lang/reflect/Method;',
    'Ljavax/crypto/Cipher;',
    'Ljavax/net/ssl/X509TrustManager;',
    'Ljavax/net/ssl/HostnameVerifier;',
    'Landroid/webkit/WebView;',
    'addJavascriptInterface',
    'Landroid/telephony/SmsManager;',
    'Landroid/content/ClipboardManager;',
    'Landroid/location/LocationManager;',
    'Landroid/provider/Settings\$Secure;',
    'Ljava/net/HttpURLConnection;',
    'Lokhttp3/OkHttpClient;',
    'Lorg/json/JSONObject;',
    'getDeviceId',
    'getInstalledPackages',
    'exec',
    'loadLibrary',
    'frida',
    'su',
  ];

  static DexSummary? parseHeader(Uint8List bytes) {
    if (bytes.length < 112) return null;
    if (bytes[0] != 0x64 || bytes[1] != 0x65 || bytes[2] != 0x78 || bytes[3] != 0x0A) {
      return null;
    }
    final r = ByteReader(bytes);
    final version = r.ascii(4, 3);
    final checksum = r.u32le(8);
    final sig = FormatUtils.bytesToHex(r.slice(12, 20), maxBytes: 20, sep: '').toLowerCase();
    final fileSize = r.u32le(32);
    final endianTag = r.u32le(40);
    final le = endianTag != 0x78563412;

    final stringCount = r.u32(le, 56);
    final stringIdsOff = r.u32(le, 60);
    final typeCount = r.u32(le, 64);
    final typeIdsOff = r.u32(le, 68);
    final protoCount = r.u32(le, 72);
    final fieldCount = r.u32(le, 80);
    final methodCount = r.u32(le, 88);
    final classCount = r.u32(le, 96);
    final classDefsOff = r.u32(le, 100);

    String readString(int idx) {
      if (idx < 0 || idx >= stringCount) return '';
      final idPos = stringIdsOff + idx * 4;
      if (!r.has(4, idPos)) return '';
      final dataOff = r.u32(le, idPos);
      if (dataOff <= 0 || dataOff >= bytes.length) return '';
      final sr = ByteReader(bytes)..offset = dataOff;
      sr.readUleb128(); // utf16 length
      final start = sr.offset;
      var end = start;
      final limit = math.min(bytes.length, start + 256);
      while (end < limit && bytes[end] != 0) {
        end++;
      }
      return utf8.decode(Uint8List.sublistView(bytes, start, end), allowMalformed: true);
    }

    String readType(int typeIdx) {
      if (typeIdx < 0 || typeIdx >= typeCount) return '';
      final pos = typeIdsOff + typeIdx * 4;
      if (!r.has(4, pos)) return '';
      return readString(r.u32(le, pos));
    }

    final classes = <String>[];
    final maxClasses = math.min(classCount, 120);
    for (var i = 0; i < maxClasses; i++) {
      final pos = classDefsOff + i * 32;
      if (!r.has(4, pos)) break;
      final desc = readType(r.u32(le, pos));
      if (desc.isNotEmpty) classes.add(desc);
    }

    // Scan string table subset for suspicious / sensitive API markers
    final suspicious = <String>{};
    final maxStrings = math.min(stringCount, 6000);
    for (var i = 0; i < maxStrings; i++) {
      final s = readString(i);
      if (s.isEmpty) continue;
      for (final api in _interestingApis) {
        if (s == api || (api.length > 4 && s.contains(api))) {
          suspicious.add(api);
        }
      }
      if (suspicious.length >= 24) break;
    }

    return DexSummary(
      version: version,
      fileSize: fileSize,
      checksum: checksum,
      sha1Signature: sig,
      stringCount: stringCount,
      typeCount: typeCount,
      protoCount: protoCount,
      fieldCount: fieldCount,
      methodCount: methodCount,
      classCount: classCount,
      sampledClasses: classes,
      suspiciousApis: suspicious.toList()..sort(),
    );
  }

  static List<StructureSection> toSections(DexSummary dex, {String label = 'DEX Bytecode'}) {
    return [
      StructureSection(
        title: '$label Header',
        iconName: 'android',
        entries: [
          KeyValueEntry(key: 'DEX Version', value: dex.version, badge: 'v${dex.version}'),
          KeyValueEntry(key: 'Declared Size', value: FormatUtils.formatBytes(dex.fileSize)),
          KeyValueEntry(key: 'Adler32 Checksum', value: FormatUtils.toHex(dex.checksum)),
          KeyValueEntry(key: 'SHA-1 Signature', value: dex.sha1Signature),
          KeyValueEntry(key: 'Classes', value: '${dex.classCount}'),
          KeyValueEntry(key: 'Methods', value: '${dex.methodCount}'),
          KeyValueEntry(key: 'Fields', value: '${dex.fieldCount}'),
          KeyValueEntry(key: 'Strings', value: '${dex.stringCount}'),
          KeyValueEntry(key: 'Types / Protos', value: '${dex.typeCount} / ${dex.protoCount}'),
        ],
      ),
      if (dex.suspiciousApis.isNotEmpty)
        StructureSection(
          title: 'Notable / Sensitive APIs Detected',
          subtitle: 'Observed in DEX string pool (${dex.suspiciousApis.length} matches)',
          iconName: 'security',
          chips: dex.suspiciousApis,
        ),
      if (dex.sampledClasses.isNotEmpty)
        StructureSection(
          title: 'Class Descriptors (${dex.sampledClasses.length} of ${dex.classCount})',
          iconName: 'code',
          codeBlock: dex.sampledClasses.join('\n'),
          codeLanguage: 'smali',
        ),
    ];
  }
}
