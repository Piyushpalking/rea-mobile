import 'dart:typed_data';

class KeyValueEntry {
  final String key;
  final String value;
  final String? badge;
  final bool isWarning;
  final bool isSuccess;

  const KeyValueEntry({
    required this.key,
    required this.value,
    this.badge,
    this.isWarning = false,
    this.isSuccess = false,
  });

  Map<String, dynamic> toJson() => {
        'key': key,
        'value': value,
        if (badge != null) 'badge': badge,
        if (isWarning) 'warning': true,
      };
}

class StructureSection {
  final String title;
  final String? subtitle;
  final String? iconName;
  final List<KeyValueEntry> entries;
  final List<String> chips;
  final String? codeBlock;
  final String? codeLanguage;
  final List<Map<String, String>> tableRows;
  final List<String> tableColumns;

  const StructureSection({
    required this.title,
    this.subtitle,
    this.iconName,
    this.entries = const [],
    this.chips = const [],
    this.codeBlock,
    this.codeLanguage,
    this.tableRows = const [],
    this.tableColumns = const [],
  });

  Map<String, dynamic> toJson() => {
        'title': title,
        if (subtitle != null) 'subtitle': subtitle,
        if (entries.isNotEmpty) 'entries': entries.map((e) => e.toJson()).toList(),
        if (chips.isNotEmpty) 'chips': chips,
        if (codeBlock != null) 'codePreview': codeBlock!.length > 4000 ? '${codeBlock!.substring(0, 4000)}\n... (truncated)' : codeBlock,
        if (tableRows.isNotEmpty) 'rows': tableRows.take(200).toList(),
      };
}

class ArchiveMember {
  final String name;
  final int compressedSize;
  final int uncompressedSize;
  final bool isDirectory;
  final String method;
  final int? crc32;

  const ArchiveMember({
    required this.name,
    required this.compressedSize,
    required this.uncompressedSize,
    required this.isDirectory,
    this.method = 'stored',
    this.crc32,
  });

  String get extension {
    final slash = name.lastIndexOf('/');
    final base = slash >= 0 ? name.substring(slash + 1) : name;
    final dot = base.lastIndexOf('.');
    return dot > 0 ? base.substring(dot + 1).toLowerCase() : '';
  }

  String get category {
    if (isDirectory) return 'dir';
    final ext = extension;
    if (name == 'AndroidManifest.xml') return 'manifest';
    if (ext == 'dex') return 'dex';
    if (ext == 'so') return 'native';
    if (ext == 'xml' || ext == 'arsc') return 'resource';
    if (name.startsWith('META-INF/')) return 'signature';
    if (['png', 'jpg', 'jpeg', 'webp', 'svg', 'gif'].contains(ext)) return 'image';
    if (['js', 'mjs', 'cjs', 'ts', 'html', 'css', 'json'].contains(ext)) return 'code';
    if (['ttf', 'otf', 'woff', 'woff2'].contains(ext)) return 'font';
    return 'other';
  }
}

class ExtractedString {
  final int offset;
  final String value;
  final String encoding;
  final String category;

  const ExtractedString({
    required this.offset,
    required this.value,
    required this.encoding,
    required this.category,
  });

  Map<String, dynamic> toJson() => {
        'offset': '0x${offset.toRadixString(16)}',
        'encoding': encoding,
        'category': category,
        'value': value,
      };
}

enum FindingSeverity { critical, high, medium, info }

class ScanFinding {
  final String ruleId;
  final String title;
  final String category;
  final FindingSeverity severity;
  final String match;
  final int offset;
  final String description;

  const ScanFinding({
    required this.ruleId,
    required this.title,
    required this.category,
    required this.severity,
    required this.match,
    required this.offset,
    required this.description,
  });

  String get severityLabel {
    switch (severity) {
      case FindingSeverity.critical:
        return 'CRITICAL';
      case FindingSeverity.high:
        return 'HIGH';
      case FindingSeverity.medium:
        return 'MEDIUM';
      case FindingSeverity.info:
        return 'INFO';
    }
  }

  Map<String, dynamic> toJson() => {
        'ruleId': ruleId,
        'title': title,
        'category': category,
        'severity': severityLabel,
        'offset': '0x${offset.toRadixString(16)}',
        'match': match.length > 200 ? '${match.substring(0, 200)}...' : match,
        'description': description,
      };
}

class ApkComponentInfo {
  final String type; // activity, service, receiver, provider
  final String name;
  final bool exported;
  final String? permission;
  final List<String> actions;

  const ApkComponentInfo({
    required this.type,
    required this.name,
    required this.exported,
    this.permission,
    this.actions = const [],
  });
}

class ApkManifestInfo {
  final String packageName;
  final String versionName;
  final int? versionCode;
  final int? minSdk;
  final int? targetSdk;
  final int? compileSdk;
  final bool debuggable;
  final bool allowBackup;
  final bool usesCleartextTraffic;
  final List<String> permissions;
  final List<ApkComponentInfo> components;
  final String reconstructedXml;

  const ApkManifestInfo({
    this.packageName = '',
    this.versionName = '',
    this.versionCode,
    this.minSdk,
    this.targetSdk,
    this.compileSdk,
    this.debuggable = false,
    this.allowBackup = false,
    this.usesCleartextTraffic = false,
    this.permissions = const [],
    this.components = const [],
    this.reconstructedXml = '',
  });
}

class ApkCertificateInfo {
  final String scheme; // v1, v2, v3
  final String algorithm;
  final String sha256Fingerprint;
  final String sha1Fingerprint;
  final String subject;
  final String issuer;
  final int sizeBytes;

  const ApkCertificateInfo({
    required this.scheme,
    required this.algorithm,
    required this.sha256Fingerprint,
    this.sha1Fingerprint = '',
    this.subject = 'Unknown',
    this.issuer = 'Unknown',
    this.sizeBytes = 0,
  });
}

class ApkSignatureResult {
  final bool hasV1;
  final bool hasV2;
  final bool hasV3;
  final bool hasV4;
  final bool hasSigningBlock;
  final int signingBlockSize;
  final List<String> v1Files;
  final List<ApkCertificateInfo> certificates;
  final List<String> notes;

  const ApkSignatureResult({
    this.hasV1 = false,
    this.hasV2 = false,
    this.hasV3 = false,
    this.hasV4 = false,
    this.hasSigningBlock = false,
    this.signingBlockSize = 0,
    this.v1Files = const [],
    this.certificates = const [],
    this.notes = const [],
  });
}

class HarEntryItem {
  final String method;
  final String url;
  final String host;
  final String path;
  final int status;
  final String mimeType;
  final int size;
  final double timeMs;
  final Map<String, String> requestHeaders;
  final Map<String, String> responseHeaders;
  final String? postData;
  final String? responseBody;

  const HarEntryItem({
    required this.method,
    required this.url,
    required this.host,
    required this.path,
    required this.status,
    required this.mimeType,
    required this.size,
    required this.timeMs,
    this.requestHeaders = const {},
    this.responseHeaders = const {},
    this.postData,
    this.responseBody,
  });
}

class ArtifactTarget {
  final String path;
  final String name;
  final int size;
  final String? sourceLabel;

  const ArtifactTarget({
    required this.path,
    required this.name,
    required this.size,
    this.sourceLabel,
  });
}

class AnalysisReport {
  final String id;
  final DateTime analyzedAt;
  final String filePath;
  final String fileName;
  final int fileSize;
  final int analyzedBytes;
  final bool isSampled;
  final String formatId;
  final String formatLabel;
  final String category;
  final String magicHex;
  final String md5;
  final String sha1;
  final String sha256;
  final String sha512;
  final double overallEntropy;
  final List<double> entropyMap;
  final List<KeyValueEntry> summaryCards;
  final List<StructureSection> sections;
  final List<ArchiveMember> archiveMembers;
  final List<ExtractedString> strings;
  final List<ScanFinding> findings;
  final List<HarEntryItem> harEntries;
  final ApkManifestInfo? manifest;
  final ApkSignatureResult? apkSignature;
  final List<String> limitations;
  final List<String> recommendedCliCommands;
  final String engineVersion;

  const AnalysisReport({
    required this.id,
    required this.analyzedAt,
    required this.filePath,
    required this.fileName,
    required this.fileSize,
    required this.analyzedBytes,
    required this.isSampled,
    required this.formatId,
    required this.formatLabel,
    required this.category,
    required this.magicHex,
    required this.md5,
    required this.sha1,
    required this.sha256,
    required this.sha512,
    required this.overallEntropy,
    required this.entropyMap,
    required this.summaryCards,
    required this.sections,
    this.archiveMembers = const [],
    this.strings = const [],
    this.findings = const [],
    this.harEntries = const [],
    this.manifest,
    this.apkSignature,
    this.limitations = const [],
    this.recommendedCliCommands = const [],
    this.engineVersion = 'REA Mobile 1.0.0 (upstream 7.1.0)',
  });

  int get criticalCount => findings.where((f) => f.severity == FindingSeverity.critical).length;
  int get highCount => findings.where((f) => f.severity == FindingSeverity.high).length;
  int get mediumCount => findings.where((f) => f.severity == FindingSeverity.medium).length;

  Map<String, dynamic> toEvidenceJson() => {
        'schema': 'rea.mobile.evidence.v1',
        'upstreamReference': 'https://github.com/morluto/rea (v7.1.0)',
        'engine': engineVersion,
        'evidenceId': id,
        'analyzedAt': analyzedAt.toIso8601String(),
        'target': {
          'fileName': fileName,
          'fileSize': fileSize,
          'analyzedBytes': analyzedBytes,
          'sampled': isSampled,
          'formatId': formatId,
          'formatLabel': formatLabel,
          'category': category,
          'magicHex': magicHex,
          'hashes': {
            'md5': md5,
            'sha1': sha1,
            'sha256': sha256,
            'sha512': sha512,
          },
        },
        'entropy': {
          'overall': double.parse(overallEntropy.toStringAsFixed(4)),
          'packedIndicator': overallEntropy >= 7.2,
          'chunkCount': entropyMap.length,
        },
        'summary': summaryCards.map((e) => e.toJson()).toList(),
        if (manifest != null)
          'androidManifest': {
            'packageName': manifest!.packageName,
            'versionName': manifest!.versionName,
            'versionCode': manifest!.versionCode,
            'minSdk': manifest!.minSdk,
            'targetSdk': manifest!.targetSdk,
            'debuggable': manifest!.debuggable,
            'allowBackup': manifest!.allowBackup,
            'usesCleartextTraffic': manifest!.usesCleartextTraffic,
            'permissionCount': manifest!.permissions.length,
            'permissions': manifest!.permissions,
            'componentCount': manifest!.components.length,
          },
        if (apkSignature != null)
          'apkSignature': {
            'v1': apkSignature!.hasV1,
            'v2': apkSignature!.hasV2,
            'v3': apkSignature!.hasV3,
            'v4': apkSignature!.hasV4,
            'certificates': apkSignature!.certificates
                .map((c) => {
                      'scheme': c.scheme,
                      'algorithm': c.algorithm,
                      'sha256': c.sha256Fingerprint,
                      'subject': c.subject,
                      'issuer': c.issuer,
                    })
                .toList(),
          },
        'sections': sections.map((s) => s.toJson()).toList(),
        'securityFindings': findings.map((f) => f.toJson()).toList(),
        'stringSampleCount': strings.length,
        'archiveMemberCount': archiveMembers.length,
        'harEntryCount': harEntries.length,
        'limitations': limitations,
        'recommendedDesktopCommands': recommendedCliCommands,
      };

  String toMarkdownReport() {
    final buf = StringBuffer();
    buf.writeln('# REA Mobile Evidence Report: $fileName');
    buf.writeln();
    buf.writeln('- **Format**: $formatLabel (`$formatId`)');
    buf.writeln('- **Size**: $fileSize bytes${isSampled ? ' (analyzed first $analyzedBytes bytes)' : ''}');
    buf.writeln('- **SHA-256**: `$sha256`');
    buf.writeln('- **MD5**: `$md5`');
    buf.writeln('- **Entropy**: ${overallEntropy.toStringAsFixed(3)} bits/byte${overallEntropy >= 7.2 ? ' (High — possibly packed/compressed/encrypted)' : ''}');
    buf.writeln('- **Analyzed At**: ${analyzedAt.toIso8601String()}');
    buf.writeln('- **Engine**: $engineVersion');
    buf.writeln();

    if (summaryCards.isNotEmpty) {
      buf.writeln('## Summary');
      for (final kv in summaryCards) {
        buf.writeln('- **${kv.key}**: ${kv.value}');
      }
      buf.writeln();
    }

    if (findings.isNotEmpty) {
      buf.writeln('## Security & IOC Findings (${findings.length})');
      for (final f in findings.take(50)) {
        buf.writeln('- **[${f.severityLabel}] ${f.title}** (`0x${f.offset.toRadixString(16)}`): `${f.match}`');
      }
      buf.writeln();
    }

    for (final s in sections.take(12)) {
      buf.writeln('## ${s.title}');
      for (final kv in s.entries.take(40)) {
        buf.writeln('- **${kv.key}**: ${kv.value}');
      }
      buf.writeln();
    }

    if (limitations.isNotEmpty) {
      buf.writeln('## Limitations');
      for (final l in limitations) {
        buf.writeln('- $l');
      }
      buf.writeln();
    }

    if (recommendedCliCommands.isNotEmpty) {
      buf.writeln('## Desktop REA Follow-Up Commands');
      buf.writeln('```bash');
      for (final c in recommendedCliCommands) {
        buf.writeln(c);
      }
      buf.writeln('```');
    }
    return buf.toString();
  }
}

class DiffReport {
  final AnalysisReport left;
  final AnalysisReport right;
  final int sizeDelta;
  final double entropyDelta;
  final double byteSimilarityPercent;
  final int sampledBytesCompared;
  final int firstDiffOffset;
  final List<String> addedStrings;
  final List<String> removedStrings;
  final List<String> addedPermissions;
  final List<String> removedPermissions;
  final List<String> addedMembers;
  final List<String> removedMembers;
  final List<int> diffHeatmap; // 0..100 change percent across 64 chunks

  const DiffReport({
    required this.left,
    required this.right,
    required this.sizeDelta,
    required this.entropyDelta,
    required this.byteSimilarityPercent,
    required this.sampledBytesCompared,
    required this.firstDiffOffset,
    this.addedStrings = const [],
    this.removedStrings = const [],
    this.addedPermissions = const [],
    this.removedPermissions = const [],
    this.addedMembers = const [],
    this.removedMembers = const [],
    this.diffHeatmap = const [],
  });
}

class VaultRecord {
  final String id;
  final String fileName;
  final String filePath;
  final int fileSize;
  final String formatId;
  final String formatLabel;
  final String sha256;
  final double entropy;
  final int findingsCount;
  final DateTime savedAt;
  final String notes;
  final List<String> tags;
  final Map<String, dynamic> evidenceJson;

  const VaultRecord({
    required this.id,
    required this.fileName,
    required this.filePath,
    required this.fileSize,
    required this.formatId,
    required this.formatLabel,
    required this.sha256,
    required this.entropy,
    required this.findingsCount,
    required this.savedAt,
    this.notes = '',
    this.tags = const [],
    required this.evidenceJson,
  });

  VaultRecord copyWith({String? notes, List<String>? tags}) => VaultRecord(
        id: id,
        fileName: fileName,
        filePath: filePath,
        fileSize: fileSize,
        formatId: formatId,
        formatLabel: formatLabel,
        sha256: sha256,
        entropy: entropy,
        findingsCount: findingsCount,
        savedAt: savedAt,
        notes: notes ?? this.notes,
        tags: tags ?? this.tags,
        evidenceJson: evidenceJson,
      );

  Map<String, dynamic> toJson() => {
        'id': id,
        'fileName': fileName,
        'filePath': filePath,
        'fileSize': fileSize,
        'formatId': formatId,
        'formatLabel': formatLabel,
        'sha256': sha256,
        'entropy': entropy,
        'findingsCount': findingsCount,
        'savedAt': savedAt.toIso8601String(),
        'notes': notes,
        'tags': tags,
        'evidenceJson': evidenceJson,
      };

  factory VaultRecord.fromJson(Map<String, dynamic> json) => VaultRecord(
        id: json['id']?.toString() ?? '',
        fileName: json['fileName']?.toString() ?? 'unknown',
        filePath: json['filePath']?.toString() ?? '',
        fileSize: (json['fileSize'] as num?)?.toInt() ?? 0,
        formatId: json['formatId']?.toString() ?? 'binary',
        formatLabel: json['formatLabel']?.toString() ?? 'Binary',
        sha256: json['sha256']?.toString() ?? '',
        entropy: (json['entropy'] as num?)?.toDouble() ?? 0,
        findingsCount: (json['findingsCount'] as num?)?.toInt() ?? 0,
        savedAt: DateTime.tryParse(json['savedAt']?.toString() ?? '') ?? DateTime.now(),
        notes: json['notes']?.toString() ?? '',
        tags: (json['tags'] as List?)?.map((e) => e.toString()).toList() ?? const [],
        evidenceJson: (json['evidenceJson'] as Map?)?.cast<String, dynamic>() ?? const {},
      );
}

class InstalledAppInfo {
  final String name;
  final String packageName;
  final String versionName;
  final int versionCode;
  final String sourceDir;
  final int size;
  final int minSdk;
  final int targetSdk;
  final bool isSystem;
  final int lastUpdateTime;
  final int splitCount;
  final bool debuggable;
  final bool allowBackup;
  Uint8List? iconBytes;

  InstalledAppInfo({
    required this.name,
    required this.packageName,
    required this.versionName,
    required this.versionCode,
    required this.sourceDir,
    required this.size,
    required this.minSdk,
    required this.targetSdk,
    required this.isSystem,
    required this.lastUpdateTime,
    required this.splitCount,
    required this.debuggable,
    required this.allowBackup,
    this.iconBytes,
  });

  factory InstalledAppInfo.fromMap(Map<dynamic, dynamic> m) => InstalledAppInfo(
        name: m['name']?.toString() ?? '',
        packageName: m['packageName']?.toString() ?? '',
        versionName: m['versionName']?.toString() ?? '',
        versionCode: (m['versionCode'] as num?)?.toInt() ?? 0,
        sourceDir: m['sourceDir']?.toString() ?? '',
        size: (m['size'] as num?)?.toInt() ?? 0,
        minSdk: (m['minSdk'] as num?)?.toInt() ?? 0,
        targetSdk: (m['targetSdk'] as num?)?.toInt() ?? 0,
        isSystem: m['isSystem'] == true,
        lastUpdateTime: (m['lastUpdateTime'] as num?)?.toInt() ?? 0,
        splitCount: (m['splitCount'] as num?)?.toInt() ?? 0,
        debuggable: m['debuggable'] == true,
        allowBackup: m['allowBackup'] == true,
      );
}

class CatalogTool {
  final String name;
  final String family;
  final String tier; // on_device, hybrid, remote_bridge
  final String description;
  final String cliCommand;

  const CatalogTool({
    required this.name,
    required this.family,
    required this.tier,
    required this.description,
    required this.cliCommand,
  });

  factory CatalogTool.fromJson(Map<String, dynamic> j) => CatalogTool(
        name: j['name']?.toString() ?? '',
        family: j['family']?.toString() ?? 'artifact',
        tier: j['tier']?.toString() ?? 'remote_bridge',
        description: j['description']?.toString() ?? '',
        cliCommand: j['cliCommand']?.toString() ?? '',
      );
}

class BridgeConfig {
  final String url;
  final String token;

  const BridgeConfig({this.url = '', this.token = ''});

  Map<String, dynamic> toJson() => {'url': url, 'token': token};
  factory BridgeConfig.fromJson(Map<String, dynamic> j) => BridgeConfig(
        url: j['url']?.toString() ?? '',
        token: j['token']?.toString() ?? '',
      );
}

class AiConfig {
  final String provider; // openai, gemini, anthropic, custom
  final String endpoint;
  final String model;
  final String apiKey;

  const AiConfig({
    this.provider = 'openai',
    this.endpoint = 'https://api.openai.com/v1/chat/completions',
    this.model = 'gpt-4o-mini',
    this.apiKey = '',
  });

  Map<String, dynamic> toJson() => {
        'provider': provider,
        'endpoint': endpoint,
        'model': model,
        'apiKey': apiKey,
      };

  factory AiConfig.fromJson(Map<String, dynamic> j) => AiConfig(
        provider: j['provider']?.toString() ?? 'openai',
        endpoint: j['endpoint']?.toString() ?? 'https://api.openai.com/v1/chat/completions',
        model: j['model']?.toString() ?? 'gpt-4o-mini',
        apiKey: j['apiKey']?.toString() ?? '',
      );
}

class AppSettings {
  final bool darkMode;
  final int minStringLength;
  final int maxStrings;
  final bool autoSaveRecent;
  final BridgeConfig bridge;
  final AiConfig ai;

  const AppSettings({
    this.darkMode = true,
    this.minStringLength = 5,
    this.maxStrings = 2000,
    this.autoSaveRecent = true,
    this.bridge = const BridgeConfig(),
    this.ai = const AiConfig(),
  });

  AppSettings copyWith({
    bool? darkMode,
    int? minStringLength,
    int? maxStrings,
    bool? autoSaveRecent,
    BridgeConfig? bridge,
    AiConfig? ai,
  }) =>
      AppSettings(
        darkMode: darkMode ?? this.darkMode,
        minStringLength: minStringLength ?? this.minStringLength,
        maxStrings: maxStrings ?? this.maxStrings,
        autoSaveRecent: autoSaveRecent ?? this.autoSaveRecent,
        bridge: bridge ?? this.bridge,
        ai: ai ?? this.ai,
      );

  Map<String, dynamic> toJson() => {
        'darkMode': darkMode,
        'minStringLength': minStringLength,
        'maxStrings': maxStrings,
        'autoSaveRecent': autoSaveRecent,
        'bridge': bridge.toJson(),
        'ai': ai.toJson(),
      };

  factory AppSettings.fromJson(Map<String, dynamic> j) => AppSettings(
        darkMode: j['darkMode'] != false,
        minStringLength: (j['minStringLength'] as num?)?.toInt() ?? 5,
        maxStrings: (j['maxStrings'] as num?)?.toInt() ?? 2000,
        autoSaveRecent: j['autoSaveRecent'] != false,
        bridge: j['bridge'] is Map
            ? BridgeConfig.fromJson((j['bridge'] as Map).cast<String, dynamic>())
            : const BridgeConfig(),
        ai: j['ai'] is Map
            ? AiConfig.fromJson((j['ai'] as Map).cast<String, dynamic>())
            : const AiConfig(),
      );
}
