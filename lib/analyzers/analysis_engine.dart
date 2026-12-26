import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';
import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import '../core/format_detector.dart';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';
import 'apk_axml_parser.dart';
import 'apk_signature_parser.dart';
import 'code_and_web_analyzers.dart';
import 'data_firmware_analyzers.dart';
import 'dex_analyzer.dart';
import 'native_analyzers.dart';
import 'strings_and_scanner.dart';

class AnalysisEngine {
  static const int maxInMemoryBytes = 32 * 1024 * 1024; // 32 MB full parse cap for mobile safety

  static Future<AnalysisReport> analyzeFile(
    String filePath, {
    String? displayName,
    int minStringLength = 5,
    int maxStrings = 2000,
  }) async {
    final file = File(filePath);
    if (!await file.exists()) {
      throw FileSystemException('Target file does not exist', filePath);
    }
    final totalSize = await file.length();
    final name = displayName ?? file.uri.pathSegments.last;

    // For very large files (e.g. >32MB APKs), read up to 32MB for fast UI/hex/strings,
    // while still computing full SHA-256/MD5/SHA-1 streaming when <= 120MB.
    final isSampled = totalSize > maxInMemoryBytes;
    final Uint8List bytes;
    if (!isSampled) {
      bytes = await file.readAsBytes();
    } else {
      final raf = await file.open();
      try {
        bytes = await raf.read(maxInMemoryBytes);
      } finally {
        await raf.close();
      }
    }

    // Streaming hashes for accuracy on huge APKs too
    String md5Hex, sha1Hex, sha256Hex, sha512Hex;
    if (!isSampled) {
      md5Hex = md5.convert(bytes).toString();
      sha1Hex = sha1.convert(bytes).toString();
      sha256Hex = sha256.convert(bytes).toString();
      sha512Hex = sha512.convert(bytes).toString();
    } else if (totalSize <= 120 * 1024 * 1024) {
      final full = await file.readAsBytes();
      md5Hex = md5.convert(full).toString();
      sha1Hex = sha1.convert(full).toString();
      sha256Hex = sha256.convert(full).toString();
      sha512Hex = sha512.convert(full).toString();
    } else {
      md5Hex = md5.convert(bytes).toString();
      sha1Hex = sha1.convert(bytes).toString();
      sha256Hex = sha256.convert(bytes).toString();
      sha512Hex = sha512.convert(bytes).toString();
    }

    return analyzeBytes(
      bytes,
      fileName: name,
      filePath: filePath,
      reportedFileSize: totalSize,
      isSampled: isSampled,
      precomputedMd5: md5Hex,
      precomputedSha1: sha1Hex,
      precomputedSha256: sha256Hex,
      precomputedSha512: sha512Hex,
      minStringLength: minStringLength,
      maxStrings: maxStrings,
    );
  }

  static AnalysisReport analyzeBytes(
    Uint8List bytes, {
    required String fileName,
    String filePath = '',
    int? reportedFileSize,
    bool isSampled = false,
    String? precomputedMd5,
    String? precomputedSha1,
    String? precomputedSha256,
    String? precomputedSha512,
    int minStringLength = 5,
    int maxStrings = 2000,
  }) {
    final totalSize = reportedFileSize ?? bytes.length;
    final detected = FormatDetector.detect(fileName, bytes);
    final magicHex = FormatUtils.bytesToHex(bytes, maxBytes: 16);
    final md5Hex = precomputedMd5 ?? md5.convert(bytes).toString();
    final sha1Hex = precomputedSha1 ?? sha1.convert(bytes).toString();
    final sha256Hex = precomputedSha256 ?? sha256.convert(bytes).toString();
    final sha512Hex = precomputedSha512 ?? sha512.convert(bytes).toString();
    final overallEntropy = FormatUtils.shannonEntropy(bytes);
    final entMap = FormatUtils.entropyMap(bytes, chunks: 96);

    final sections = <StructureSection>[];
    final archiveMembers = <ArchiveMember>[];
    final harEntries = <HarEntryItem>[];
    final summary = <KeyValueEntry>[];
    final limitations = <String>[];
    final cliCommands = <String>[];
    ApkManifestInfo? manifest;
    ApkSignatureResult? apkSig;

    if (isSampled) {
      limitations.add(
        'Artifact exceeds ${FormatUtils.formatBytes(maxInMemoryBytes)}; hex, strings, entropy, and static scan cover the first ${FormatUtils.formatBytes(bytes.length)}.',
      );
    }

    switch (detected.id) {
      case 'apk':
      case 'aab':
      case 'hap':
      case 'jar':
      case 'whl':
      case 'vsix':
      case 'nupkg':
      case 'zip':
        final zipRes = _analyzeZipOrApk(filePath, bytes, detected.id);
        sections.addAll(zipRes.sections);
        archiveMembers.addAll(zipRes.members);
        manifest = zipRes.manifest;
        apkSig = zipRes.apkSig;
        summary.addAll(zipRes.summary);
        limitations.addAll(zipRes.limitations);
        cliCommands.addAll([
          'npx -y rea-agents@latest inspect-apk-signature "$fileName" --json',
          'npx -y rea-agents@latest inspect-android-package "$fileName" --json',
          'npx -y rea-agents@latest decode-android-resources "$fileName" --json',
        ]);
        break;

      case 'axml':
        manifest = ApkAxmlParser.parse(bytes);
        if (manifest != null) {
          sections.addAll(_manifestSections(manifest));
          summary.add(KeyValueEntry(key: 'Package', value: manifest.packageName.isEmpty ? 'N/A' : manifest.packageName));
          summary.add(KeyValueEntry(key: 'Permissions', value: '${manifest.permissions.length}'));
        }
        break;

      case 'dex':
        final dex = DexAnalyzer.parseHeader(bytes);
        if (dex != null) {
          sections.addAll(DexAnalyzer.toSections(dex));
          summary.add(KeyValueEntry(key: 'DEX Version', value: 'v${dex.version}', badge: 'DEX'));
          summary.add(KeyValueEntry(key: 'Classes / Methods', value: '${dex.classCount} / ${dex.methodCount}'));
        }
        cliCommands.add('npx -y rea-agents@latest inspect-android-package "$fileName" --json');
        break;

      case 'elf':
      case 'elf_so':
      case 'elf_ko':
        final elfSections = NativeAnalyzers.analyzeElf(bytes);
        sections.addAll(elfSections);
        if (elfSections.isNotEmpty) {
          for (final kv in elfSections.first.entries.take(3)) {
            summary.add(kv);
          }
        }
        cliCommands.addAll([
          'npx -y rea-agents@latest inspect-binary-hardening "$fileName" --json',
          'npx -y rea-agents@latest inspect-elf-dependencies "$fileName" --json',
          'npx -y rea-agents@latest inspect-elf-notes "$fileName" --json',
        ]);
        limitations.add('Full pseudocode decompilation (Ghidra/IDA/Hopper/Kuna) requires connecting to a desktop REA Bridge.');
        break;

      case 'pe':
        final peSections = NativeAnalyzers.analyzePe(bytes);
        sections.addAll(peSections);
        if (peSections.isNotEmpty) {
          for (final kv in peSections.first.entries.take(3)) {
            summary.add(kv);
          }
        }
        cliCommands.addAll([
          'npx -y rea-agents@latest inspect-pe-imports "$fileName" --json',
          'npx -y rea-agents@latest inspect-pe-certificates "$fileName" --json',
          'npx -y rea-agents@latest inspect-pe-load-config "$fileName" --json',
        ]);
        limitations.add('Full native decompilation requires connecting to a desktop REA Bridge.');
        break;

      case 'macho':
      case 'macho_fat':
        final mSections = NativeAnalyzers.analyzeMachO(bytes);
        sections.addAll(mSections);
        if (mSections.isNotEmpty) {
          summary.addAll(mSections.first.entries.take(3));
        }
        cliCommands.add('npx -y rea-agents@latest inspect-artifact "$fileName" --json');
        break;

      case 'wasm':
        sections.addAll(CodeAndWebAnalyzers.analyzeWasm(bytes));
        cliCommands.add('npx -y rea-agents@latest inspect-wasm-module "$fileName" --json');
        break;

      case 'evm':
      case 'evm_hex':
        sections.addAll(CodeAndWebAnalyzers.analyzeEvm(bytes, isHexText: detected.id == 'evm_hex'));
        cliCommands.add('npx -y rea-agents@latest decode-solidity-abi-payload "$fileName" --json');
        break;

      case 'jvm_class':
        sections.addAll(CodeAndWebAnalyzers.analyzeJvmClass(bytes));
        cliCommands.add('npx -y rea-agents@latest decompile-jvm-artifact "$fileName" --json');
        break;

      case 'har':
        final harRes = CodeAndWebAnalyzers.analyzeHar(bytes);
        sections.addAll(harRes.sections);
        harEntries.addAll(harRes.entries);
        summary.add(KeyValueEntry(key: 'HTTP Requests', value: '${harEntries.length}'));
        cliCommands.add('npx -y rea-agents@latest inspect-artifact "$fileName" --json');
        break;

      case 'javascript':
      case 'html':
      case 'sourcemap':
        sections.addAll(CodeAndWebAnalyzers.analyzeJavaScript(bytes, formatId: detected.id));
        cliCommands.add('npx -y rea-agents@latest analyze-javascript-application "$fileName" --json');
        break;

      case 'json':
      case 'ips':
        sections.addAll(CodeAndWebAnalyzers.analyzeJsonOrIps(bytes, isIps: detected.id == 'ips'));
        break;

      case 'sqlite':
        sections.addAll(DataFirmwareAnalyzers.analyzeSqlite(bytes));
        break;

      case 'gguf':
        sections.addAll(DataFirmwareAnalyzers.analyzeGguf(bytes));
        break;

      case 'safetensors':
        sections.addAll(DataFirmwareAnalyzers.analyzeSafetensors(bytes));
        break;

      case 'il2cpp':
        sections.addAll(DataFirmwareAnalyzers.analyzeIl2cpp(bytes));
        break;

      case 'godot_pck':
        sections.addAll(DataFirmwareAnalyzers.analyzeGodotPck(bytes));
        break;

      case 'swf':
        sections.addAll(DataFirmwareAnalyzers.analyzeSwf(bytes));
        break;

      case 'tar':
      case 'targz':
      case 'gzip':
        if (detected.id == 'tar' || detected.id == 'targz') {
          final tarRes = DataFirmwareAnalyzers.analyzeTar(bytes, gzipped: detected.id == 'targz');
          sections.addAll(tarRes.sections);
          archiveMembers.addAll(tarRes.members);
        } else {
          sections.add(
            StructureSection(
              title: 'GZIP Compressed File',
              iconName: 'archive',
              entries: [
                KeyValueEntry(key: 'Compressed Size', value: FormatUtils.formatBytes(bytes.length)),
                const KeyValueEntry(key: 'Header Magic', value: '1F 8B'),
              ],
            ),
          );
        }
        break;

      case 'ar':
      case 'deb':
        final arRes = DataFirmwareAnalyzers.analyzeArOrDeb(bytes, isDeb: detected.id == 'deb');
        sections.addAll(arRes.sections);
        archiveMembers.addAll(arRes.members);
        break;

      case 'android_boot':
      case 'android_dtbo':
      case 'uimage':
      case 'fdt':
      case 'uf2':
      case 'gameboy':
      case 'gba':
      case 'nds':
      case 'n64_rom':
      case 'megadrive':
      case 'switch_nro':
      case 'dds':
      case 'glb':
      case 'ktx':
      case 'pyc':
      case 'lua_chunk':
      case 'beam':
      case 'ihex':
        sections.addAll(DataFirmwareAnalyzers.analyzeRomOrFirmware(detected.id, bytes));
        break;

      default:
        sections.add(
          StructureSection(
            title: 'Generic Artifact Inspection',
            iconName: 'file',
            entries: [
              KeyValueEntry(key: 'Detected Format', value: detected.label),
              KeyValueEntry(key: 'Magic Hex (16B)', value: magicHex),
              KeyValueEntry(key: 'Entropy', value: '${overallEntropy.toStringAsFixed(3)} (${FormatUtils.entropyLabel(overallEntropy)})'),
            ],
          ),
        );
        cliCommands.add('npx -y rea-agents@latest inspect-artifact "$fileName" --json');
    }

    if (cliCommands.isEmpty) {
      cliCommands.add('npx -y rea-agents@latest inspect-artifact "$fileName" --json');
    }

    final strings = StringsAndScanner.extractStrings(
      bytes,
      minLength: minStringLength,
      maxStrings: maxStrings,
    );
    final findings = StringsAndScanner.scanFindings(bytes);

    return AnalysisReport(
      id: 'ev_${DateTime.now().millisecondsSinceEpoch}_${sha256Hex.substring(0, 8)}',
      analyzedAt: DateTime.now(),
      filePath: filePath,
      fileName: fileName,
      fileSize: totalSize,
      analyzedBytes: bytes.length,
      isSampled: isSampled,
      formatId: detected.id,
      formatLabel: detected.label,
      category: detected.category,
      magicHex: magicHex,
      md5: md5Hex,
      sha1: sha1Hex,
      sha256: sha256Hex,
      sha512: sha512Hex,
      overallEntropy: overallEntropy,
      entropyMap: entMap,
      summaryCards: summary,
      sections: sections,
      archiveMembers: archiveMembers,
      strings: strings,
      findings: findings,
      harEntries: harEntries,
      manifest: manifest,
      apkSignature: apkSig,
      limitations: limitations,
      recommendedCliCommands: cliCommands,
    );
  }

  static ({
    List<StructureSection> sections,
    List<ArchiveMember> members,
    ApkManifestInfo? manifest,
    ApkSignatureResult? apkSig,
    List<KeyValueEntry> summary,
    List<String> limitations,
  }) _analyzeZipOrApk(String filePath, Uint8List fallbackBytes, String formatId) {
    final sections = <StructureSection>[];
    final members = <ArchiveMember>[];
    final summary = <KeyValueEntry>[];
    final limitations = <String>[];
    ApkManifestInfo? manifest;
    ApkSignatureResult? apkSig;

    // Prefer full file bytes for ZIP Central Directory if file exists and <= 100 MB
    Uint8List zipBytes = fallbackBytes;
    if (filePath.isNotEmpty) {
      try {
        final f = File(filePath);
        if (f.existsSync() && f.lengthSync() <= 100 * 1024 * 1024) {
          zipBytes = f.readAsBytesSync();
        }
      } catch (_) {}
    }

    Archive? archive;
    try {
      archive = ZipDecoder().decodeBytes(zipBytes);
    } catch (e) {
      limitations.add('ZIP directory parse warning: $e');
      return (
        sections: [
          StructureSection(
            title: 'Archive Warning',
            entries: [KeyValueEntry(key: 'Decode Error', value: '$e', isWarning: true)],
          ),
        ],
        members: members,
        manifest: manifest,
        apkSig: apkSig,
        summary: summary,
        limitations: limitations,
      );
    }

    final dexFiles = <ArchiveFile>[];
    final nativeLibs = <String>[];
    final abis = <String>{};
    bool isFlutter = false;
    bool isReactNative = false;
    bool isUnity = false;
    bool isXamarin = false;
    bool isCordova = false;
    var totalUncomp = 0;

    for (final file in archive.files) {
      final sz = file.size;
      totalUncomp += sz;
      if (members.length < 1500) {
        members.add(
          ArchiveMember(
            name: file.name,
            compressedSize: file.rawContent?.length ?? sz,
            uncompressedSize: sz,
            isDirectory: !file.isFile,
            method: file.compression?.name ?? 'stored',
            crc32: file.crc32,
          ),
        );
      }
      final name = file.name;
      if (name.endsWith('.dex') && !name.contains('/')) dexFiles.add(file);
      if (name.startsWith('lib/') && name.endsWith('.so')) {
        nativeLibs.add(name);
        final parts = name.split('/');
        if (parts.length >= 2) abis.add(parts[1]);
        if (name.endsWith('libapp.so') || name.endsWith('libflutter.so')) isFlutter = true;
        if (name.endsWith('libreactnativejni.so') || name.endsWith('libhermes.so')) isReactNative = true;
        if (name.endsWith('libil2cpp.so') || name.endsWith('libunity.so')) isUnity = true;
        if (name.endsWith('libmonodroid.so')) isXamarin = true;
      }
      if (name.contains('flutter_assets/')) isFlutter = true;
      if (name.contains('index.android.bundle')) isReactNative = true;
      if (name.contains('assets/www/cordova.js')) isCordova = true;
    }

    Uint8List? readEntry(String entryName) {
      final f = archive!.findFile(entryName);
      if (f == null || !f.isFile) return null;
      final content = f.content;
      return Uint8List.fromList(content);
    }

    // Detect framework
    final frameworks = <String>[];
    if (isFlutter) frameworks.add('Flutter / Dart AOT');
    if (isReactNative) frameworks.add('React Native / Hermes');
    if (isUnity) frameworks.add('Unity / IL2CPP');
    if (isXamarin) frameworks.add('Xamarin / .NET');
    if (isCordova) frameworks.add('Cordova / Hybrid');
    final frameworkLabel = frameworks.isEmpty ? 'Native Android (Kotlin/Java)' : frameworks.join(', ');

    final isApkLike = formatId == 'apk' || formatId == 'aab' || formatId == 'hap' || archive.findFile('AndroidManifest.xml') != null;

    if (isApkLike) {
      // 1. Parse AndroidManifest.xml (binary AXML)
      final manifestBytes = readEntry('AndroidManifest.xml');
      if (manifestBytes != null) {
        manifest = ApkAxmlParser.parse(manifestBytes);
      }

      // 2. Parse APK Signatures v1/v2/v3
      apkSig = ApkSignatureParser.parse(zipBytes, members, readEntry);

      final schemes = <String>[
        if (apkSig.hasV1) 'v1',
        if (apkSig.hasV2) 'v2',
        if (apkSig.hasV3) 'v3',
      ];
      summary.add(KeyValueEntry(key: 'Framework', value: frameworkLabel, badge: isFlutter ? 'FLUTTER' : isReactNative ? 'RN' : isUnity ? 'UNITY' : null));
      if (manifest != null && manifest.packageName.isNotEmpty) {
        summary.add(KeyValueEntry(key: 'Package ID', value: manifest.packageName));
      }
      if (manifest != null && (manifest.versionName.isNotEmpty || manifest.versionCode != null)) {
        summary.add(KeyValueEntry(key: 'Version', value: '${manifest.versionName} (${manifest.versionCode ?? '?'})'));
      }
      summary.add(
        KeyValueEntry(
          key: 'APK Signing',
          value: schemes.isEmpty ? 'Unsigned / Unknown' : schemes.join(', '),
          isSuccess: schemes.isNotEmpty,
          isWarning: schemes.isEmpty,
        ),
      );

      // Add manifest sections
      if (manifest != null) {
        sections.addAll(_manifestSections(manifest));
      }

      // Add signature section
      sections.add(
        StructureSection(
          title: 'APK Signatures (v1 / v2 / v3)',
          iconName: 'security',
          entries: [
            KeyValueEntry(key: 'v1 (JAR Signing)', value: apkSig.hasV1 ? 'Present' : 'Absent', isSuccess: apkSig.hasV1),
            KeyValueEntry(key: 'v2 (APK Sig Block)', value: apkSig.hasV2 ? 'Present' : 'Absent', isSuccess: apkSig.hasV2),
            KeyValueEntry(key: 'v3 (Key Rotation)', value: apkSig.hasV3 ? 'Present' : 'Absent', isSuccess: apkSig.hasV3),
            if (apkSig.hasSigningBlock)
              KeyValueEntry(key: 'Signing Block Size', value: FormatUtils.formatBytes(apkSig.signingBlockSize)),
            for (final c in apkSig.certificates) ...[
              KeyValueEntry(key: '${c.scheme} Algorithm', value: c.algorithm, badge: c.scheme.toUpperCase()),
              KeyValueEntry(key: '${c.scheme} Subject', value: c.subject),
              KeyValueEntry(key: '${c.scheme} SHA-256', value: c.sha256Fingerprint),
            ],
          ],
          chips: apkSig.v1Files,
        ),
      );

      // Add native / framework section
      sections.add(
        StructureSection(
          title: 'Runtime & Native Libraries',
          iconName: 'memory',
          entries: [
            KeyValueEntry(key: 'Detected Stack', value: frameworkLabel),
            KeyValueEntry(key: 'ABIs', value: abis.isEmpty ? 'Pure DEX (no native .so)' : abis.toList().join(', ')),
            KeyValueEntry(key: 'Native .so Count', value: '${nativeLibs.length}'),
            KeyValueEntry(key: 'DEX Files', value: '${dexFiles.length}'),
            KeyValueEntry(key: 'Total Entries', value: '${archive.files.length} (${FormatUtils.formatBytes(totalUncomp)} uncompressed)'),
          ],
          chips: nativeLibs.take(40).toList(),
        ),
      );

      // Inspect first DEX header
      if (dexFiles.isNotEmpty) {
        dexFiles.sort((a, b) => a.name.compareTo(b.name));
        final firstDex = dexFiles.first;
        if (firstDex.size <= 20 * 1024 * 1024) {
          final dexBytes = Uint8List.fromList(firstDex.content);
          final dexSummary = DexAnalyzer.parseHeader(dexBytes);
          if (dexSummary != null) {
            sections.addAll(DexAnalyzer.toSections(dexSummary, label: firstDex.name));
          }
        }
      }

      limitations.add('Full Java/Kotlin decompilation (JADX) and resource XML decoding (Apktool) require connecting to a desktop REA Bridge.');
    } else {
      summary.add(KeyValueEntry(key: 'Entries', value: '${archive.files.length}'));
      summary.add(KeyValueEntry(key: 'Uncompressed Size', value: FormatUtils.formatBytes(totalUncomp)));
      sections.add(
        StructureSection(
          title: 'Archive Inventory (${formatId.toUpperCase()})',
          iconName: 'archive',
          entries: [
            KeyValueEntry(key: 'Total Members', value: '${archive.files.length}'),
            KeyValueEntry(key: 'Uncompressed Size', value: FormatUtils.formatBytes(totalUncomp)),
            KeyValueEntry(key: 'Ratio', value: totalUncomp > 0 ? '${((zipBytes.length / totalUncomp) * 100).toStringAsFixed(1)}%' : 'N/A'),
          ],
        ),
      );
    }

    return (
      sections: sections,
      members: members,
      manifest: manifest,
      apkSig: apkSig,
      summary: summary,
      limitations: limitations,
    );
  }

  static List<StructureSection> _manifestSections(ApkManifestInfo m) {
    final exportedComps = m.components.where((c) => c.exported).toList();
    final dangerousPerms = m.permissions.where(_isSensitivePermission).toList();

    return [
      StructureSection(
        title: 'Android Manifest Summary',
        iconName: 'android',
        entries: [
          KeyValueEntry(key: 'Package', value: m.packageName.isEmpty ? 'Unknown' : m.packageName),
          KeyValueEntry(key: 'Version', value: '${m.versionName} (code ${m.versionCode ?? '?'})'),
          KeyValueEntry(key: 'SDK Target', value: 'minSdk ${m.minSdk ?? '?'} / targetSdk ${m.targetSdk ?? '?'}${m.compileSdk != null ? ' / compileSdk ${m.compileSdk}' : ''}'),
          KeyValueEntry(
            key: 'Debuggable',
            value: m.debuggable ? 'TRUE (Security Risk!)' : 'false',
            isWarning: m.debuggable,
            isSuccess: !m.debuggable,
          ),
          KeyValueEntry(
            key: 'Allow Backup',
            value: m.allowBackup ? 'true' : 'false',
            isWarning: m.allowBackup,
          ),
          KeyValueEntry(
            key: 'Cleartext HTTP Traffic',
            value: m.usesCleartextTraffic ? 'ALLOWED (Risk)' : 'Restricted / Default',
            isWarning: m.usesCleartextTraffic,
          ),
          KeyValueEntry(key: 'Permissions', value: '${m.permissions.length} (${dangerousPerms.length} sensitive)'),
          KeyValueEntry(key: 'Components', value: '${m.components.length} (${exportedComps.length} exported)'),
        ],
      ),
      if (m.permissions.isNotEmpty)
        StructureSection(
          title: 'Permissions (${m.permissions.length})',
          subtitle: dangerousPerms.isNotEmpty ? '${dangerousPerms.length} sensitive/dangerous permission(s)' : null,
          iconName: 'security',
          chips: m.permissions.map((p) => p.replaceFirst('android.permission.', '')).toList(),
        ),
      if (exportedComps.isNotEmpty)
        StructureSection(
          title: 'Exported Components (${exportedComps.length})',
          iconName: 'layers',
          tableColumns: const ['Type', 'Name', 'Permission', 'Actions'],
          tableRows: exportedComps
              .take(80)
              .map((c) => {
                    'Type': c.type,
                    'Name': c.name,
                    'Permission': c.permission ?? 'none',
                    'Actions': c.actions.take(2).map((a) => a.split('.').last).join(', '),
                  })
              .toList(),
        ),
      if (m.reconstructedXml.isNotEmpty)
        StructureSection(
          title: 'Decoded AndroidManifest.xml',
          iconName: 'code',
          codeBlock: m.reconstructedXml.length > 8000 ? '${m.reconstructedXml.substring(0, 8000)}\n... (truncated)' : m.reconstructedXml,
          codeLanguage: 'xml',
        ),
    ];
  }

  static bool _isSensitivePermission(String p) {
    const keys = [
      'CAMERA', 'RECORD_AUDIO', 'READ_SMS', 'SEND_SMS', 'READ_CONTACTS',
      'READ_CALL_LOG', 'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION',
      'READ_EXTERNAL_STORAGE', 'MANAGE_EXTERNAL_STORAGE', 'SYSTEM_ALERT_WINDOW',
      'REQUEST_INSTALL_PACKAGES', 'BIND_ACCESSIBILITY_SERVICE', 'QUERY_ALL_PACKAGES',
    ];
    return keys.any(p.contains);
  }

  /// Extracts a single member from a ZIP/APK archive and returns its raw bytes.
  static Future<Uint8List?> extractZipMember(String archivePath, String memberName) async {
    final file = File(archivePath);
    if (!await file.exists()) return null;
    final bytes = await file.readAsBytes();
    final archive = ZipDecoder().decodeBytes(bytes);
    final entry = archive.findFile(memberName);
    if (entry == null || !entry.isFile) return null;
    return Uint8List.fromList(entry.content);
  }

  static int maxBytesCompareLimit(int a, int b) => math.min(math.max(a, b), 4 * 1024 * 1024);
}
