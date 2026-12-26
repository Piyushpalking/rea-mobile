import 'dart:convert';
import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:rea_mobile/analyzers/analysis_engine.dart';
import 'package:rea_mobile/analyzers/apk_signature_parser.dart';
import 'package:rea_mobile/analyzers/diff_engine.dart';
import 'package:rea_mobile/analyzers/strings_and_scanner.dart';
import 'package:rea_mobile/core/format_utils.dart';
import 'package:rea_mobile/main.dart';
import 'package:rea_mobile/services/sample_lab.dart';

void main() {
  group('REA Mobile Static Analyzers', () {
    test('Sample ELF64 ARM64 binary parses headers, hardening, and Go buildinfo', () {
      final bytes = SampleLab.buildSampleBytes('elf');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'daemon.elf');

      expect(report.formatId, 'elf');
      expect(report.sections.isNotEmpty, isTrue);
      final headerEntries = report.sections.first.entries.map((e) => '${e.key}=${e.value}').join(' | ');
      expect(headerEntries, contains('ARM64'));
      expect(headerEntries, contains('64-bit'));

      final hardening = report.sections[1].entries.map((e) => '${e.key}=${e.value}').join(' | ');
      expect(hardening, contains('Enabled (PT_GNU_STACK RW)'));
      expect(hardening, contains('Enabled (ET_DYN)'));
      expect(hardening, contains('Full (RELRO + BIND_NOW)'));
      expect(hardening, contains('Go buildinfo'));
      expect(report.findings.any((f) => f.ruleId == 'NET_CLEARTEXT_HTTP'), isTrue);
    });

    test('Sample PE64 Windows EXE parses mitigations and .NET CLR', () {
      final bytes = SampleLab.buildSampleBytes('pe');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'app.exe');

      expect(report.formatId, 'pe');
      final allText = report.sections.expand((s) => s.entries).map((e) => '${e.key}:${e.value}').join(' ');
      expect(allText, contains('x86_64'));
      expect(allText, contains('.NET CLR Assembly'));
      expect(allText, contains('ASLR'));
      expect(allText, contains('DEP'));
      expect(allText, contains('Control Flow Guard'));
    });

    test('Sample DEX parses version, classes, and sensitive APIs', () {
      final bytes = SampleLab.buildSampleBytes('dex');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'classes.dex');

      expect(report.formatId, 'dex');
      final joined = jsonEncode(report.toEvidenceJson());
      expect(joined, contains('035'));
      expect(joined, contains('MainActivity'));
      expect(joined, contains('DexClassLoader'));
    });

    test('Sample APK detects Flutter stack, Manifest, permissions, DEX, and members', () {
      final bytes = SampleLab.buildSampleBytes('apk');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'sample.apk');

      expect(report.formatId, 'apk');
      expect(report.manifest, isNotNull);
      expect(report.manifest!.packageName, 'com.demo.rea.sample');
      expect(report.manifest!.permissions, contains('android.permission.CAMERA'));
      expect(report.manifest!.allowBackup, isTrue);
      expect(report.manifest!.usesCleartextTraffic, isTrue);
      expect(report.archiveMembers.any((m) => m.name.contains('libapp.so')), isTrue);
      final jsonStr = jsonEncode(report.toEvidenceJson());
      expect(jsonStr, contains('Flutter / Dart AOT'));
      expect(report.toMarkdownReport(), contains('REA Mobile Evidence Report'));
    });

    test('APK Signing Block v2 detection works on synthetic block', () {
      final b = BytesBuilder();
      // Fake content before signing block
      b.add(List<int>.filled(64, 0));

      // Build v2 signer payload with cert bytes
      final cert = utf8.encode('\x30\x00\x55\x04\x03\x0C\x08TestCert');
      BytesBuilder lp(List<int> data) {
        final bb = BytesBuilder();
        final d = ByteData(4)..setUint32(0, data.length, Endian.little);
        bb.add(d.buffer.asUint8List());
        bb.add(data);
        return bb;
      }

      final digestsSeq = lp([]);
      final certsSeq = lp(lp(cert).toBytes());
      final signedData = BytesBuilder()
        ..add(digestsSeq.toBytes())
        ..add(certsSeq.toBytes())
        ..add(lp([]).toBytes());
      final sigEntry = BytesBuilder()
        ..add((ByteData(4)..setUint32(0, 0x0103, Endian.little)).buffer.asUint8List())
        ..add(lp([1, 2, 3]).toBytes());
      final signer = BytesBuilder()
        ..add(lp(signedData.toBytes()).toBytes())
        ..add(lp(lp(sigEntry.toBytes()).toBytes()).toBytes())
        ..add(lp([]).toBytes());
      final v2Val = lp(lp(signer.toBytes()).toBytes()).toBytes();

      final pairLen = 4 + v2Val.length;
      final blockPayloadLen = 8 + pairLen + 8 + 16;
      final sb = BytesBuilder();
      sb.add((ByteData(8)..setUint64(0, blockPayloadLen, Endian.little)).buffer.asUint8List());
      sb.add((ByteData(8)..setUint64(0, pairLen, Endian.little)).buffer.asUint8List());
      sb.add((ByteData(4)..setUint32(0, 0x7109871A, Endian.little)).buffer.asUint8List());
      sb.add(v2Val);
      sb.add((ByteData(8)..setUint64(0, blockPayloadLen, Endian.little)).buffer.asUint8List());
      sb.add(utf8.encode('APK Sig Block 42'));

      final cdOffset = 64 + sb.length;
      b.add(sb.toBytes());
      // Minimal EOCD pointing to cdOffset
      final eocd = Uint8List(22);
      eocd.setAll(0, [0x50, 0x4B, 0x05, 0x06]);
      ByteData.sublistView(eocd).setUint32(16, cdOffset, Endian.little);
      b.add(eocd);

      final res = ApkSignatureParser.parse(b.toBytes(), const [], (_) => null);
      expect(res.hasSigningBlock, isTrue);
      expect(res.hasV2, isTrue);
      expect(res.certificates.length, 1);
      expect(res.certificates.first.algorithm, contains('PKCS1'));
    });

    test('Sample WASM parses version, exports, and custom section', () {
      final bytes = SampleLab.buildSampleBytes('wasm');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'math.wasm');

      expect(report.formatId, 'wasm');
      final jsonStr = jsonEncode(report.toEvidenceJson());
      expect(jsonStr, contains('add (func #0)'));
      expect(jsonStr, contains('memory (mem #0)'));
      expect(jsonStr, contains('name'));
    });

    test('Sample EVM bytecode extracts ERC-20 selectors and risky opcodes', () {
      final bytes = SampleLab.buildSampleBytes('evm');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'token.evm');

      expect(report.formatId, 'evm');
      final jsonStr = jsonEncode(report.toEvidenceJson());
      expect(jsonStr, contains('transfer(address,uint256)'));
      expect(jsonStr, contains('balanceOf(address)'));
      expect(jsonStr, contains('DELEGATECALL'));
    });

    test('Sample JS / Electron extracts IPC channels, endpoints, and routes', () {
      final bytes = SampleLab.buildSampleBytes('js');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'preload.js');

      expect(report.formatId, 'javascript');
      final jsonStr = jsonEncode(report.toEvidenceJson());
      expect(jsonStr, contains('app:clipboard:write'));
      expect(jsonStr, contains('wss://stream.example.invalid/events'));
      expect(jsonStr, contains('/dashboard'));
    });

    test('Sample HAR parses requests, hosts, statuses, and bodies', () {
      final bytes = SampleLab.buildSampleBytes('har');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'session.har');

      expect(report.formatId, 'har');
      expect(report.harEntries.length, 3);
      expect(report.harEntries.first.method, 'POST');
      expect(report.harEntries.last.status, 404);
    });

    test('Sample SQLite parses header and recovers CREATE TABLE DDL', () {
      final bytes = SampleLab.buildSampleBytes('sqlite');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'app.sqlite');

      expect(report.formatId, 'sqlite');
      final jsonStr = jsonEncode(report.toEvidenceJson());
      expect(jsonStr, contains('users'));
      expect(jsonStr, contains('sessions'));
      expect(jsonStr, contains('WAL'));
    });

    test('Sample GGUF parses v3 header and KV metadata', () {
      final bytes = SampleLab.buildSampleBytes('gguf');
      final report = AnalysisEngine.analyzeBytes(bytes, fileName: 'tiny.gguf');

      expect(report.formatId, 'gguf');
      final jsonStr = jsonEncode(report.toEvidenceJson());
      expect(jsonStr, contains('llama'));
      expect(jsonStr, contains('4096'));
    });

    test('Custom hex wildcard scanner & Shannon entropy work properly', () {
      final bytes = SampleLab.buildSampleBytes('elf');
      final matches = StringsAndScanner.customScan(bytes, '7F 45 4C 46 ?? 01', isHex: true);
      expect(matches.length, 1);
      expect(matches.first.offset, 0);

      final zeros = Uint8List(256);
      expect(FormatUtils.shannonEntropy(zeros), 0.0);

      final fullRange = Uint8List.fromList(List<int>.generate(256, (i) => i));
      expect(FormatUtils.shannonEntropy(fullRange), closeTo(8.0, 0.01));
    });

    test('DiffEngine computes similarity and string deltas', () {
      final a = Uint8List.fromList(utf8.encode('hello world from REA v1.0.0'));
      final b = Uint8List.fromList(utf8.encode('hello world from REA v2.0.0 extra'));
      final ra = AnalysisEngine.analyzeBytes(a, fileName: 'a.txt');
      final rb = AnalysisEngine.analyzeBytes(b, fileName: 'b.txt');
      final diff = DiffEngine.computeDiff(ra, rb, a, b);

      expect(diff.sizeDelta, b.length - a.length);
      expect(diff.firstDiffOffset, greaterThan(0));
      expect(diff.byteSimilarityPercent, greaterThan(50));
      expect(diff.diffHeatmap.length, 64);
    });
  });

  testWidgets('ReaMobileApp renders dashboard and 5 navigation tabs without error', (tester) async {
    await tester.pumpWidget(const ReaMobileApp());
    await tester.pumpAndSettle();

    expect(find.text('REA Mobile'), findsOneWidget);
    expect(find.text('Home'), findsOneWidget);
    expect(find.text('Analyze'), findsOneWidget);
    expect(find.text('Apps'), findsOneWidget);
    expect(find.text('Vault'), findsOneWidget);
    expect(find.text('Connect'), findsOneWidget);
  });
}
