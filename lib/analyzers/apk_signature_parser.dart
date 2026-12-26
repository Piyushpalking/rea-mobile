import 'dart:convert';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';

class ApkSignatureParser {
  static const String _sigBlockMagic = 'APK Sig Block 42';
  static const int _v2BlockId = 0x7109871A;
  static const int _v3BlockId = 0xF05368C0;
  static const int _v31BlockId = 0x1B93AD61;

  static const Map<int, String> _sigAlgorithms = {
    0x0101: 'RSASSA-PSS with SHA2-256',
    0x0102: 'RSASSA-PSS with SHA2-512',
    0x0103: 'RSASSA-PKCS1-v1_5 with SHA2-256',
    0x0104: 'RSASSA-PKCS1-v1_5 with SHA2-512',
    0x0201: 'ECDSA with SHA2-256',
    0x0202: 'ECDSA with SHA2-512',
    0x0301: 'DSA with SHA2-256',
    0x0421: 'VERITY_RSA_PKCS1_V1_5_SHA256',
    0x0423: 'VERITY_ECDSA_SHA256',
    0x0425: 'VERITY_DSA_SHA256',
  };

  static ApkSignatureResult parse(
    Uint8List apkBytes,
    List<ArchiveMember> members,
    Uint8List? Function(String name) readMember,
  ) {
    final notes = <String>[];
    final certs = <ApkCertificateInfo>[];

    // 1. Check v1 (JAR Signing in META-INF)
    final v1Files = members
        .where((m) =>
            m.name.startsWith('META-INF/') &&
            (m.name.endsWith('.RSA') ||
                m.name.endsWith('.DSA') ||
                m.name.endsWith('.EC') ||
                m.name.endsWith('.SF') ||
                m.name == 'META-INF/MANIFEST.MF'))
        .map((m) => m.name)
        .toList();
    final hasV1Cert = v1Files.any((f) => f.endsWith('.RSA') || f.endsWith('.DSA') || f.endsWith('.EC'));
    final hasV1 = hasV1Cert && v1Files.any((f) => f.endsWith('.SF'));

    for (final certFile in v1Files.where((f) => f.endsWith('.RSA') || f.endsWith('.DSA') || f.endsWith('.EC')).take(4)) {
      final raw = readMember(certFile);
      if (raw != null && raw.isNotEmpty) {
        final sha256Hex = FormatUtils.formatFingerprint(Uint8List.fromList(sha256.convert(raw).bytes));
        final sha1Hex = FormatUtils.formatFingerprint(Uint8List.fromList(sha1.convert(raw).bytes));
        final cn = _extractReadableDn(raw);
        certs.add(
          ApkCertificateInfo(
            scheme: 'v1 (JAR)',
            algorithm: certFile.split('.').last,
            sha256Fingerprint: sha256Hex,
            sha1Fingerprint: sha1Hex,
            subject: cn.isNotEmpty ? cn : certFile,
            issuer: cn.isNotEmpty ? cn : 'PKCS#7 / CMS Signer Block',
            sizeBytes: raw.length,
          ),
        );
      }
    }

    // 2. Locate ZIP End of Central Directory (EOCD) to find Central Directory offset
    final cdOffset = _findCentralDirectoryOffset(apkBytes);
    bool hasSigningBlock = false;
    int blockSize = 0;
    bool hasV2 = false;
    bool hasV3 = false;

    if (cdOffset != null && cdOffset >= 32 && cdOffset <= apkBytes.length) {
      final r = ByteReader(apkBytes);
      final magicPos = cdOffset - 16;
      final magicStr = utf8.decode(Uint8List.sublistView(apkBytes, magicPos, cdOffset), allowMalformed: true);
      if (magicStr == _sigBlockMagic) {
        hasSigningBlock = true;
        final sizeFooter = r.u64le(cdOffset - 24);
        final blockStart = cdOffset - sizeFooter - 8;
        if (blockStart >= 0 && blockStart + 8 <= cdOffset - 24) {
          final sizeHeader = r.u64le(blockStart);
          if (sizeHeader == sizeFooter) {
            blockSize = sizeFooter + 8;
            var p = blockStart + 8;
            final pairsEnd = cdOffset - 24;
            while (p + 12 <= pairsEnd) {
              final pairLen = r.u64le(p);
              if (pairLen < 4 || p + 8 + pairLen > pairsEnd) break;
              final id = r.u32le(p + 8);
              final valStart = p + 12;
              final valLen = pairLen - 4;
              if (id == _v2BlockId) {
                hasV2 = true;
                certs.addAll(_parseV2V3Block(apkBytes, valStart, valLen, 'v2'));
              } else if (id == _v3BlockId || id == _v31BlockId) {
                hasV3 = true;
                certs.addAll(_parseV2V3Block(apkBytes, valStart, valLen, id == _v31BlockId ? 'v3.1' : 'v3'));
              }
              p += 8 + pairLen;
            }
          } else {
            notes.add('APK Signing Block header/footer size mismatch.');
          }
        }
      }
    }

    if (!hasV1 && !hasV2 && !hasV3) {
      notes.add('No v1/v2/v3 signature block detected (unsigned or truncated APK).');
    } else {
      notes.add('Certificate metadata extracted statically; full cryptographic signature verification requires apksigner/keytool.');
    }

    return ApkSignatureResult(
      hasV1: hasV1,
      hasV2: hasV2,
      hasV3: hasV3,
      hasV4: false,
      hasSigningBlock: hasSigningBlock,
      signingBlockSize: blockSize,
      v1Files: v1Files,
      certificates: certs,
      notes: notes,
    );
  }

  static int? _findCentralDirectoryOffset(Uint8List bytes) {
    final minPos = bytes.length > 65557 ? bytes.length - 65557 : 0;
    for (var i = bytes.length - 22; i >= minPos; i--) {
      if (bytes[i] == 0x50 &&
          bytes[i + 1] == 0x4B &&
          bytes[i + 2] == 0x05 &&
          bytes[i + 3] == 0x06) {
        final r = ByteReader(bytes);
        return r.u32le(i + 16);
      }
    }
    return null;
  }

  static List<ApkCertificateInfo> _parseV2V3Block(Uint8List bytes, int start, int length, String scheme) {
    final out = <ApkCertificateInfo>[];
    final r = ByteReader(bytes);
    final end = start + length;
    if (start + 4 > end) return out;
    final signersLen = r.u32le(start);
    var p = start + 4;
    final signersEnd = (p + signersLen).clamp(p, end);

    var signerIdx = 0;
    while (p + 4 <= signersEnd && signerIdx < 6) {
      final signerLen = r.u32le(p);
      p += 4;
      if (signerLen < 12 || p + signerLen > signersEnd) break;
      final signerEnd = p + signerLen;

      // signedData length-prefixed
      final signedDataLen = r.u32le(p);
      var sp = p + 4;
      final signedDataEnd = (sp + signedDataLen).clamp(sp, signerEnd);

      String algName = 'Unknown';
      // 1) Skip digests seq
      if (sp + 4 <= signedDataEnd) {
        final digestsLen = r.u32le(sp);
        sp += 4 + digestsLen;
      }
      // 2) Certificates seq
      Uint8List? firstCert;
      if (sp + 4 <= signedDataEnd) {
        final certsLen = r.u32le(sp);
        var cp = sp + 4;
        final certsEnd = (cp + certsLen).clamp(cp, signedDataEnd);
        if (cp + 4 <= certsEnd) {
          final cLen = r.u32le(cp);
          cp += 4;
          if (cLen > 0 && cp + cLen <= certsEnd) {
            firstCert = Uint8List.sublistView(bytes, cp, cp + cLen);
          }
        }
        sp = certsEnd;
      }

      // Parse signatures seq for algorithm ID after signedData
      var sigSeqPos = signedDataEnd;
      if (sigSeqPos + 4 <= signerEnd) {
        // v3 has minSdk(4) + maxSdk(4) right after signedData
        if (scheme.startsWith('v3') && sigSeqPos + 12 <= signerEnd) {
          sigSeqPos += 8;
        }
        final sigsLen = r.u32le(sigSeqPos);
        final sigEntryPos = sigSeqPos + 4;
        if (sigsLen >= 8 && sigEntryPos + 8 <= signerEnd) {
          final entryLen = r.u32le(sigEntryPos);
          if (entryLen >= 4 && sigEntryPos + 8 <= signerEnd) {
            final algId = r.u32le(sigEntryPos + 4);
            algName = _sigAlgorithms[algId] ?? 'Alg 0x${algId.toRadixString(16)}';
          }
        }
      }

      if (firstCert != null && firstCert.isNotEmpty) {
        final sha256Hex = FormatUtils.formatFingerprint(Uint8List.fromList(sha256.convert(firstCert).bytes));
        final sha1Hex = FormatUtils.formatFingerprint(Uint8List.fromList(sha1.convert(firstCert).bytes));
        final dn = _extractReadableDn(firstCert);
        out.add(
          ApkCertificateInfo(
            scheme: scheme,
            algorithm: algName,
            sha256Fingerprint: sha256Hex,
            sha1Fingerprint: sha1Hex,
            subject: dn.isNotEmpty ? dn : 'X.509 Certificate (${firstCert.length} B)',
            issuer: dn.isNotEmpty ? dn : 'APK Signing Block $scheme',
            sizeBytes: firstCert.length,
          ),
        );
      }

      p = signerEnd;
      signerIdx++;
    }
    return out;
  }

  /// Extracts readable ASN.1 PrintableString/UTF8String tokens from DER certificate (CN, O, OU, C).
  static String _extractReadableDn(Uint8List der) {
    final parts = <String>[];
    final seen = <String>{};
    for (var i = 0; i < der.length - 4; i++) {
      // OID 2.5.4.x prefix: 55 04 xx
      if (der[i] == 0x55 && der[i + 1] == 0x04) {
        final attr = der[i + 2];
        String? label;
        if (attr == 0x03) label = 'CN';
        if (attr == 0x0A) label = 'O';
        if (attr == 0x0B) label = 'OU';
        if (attr == 0x06) label = 'C';
        if (label != null && i + 5 < der.length) {
          final tag = der[i + 3];
          final len = der[i + 4];
          if ((tag == 0x0C || tag == 0x13 || tag == 0x16 || tag == 0x14) &&
              len > 0 &&
              len < 120 &&
              i + 5 + len <= der.length) {
            final val = utf8.decode(Uint8List.sublistView(der, i + 5, i + 5 + len), allowMalformed: true).trim();
            if (val.isNotEmpty && seen.add('$label=$val')) {
              parts.add('$label=$val');
            }
            if (parts.length >= 4) break;
          }
        }
      }
    }
    return parts.join(', ');
  }
}
