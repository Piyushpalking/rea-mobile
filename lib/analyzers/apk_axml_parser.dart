import 'dart:convert';
import 'dart:typed_data';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';

class ApkAxmlParser {
  static const int _resXmlType = 0x0003;
  static const int _resStringPoolType = 0x0001;
  static const int _resXmlResourceMapType = 0x0180;
  static const int _resXmlStartElementType = 0x0102;
  static const int _resXmlEndElementType = 0x0103;
  static const int _utf8Flag = 0x00000100;

  static ApkManifestInfo? parse(Uint8List bytes) {
    if (bytes.length < 16) return null;
    final r = ByteReader(bytes);
    final fileType = r.u16le(0);
    if (fileType != _resXmlType) {
      // Maybe plain-text XML manifest
      final text = utf8.decode(bytes, allowMalformed: true);
      if (text.contains('<manifest')) {
        return _parsePlainXml(text);
      }
      return null;
    }

    final headerSize = r.u16le(2);
    final totalSize = r.u32le(4);
    var pos = headerSize;
    final limit = totalSize > 0 && totalSize <= bytes.length ? totalSize : bytes.length;

    final strings = <String>[];
    String packageName = '';
    String versionName = '';
    int? versionCode;
    int? minSdk;
    int? targetSdk;
    int? compileSdk;
    bool debuggable = false;
    bool allowBackup = false;
    bool usesCleartextTraffic = false;
    final permissions = <String>{};
    final components = <ApkComponentInfo>[];

    final xmlBuf = StringBuffer();
    int depth = 0;

    // Component tracking state
    String? curCompType;
    String? curCompName;
    bool curCompExported = false;
    bool curCompHasIntentFilter = false;
    bool curCompExportedExplicit = false;
    String? curCompPerm;
    final curCompActions = <String>[];
    int curCompDepth = -1;

    String getString(int idx) {
      if (idx < 0 || idx >= strings.length) return '';
      return strings[idx];
    }

    while (pos + 8 <= limit) {
      final chunkType = r.u16le(pos);
      final chunkHeaderSize = r.u16le(pos + 2);
      final chunkSize = r.u32le(pos + 4);
      if (chunkSize < 8 || pos + chunkSize > bytes.length) break;

      if (chunkType == _resStringPoolType && chunkSize >= 28) {
        final stringCount = r.u32le(pos + 8);
        final flags = r.u32le(pos + 16);
        final stringsStart = r.u32le(pos + 20);
        final isUtf8 = (flags & _utf8Flag) != 0;
        final offsetsStart = pos + chunkHeaderSize;
        final poolDataStart = pos + stringsStart;

        for (var i = 0; i < stringCount; i++) {
          final offPos = offsetsStart + i * 4;
          if (offPos + 4 > pos + chunkSize) break;
          final strRelOff = r.u32le(offPos);
          final strPos = poolDataStart + strRelOff;
          if (strPos < 0 || strPos >= pos + chunkSize) {
            strings.add('');
            continue;
          }
          if (isUtf8) {
            strings.add(_readPoolUtf8(bytes, strPos, pos + chunkSize));
          } else {
            strings.add(_readPoolUtf16(r, strPos, pos + chunkSize));
          }
        }
      } else if (chunkType == _resXmlResourceMapType) {
        // Resource ID map — skip gracefully
      } else if (chunkType == _resXmlStartElementType && chunkSize >= 36) {
        final elemNameIdx = r.u32le(pos + 20);
        final attrStart = r.u16le(pos + 24);
        final attrSize = r.u16le(pos + 26);
        final attrCount = r.u16le(pos + 28);
        final elemName = getString(elemNameIdx);

        final attrs = <String, _AxmlAttr>{};
        final attrBase = pos + 16 + attrStart;
        final actualAttrSize = attrSize >= 20 ? attrSize : 20;

        for (var i = 0; i < attrCount; i++) {
          final ap = attrBase + i * actualAttrSize;
          if (ap + 20 > pos + chunkSize) break;
          final attrNameIdx = r.u32le(ap + 4);
          final rawValIdx = r.u32le(ap + 8);
          final valType = r.u8(ap + 15);
          final valData = r.u32le(ap + 16);
          final attrName = getString(attrNameIdx);
          final strVal = _decodeAttrValue(valType, valData, rawValIdx, getString);
          attrs[attrName] = _AxmlAttr(valType, valData, strVal);
        }

        if (xmlBuf.length < 40000) {
          final indent = '  ' * (depth.clamp(0, 12));
          xmlBuf.write('$indent<$elemName');
          for (final entry in attrs.entries) {
            xmlBuf.write(' ${entry.key}="${_xmlEsc(entry.value.text)}"');
          }
          xmlBuf.writeln('>');
        }

        switch (elemName) {
          case 'manifest':
            packageName = attrs['package']?.text ?? packageName;
            versionName = attrs['versionName']?.text ?? versionName;
            versionCode = attrs['versionCode']?.intVal ?? versionCode;
            compileSdk = attrs['compileSdkVersion']?.intVal ?? compileSdk;
            break;
          case 'uses-sdk':
            minSdk = attrs['minSdkVersion']?.intVal ?? minSdk;
            targetSdk = attrs['targetSdkVersion']?.intVal ?? targetSdk;
            break;
          case 'uses-permission':
          case 'uses-permission-sdk-23':
            final perm = attrs['name']?.text ?? '';
            if (perm.isNotEmpty) permissions.add(perm);
            break;
          case 'application':
            if (attrs['debuggable']?.boolVal == true) debuggable = true;
            if (attrs['allowBackup']?.boolVal == true) allowBackup = true;
            if (attrs['usesCleartextTraffic']?.boolVal == true) usesCleartextTraffic = true;
            break;
          case 'activity':
          case 'activity-alias':
          case 'service':
          case 'receiver':
          case 'provider':
            curCompType = elemName == 'activity-alias' ? 'activity' : elemName;
            curCompName = attrs['name']?.text ?? '';
            curCompExportedExplicit = attrs.containsKey('exported');
            curCompExported = attrs['exported']?.boolVal ?? false;
            curCompHasIntentFilter = false;
            curCompPerm = attrs['permission']?.text;
            curCompActions.clear();
            curCompDepth = depth;
            break;
          case 'intent-filter':
            if (curCompType != null) curCompHasIntentFilter = true;
            break;
          case 'action':
            if (curCompType != null) {
              final act = attrs['name']?.text ?? '';
              if (act.isNotEmpty) curCompActions.add(act);
            }
            break;
        }
        depth++;
      } else if (chunkType == _resXmlEndElementType && chunkSize >= 24) {
        depth = (depth - 1).clamp(0, 64);
        final elemName = getString(r.u32le(pos + 20));
        if (xmlBuf.length < 40000) {
          xmlBuf.writeln('${'  ' * (depth.clamp(0, 12))}</$elemName>');
        }
        if (curCompType != null && depth == curCompDepth) {
          final isExported = curCompExportedExplicit
              ? curCompExported
              : (curCompHasIntentFilter && curCompType != 'provider');
          if ((curCompName ?? '').isNotEmpty) {
            components.add(
              ApkComponentInfo(
                type: curCompType,
                name: curCompName!,
                exported: isExported,
                permission: curCompPerm,
                actions: List<String>.from(curCompActions),
              ),
            );
          }
          curCompType = null;
          curCompName = null;
          curCompDepth = -1;
          curCompActions.clear();
        }
      }

      pos += chunkSize;
    }

    return ApkManifestInfo(
      packageName: packageName,
      versionName: versionName,
      versionCode: versionCode,
      minSdk: minSdk,
      targetSdk: targetSdk,
      compileSdk: compileSdk,
      debuggable: debuggable,
      allowBackup: allowBackup,
      usesCleartextTraffic: usesCleartextTraffic,
      permissions: permissions.toList()..sort(),
      components: components,
      reconstructedXml: xmlBuf.toString().trim(),
    );
  }

  static String _readPoolUtf8(Uint8List bytes, int pos, int limit) {
    var p = pos;
    if (p >= limit) return '';
    // Skip utf16 char length (1 or 2 bytes)
    var b = bytes[p++];
    if ((b & 0x80) != 0 && p < limit) p++;
    if (p >= limit) return '';
    // Read utf8 byte length (1 or 2 bytes)
    var byteLen = bytes[p++];
    if ((byteLen & 0x80) != 0 && p < limit) {
      byteLen = ((byteLen & 0x7F) << 8) | bytes[p++];
    }
    if (byteLen <= 0 || p >= limit) return '';
    final end = (p + byteLen).clamp(p, limit);
    return utf8.decode(Uint8List.sublistView(bytes, p, end), allowMalformed: true);
  }

  static String _readPoolUtf16(ByteReader r, int pos, int limit) {
    if (pos + 2 > limit) return '';
    var p = pos;
    var charLen = r.u16le(p);
    p += 2;
    if ((charLen & 0x8000) != 0) {
      if (p + 2 > limit) return '';
      charLen = ((charLen & 0x7FFF) << 16) | r.u16le(p);
      p += 2;
    }
    if (charLen <= 0 || charLen > 65536) return '';
    final maxChars = ((limit - p) ~/ 2).clamp(0, charLen);
    return r.readUtf16LeAt(p, maxChars);
  }

  static String _decodeAttrValue(int type, int data, int rawStrIdx, String Function(int) getString) {
    if (type == 0x03) {
      return getString(data);
    }
    if (rawStrIdx != 0xFFFFFFFF) {
      final s = getString(rawStrIdx);
      if (s.isNotEmpty) return s;
    }
    switch (type) {
      case 0x10: // INT_DEC
        return data.toSigned(32).toString();
      case 0x11: // INT_HEX
        return '0x${data.toRadixString(16)}';
      case 0x12: // INT_BOOLEAN
        return data != 0 ? 'true' : 'false';
      case 0x01: // REFERENCE
        return '@0x${data.toRadixString(16).padLeft(8, '0')}';
      case 0x02: // ATTRIBUTE
        return '?0x${data.toRadixString(16).padLeft(8, '0')}';
      default:
        return '0x${data.toRadixString(16)}';
    }
  }

  static ApkManifestInfo _parsePlainXml(String xml) {
    String? attr(String name) {
      final m = RegExp('$name="([^"]*)"').firstMatch(xml);
      return m?.group(1);
    }

    final perms = RegExp(r'uses-permission[^>]*android:name="([^"]+)"')
        .allMatches(xml)
        .map((m) => m.group(1)!)
        .toSet()
        .toList()
      ..sort();

    return ApkManifestInfo(
      packageName: attr('package') ?? '',
      versionName: attr('android:versionName') ?? '',
      versionCode: int.tryParse(attr('android:versionCode') ?? ''),
      minSdk: int.tryParse(attr('android:minSdkVersion') ?? ''),
      targetSdk: int.tryParse(attr('android:targetSdkVersion') ?? ''),
      debuggable: xml.contains('android:debuggable="true"'),
      allowBackup: xml.contains('android:allowBackup="true"'),
      usesCleartextTraffic: xml.contains('android:usesCleartextTraffic="true"'),
      permissions: perms,
      reconstructedXml: xml.length > 40000 ? xml.substring(0, 40000) : xml,
    );
  }

  static String _xmlEsc(String s) => s
      .replaceAll('&', '&amp;')
      .replaceAll('"', '&quot;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;');
}

class _AxmlAttr {
  final int type;
  final int data;
  final String text;
  const _AxmlAttr(this.type, this.data, this.text);

  int? get intVal => (type == 0x10 || type == 0x11) ? data.toSigned(32) : int.tryParse(text);
  bool get boolVal => text == 'true' || (type == 0x12 && data != 0);
}
