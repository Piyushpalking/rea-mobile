import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

class ByteReader {
  final Uint8List bytes;
  final ByteData _view;
  int offset = 0;

  ByteReader(this.bytes) : _view = ByteData.sublistView(bytes);

  int get length => bytes.length;
  int get remaining => math.max(0, bytes.length - offset);
  bool has(int count, [int? at]) {
    final pos = at ?? offset;
    return pos >= 0 && pos + count <= bytes.length;
  }

  int u8([int? at]) {
    final pos = at ?? offset;
    if (pos < 0 || pos >= bytes.length) return 0;
    if (at == null) offset++;
    return bytes[pos];
  }

  int u16le([int? at]) {
    final pos = at ?? offset;
    if (!has(2, pos)) return 0;
    if (at == null) offset += 2;
    return _view.getUint16(pos, Endian.little);
  }

  int u16be([int? at]) {
    final pos = at ?? offset;
    if (!has(2, pos)) return 0;
    if (at == null) offset += 2;
    return _view.getUint16(pos, Endian.big);
  }

  int u32le([int? at]) {
    final pos = at ?? offset;
    if (!has(4, pos)) return 0;
    if (at == null) offset += 4;
    return _view.getUint32(pos, Endian.little);
  }

  int u32be([int? at]) {
    final pos = at ?? offset;
    if (!has(4, pos)) return 0;
    if (at == null) offset += 4;
    return _view.getUint32(pos, Endian.big);
  }

  int i32le([int? at]) {
    final pos = at ?? offset;
    if (!has(4, pos)) return 0;
    if (at == null) offset += 4;
    return _view.getInt32(pos, Endian.little);
  }

  int u64le([int? at]) {
    final pos = at ?? offset;
    if (!has(8, pos)) return 0;
    if (at == null) offset += 8;
    return _view.getUint64(pos, Endian.little);
  }

  int u64be([int? at]) {
    final pos = at ?? offset;
    if (!has(8, pos)) return 0;
    if (at == null) offset += 8;
    return _view.getUint64(pos, Endian.big);
  }

  int u16(bool littleEndian, [int? at]) => littleEndian ? u16le(at) : u16be(at);
  int u32(bool littleEndian, [int? at]) => littleEndian ? u32le(at) : u32be(at);
  int u64(bool littleEndian, [int? at]) => littleEndian ? u64le(at) : u64be(at);

  Uint8List slice(int start, int length) {
    if (start < 0 || start >= bytes.length || length <= 0) return Uint8List(0);
    final end = math.min(bytes.length, start + length);
    return Uint8List.sublistView(bytes, start, end);
  }

  String ascii(int start, int length) {
    final s = slice(start, length);
    final buf = StringBuffer();
    for (final b in s) {
      if (b == 0) break;
      buf.writeCharCode(b >= 32 && b < 127 ? b : 0x2E);
    }
    return buf.toString();
  }

  String utf8Safe(int start, int length) {
    final s = slice(start, length);
    return utf8.decode(s, allowMalformed: true);
  }

  String cString(int start, {int maxLen = 256}) {
    if (start < 0 || start >= bytes.length) return '';
    final end = math.min(bytes.length, start + maxLen);
    var i = start;
    while (i < end && bytes[i] != 0) {
      i++;
    }
    return utf8.decode(Uint8List.sublistView(bytes, start, i), allowMalformed: true);
  }

  int readUleb128() {
    var result = 0;
    var shift = 0;
    while (offset < bytes.length && shift < 63) {
      final b = bytes[offset++];
      result |= (b & 0x7F) << shift;
      if ((b & 0x80) == 0) break;
      shift += 7;
    }
    return result;
  }

  String readUtf16LeAt(int pos, int charCount) {
    final buf = StringBuffer();
    for (var i = 0; i < charCount; i++) {
      final p = pos + i * 2;
      if (!has(2, p)) break;
      final code = u16le(p);
      if (code == 0) break;
      buf.writeCharCode(code);
    }
    return buf.toString();
  }
}

class FormatUtils {
  static String formatBytes(int bytes) {
    if (bytes < 0) return '-${formatBytes(-bytes)}';
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    if (bytes < 1024 * 1024 * 1024) return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB';
    return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
  }

  static String toHex(int value, {int pad = 8, bool prefix = true}) {
    final h = value.toRadixString(16).toUpperCase().padLeft(pad, '0');
    return prefix ? '0x$h' : h;
  }

  static String bytesToHex(Uint8List data, {int maxBytes = 16, String sep = ' '}) {
    final n = math.min(data.length, maxBytes);
    final buf = StringBuffer();
    for (var i = 0; i < n; i++) {
      if (i > 0) buf.write(sep);
      buf.write(data[i].toRadixString(16).toUpperCase().padLeft(2, '0'));
    }
    return buf.toString();
  }

  static String formatFingerprint(Uint8List digest) {
    final buf = StringBuffer();
    for (var i = 0; i < digest.length; i++) {
      if (i > 0) buf.write(':');
      buf.write(digest[i].toRadixString(16).toUpperCase().padLeft(2, '0'));
    }
    return buf.toString();
  }

  static double shannonEntropy(Uint8List data, [int start = 0, int? end]) {
    final s = math.max(0, start);
    final e = math.min(data.length, end ?? data.length);
    final len = e - s;
    if (len <= 0) return 0.0;
    final counts = List<int>.filled(256, 0);
    for (var i = s; i < e; i++) {
      counts[data[i]]++;
    }
    var entropy = 0.0;
    for (final c in counts) {
      if (c == 0) continue;
      final p = c / len;
      entropy -= p * (math.log(p) / math.ln2);
    }
    return entropy;
  }

  static List<double> entropyMap(Uint8List data, {int chunks = 96}) {
    if (data.isEmpty) return const [];
    final actualChunks = math.min(chunks, data.length);
    final chunkSize = data.length / actualChunks;
    final out = <double>[];
    for (var i = 0; i < actualChunks; i++) {
      final start = (i * chunkSize).floor();
      final end = ((i + 1) * chunkSize).ceil().clamp(start + 1, data.length);
      out.add(shannonEntropy(data, start, end));
    }
    return out;
  }

  static String entropyLabel(double e) {
    if (e < 2.0) return 'Very Low (Sparse/Zero-filled)';
    if (e < 4.5) return 'Low (Plain Text/Markup)';
    if (e < 6.2) return 'Normal (Code/Structured)';
    if (e < 7.2) return 'Elevated (Dense/Assets)';
    return 'High (Packed/Compressed/Encrypted)';
  }

  static String formatTimestamp(int unixSeconds) {
    if (unixSeconds <= 0) return 'Unknown';
    try {
      final dt = DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000, isUtc: true);
      return '${dt.year}-${dt.month.toString().padLeft(2, '0')}-${dt.day.toString().padLeft(2, '0')} '
          '${dt.hour.toString().padLeft(2, '0')}:${dt.minute.toString().padLeft(2, '0')} UTC';
    } catch (_) {
      return unixSeconds.toString();
    }
  }

  static String formatRelativeDate(DateTime dt) {
    final diff = DateTime.now().difference(dt);
    if (diff.inSeconds < 60) return 'just now';
    if (diff.inMinutes < 60) return '${diff.inMinutes}m ago';
    if (diff.inHours < 24) return '${diff.inHours}h ago';
    if (diff.inDays < 7) return '${diff.inDays}d ago';
    return '${dt.year}-${dt.month.toString().padLeft(2, '0')}-${dt.day.toString().padLeft(2, '0')}';
  }
}
