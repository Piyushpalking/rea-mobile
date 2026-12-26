import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';
import '../models/analysis_models.dart';
import 'analysis_engine.dart';

class DiffEngine {
  static Future<DiffReport> compareFiles(String leftPath, String leftName, String rightPath, String rightName) async {
    final left = await AnalysisEngine.analyzeFile(leftPath, displayName: leftName);
    final right = await AnalysisEngine.analyzeFile(rightPath, displayName: rightName);

    final lf = File(leftPath);
    final rf = File(rightPath);
    final maxRead = 2 * 1024 * 1024;
    final lBytes = await _readUpTo(lf, maxRead);
    final rBytes = await _readUpTo(rf, maxRead);

    return computeDiff(left, right, lBytes, rBytes);
  }

  static DiffReport computeDiff(
    AnalysisReport left,
    AnalysisReport right,
    Uint8List lBytes,
    Uint8List rBytes,
  ) {
    final maxLen = math.max(lBytes.length, rBytes.length);
    final minLen = math.min(lBytes.length, rBytes.length);
    var matching = 0;
    var firstDiff = -1;

    for (var i = 0; i < minLen; i++) {
      if (lBytes[i] == rBytes[i]) {
        matching++;
      } else if (firstDiff < 0) {
        firstDiff = i;
      }
    }
    if (firstDiff < 0 && lBytes.length != rBytes.length) {
      firstDiff = minLen;
    }

    final similarity = maxLen == 0 ? 100.0 : (matching / maxLen) * 100.0;

    // 64-chunk diff heatmap
    const chunks = 64;
    final heatmap = <int>[];
    if (maxLen > 0) {
      final chunkSz = maxLen / chunks;
      for (var c = 0; c < chunks; c++) {
        final start = (c * chunkSz).floor();
        final end = ((c + 1) * chunkSz).ceil().clamp(start + 1, maxLen);
        var diffs = 0;
        for (var i = start; i < end; i++) {
          final lb = i < lBytes.length ? lBytes[i] : -1;
          final rb = i < rBytes.length ? rBytes[i] : -1;
          if (lb != rb) diffs++;
        }
        heatmap.add(((diffs / (end - start)) * 100).round().clamp(0, 100));
      }
    }

    final lStrSet = left.strings.map((s) => s.value).toSet();
    final rStrSet = right.strings.map((s) => s.value).toSet();
    final addedStrings = rStrSet.difference(lStrSet).take(60).toList();
    final removedStrings = lStrSet.difference(rStrSet).take(60).toList();

    final lPerm = (left.manifest?.permissions ?? const []).toSet();
    final rPerm = (right.manifest?.permissions ?? const []).toSet();
    final addedPerms = rPerm.difference(lPerm).toList()..sort();
    final removedPerms = lPerm.difference(rPerm).toList()..sort();

    final lMem = left.archiveMembers.map((m) => m.name).toSet();
    final rMem = right.archiveMembers.map((m) => m.name).toSet();
    final addedMem = rMem.difference(lMem).take(60).toList();
    final removedMem = lMem.difference(rMem).take(60).toList();

    return DiffReport(
      left: left,
      right: right,
      sizeDelta: right.fileSize - left.fileSize,
      entropyDelta: right.overallEntropy - left.overallEntropy,
      byteSimilarityPercent: similarity,
      sampledBytesCompared: maxLen,
      firstDiffOffset: firstDiff,
      addedStrings: addedStrings,
      removedStrings: removedStrings,
      addedPermissions: addedPerms,
      removedPermissions: removedPerms,
      addedMembers: addedMem,
      removedMembers: removedMem,
      diffHeatmap: heatmap,
    );
  }

  static Future<Uint8List> _readUpTo(File f, int maxBytes) async {
    final len = await f.length();
    if (len <= maxBytes) return f.readAsBytes();
    final raf = await f.open();
    try {
      return await raf.read(maxBytes);
    } finally {
      await raf.close();
    }
  }
}
