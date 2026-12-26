import 'package:flutter/services.dart';
import '../models/analysis_models.dart';

class NativeBridge {
  static const MethodChannel _channel = MethodChannel('com.reamobile.rea/native');
  static Function(ArtifactTarget target)? onSharedFileReceived;

  static void initShareListener(Function(ArtifactTarget target) listener) {
    onSharedFileReceived = listener;
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onSharedFile' && call.arguments is Map) {
        final m = call.arguments as Map;
        final path = m['path']?.toString() ?? '';
        if (path.isNotEmpty) {
          onSharedFileReceived?.call(
            ArtifactTarget(
              path: path,
              name: m['name']?.toString() ?? 'shared.bin',
              size: (m['size'] as num?)?.toInt() ?? 0,
              sourceLabel: 'Share Intent',
            ),
          );
        }
      }
    });
  }

  static Future<ArtifactTarget?> getInitialSharedFile() async {
    try {
      final res = await _channel.invokeMethod('getInitialSharedFile');
      if (res is Map && res['path'] != null) {
        return ArtifactTarget(
          path: res['path'].toString(),
          name: res['name']?.toString() ?? 'shared.bin',
          size: (res['size'] as num?)?.toInt() ?? 0,
          sourceLabel: 'Share Intent',
        );
      }
    } catch (_) {}
    return null;
  }

  static Future<ArtifactTarget?> pickFile({bool secondary = false}) async {
    try {
      final res = await _channel.invokeMethod('pickFile', {'secondary': secondary});
      if (res is Map && res['path'] != null) {
        return ArtifactTarget(
          path: res['path'].toString(),
          name: res['name']?.toString() ?? 'target.bin',
          size: (res['size'] as num?)?.toInt() ?? 0,
          sourceLabel: 'Device Storage',
        );
      }
    } catch (_) {}
    return null;
  }

  static Future<ArtifactTarget?> getSelfApk() async {
    try {
      final res = await _channel.invokeMethod('getSelfApkPath');
      if (res is Map && res['path'] != null) {
        return ArtifactTarget(
          path: res['path'].toString(),
          name: res['name']?.toString() ?? 'REA-Mobile.apk',
          size: (res['size'] as num?)?.toInt() ?? 0,
          sourceLabel: 'Self Inspect',
        );
      }
    } catch (_) {}
    return null;
  }

  static Future<Map<String, dynamic>> getAppInfo() async {
    try {
      final res = await _channel.invokeMethod('getAppInfo');
      if (res is Map) return res.cast<String, dynamic>();
    } catch (_) {}
    return {
      'packageName': 'com.reamobile.rea_mobile',
      'versionName': '1.0.0',
      'deviceModel': 'Android Device',
      'abi': 'arm64-v8a',
      'filesDir': '',
      'cacheDir': '',
    };
  }

  static Future<List<InstalledAppInfo>> getInstalledApps() async {
    try {
      final res = await _channel.invokeMethod('getInstalledApps');
      if (res is List) {
        return res
            .whereType<Map>()
            .map((m) => InstalledAppInfo.fromMap(m))
            .toList();
      }
    } catch (_) {}
    return const [];
  }

  static Future<Uint8List?> getAppIcon(String packageName) async {
    try {
      final res = await _channel.invokeMethod('getAppIcon', {'packageName': packageName});
      if (res is Uint8List) return res;
    } catch (_) {}
    return null;
  }

  static Future<bool> shareFile(String path, {String mimeType = 'application/octet-stream', String title = 'Share via REA Mobile'}) async {
    try {
      final res = await _channel.invokeMethod('shareFile', {
        'path': path,
        'mimeType': mimeType,
        'title': title,
      });
      return res == true;
    } catch (_) {
      return false;
    }
  }

  static Future<String?> saveToDownloads(String srcPath, String fileName, {String mimeType = 'application/octet-stream'}) async {
    try {
      final res = await _channel.invokeMethod('saveToDownloads', {
        'path': srcPath,
        'fileName': fileName,
        'mimeType': mimeType,
      });
      return res?.toString();
    } catch (_) {
      return null;
    }
  }

  static Future<bool> clearCache() async {
    try {
      final res = await _channel.invokeMethod('clearCache');
      return res == true;
    } catch (_) {
      return false;
    }
  }
}
