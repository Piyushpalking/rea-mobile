import 'dart:convert';
import 'dart:io';
import '../models/analysis_models.dart';
import 'native_bridge.dart';

class StorageService {
  static String? _baseDir;

  static Future<String> _ensureDir() async {
    if (_baseDir != null) return _baseDir!;
    final info = await NativeBridge.getAppInfo();
    final dirPath = info['filesDir']?.toString() ?? '';
    if (dirPath.isNotEmpty) {
      final d = Directory('$dirPath/rea_data');
      if (!await d.exists()) await d.create(recursive: true);
      _baseDir = d.path;
    } else {
      final d = Directory('${Directory.systemTemp.path}/rea_mobile_data');
      if (!await d.exists()) await d.create(recursive: true);
      _baseDir = d.path;
    }
    return _baseDir!;
  }

  static Future<String> getCacheExportDir() async {
    final info = await NativeBridge.getAppInfo();
    final cachePath = info['cacheDir']?.toString() ?? '';
    final d = Directory(cachePath.isNotEmpty ? '$cachePath/rea_exports' : '${Directory.systemTemp.path}/rea_exports');
    if (!await d.exists()) await d.create(recursive: true);
    return d.path;
  }

  static Future<File> writeExportFile(String fileName, String content) async {
    final dir = await getCacheExportDir();
    final safe = fileName.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
    final f = File('$dir/$safe');
    return f.writeAsString(content);
  }

  static Future<File> writeExportBytes(String fileName, List<int> bytes) async {
    final dir = await getCacheExportDir();
    final safe = fileName.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
    final f = File('$dir/$safe');
    return f.writeAsBytes(bytes);
  }

  static Future<AppSettings> loadSettings() async {
    try {
      final dir = await _ensureDir();
      final f = File('$dir/settings.json');
      if (!await f.exists()) return const AppSettings();
      final j = jsonDecode(await f.readAsString());
      if (j is Map<String, dynamic>) return AppSettings.fromJson(j);
    } catch (_) {}
    return const AppSettings();
  }

  static Future<void> saveSettings(AppSettings settings) async {
    try {
      final dir = await _ensureDir();
      final f = File('$dir/settings.json');
      await f.writeAsString(jsonEncode(settings.toJson()));
    } catch (_) {}
  }

  static Future<List<VaultRecord>> loadVault() async {
    try {
      final dir = await _ensureDir();
      final f = File('$dir/vault.json');
      if (!await f.exists()) return const [];
      final list = jsonDecode(await f.readAsString());
      if (list is List) {
        return list
            .whereType<Map>()
            .map((m) => VaultRecord.fromJson(m.cast<String, dynamic>()))
            .toList();
      }
    } catch (_) {}
    return const [];
  }

  static Future<void> saveVault(List<VaultRecord> records) async {
    try {
      final dir = await _ensureDir();
      final f = File('$dir/vault.json');
      await f.writeAsString(jsonEncode(records.take(100).map((r) => r.toJson()).toList()));
    } catch (_) {}
  }

  static Future<List<Map<String, dynamic>>> loadRecent() async {
    try {
      final dir = await _ensureDir();
      final f = File('$dir/recent.json');
      if (!await f.exists()) return const [];
      final list = jsonDecode(await f.readAsString());
      if (list is List) {
        return list.whereType<Map>().map((m) => m.cast<String, dynamic>()).toList();
      }
    } catch (_) {}
    return const [];
  }

  static Future<void> saveRecent(List<Map<String, dynamic>> items) async {
    try {
      final dir = await _ensureDir();
      final f = File('$dir/recent.json');
      await f.writeAsString(jsonEncode(items.take(30).toList()));
    } catch (_) {}
  }
}
