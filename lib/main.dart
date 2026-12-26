import 'dart:convert';
import 'dart:io';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'analyzers/analysis_engine.dart';
import 'models/analysis_models.dart';
import 'screens/analyze_screen.dart';
import 'screens/apps_screen.dart';
import 'screens/connect_screen.dart';
import 'screens/home_screen.dart';
import 'screens/vault_screen.dart';
import 'services/native_bridge.dart';
import 'services/sample_lab.dart';
import 'services/storage_service.dart';
import 'theme/rea_theme.dart';
import 'widgets/common_widgets.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const ReaMobileApp());
}

class ReaMobileApp extends StatefulWidget {
  const ReaMobileApp({super.key});

  @override
  State<ReaMobileApp> createState() => _ReaMobileAppState();
}

class _ReaMobileAppState extends State<ReaMobileApp> {
  final GlobalKey<ScaffoldMessengerState> _messengerKey = GlobalKey<ScaffoldMessengerState>();

  int _navIndex = 0;
  int _vaultInitialTab = 0;
  int _connectInitialTab = 0;

  AppSettings _settings = const AppSettings();
  List<VaultRecord> _vault = const [];
  List<Map<String, dynamic>> _recent = const [];
  List<CatalogTool> _catalog = const [];

  AnalysisReport? _activeReport;
  Uint8List? _activeBytes;
  bool _isAnalyzing = false;
  bool _appsVisited = false;

  @override
  void initState() {
    super.initState();
    _bootstrap();
  }

  Future<void> _bootstrap() async {
    NativeBridge.initShareListener((target) {
      _analyzeTarget(target);
    });

    final settings = await StorageService.loadSettings();
    final vault = await StorageService.loadVault();
    final recent = await StorageService.loadRecent();
    final catalog = await _loadCatalog();

    if (!mounted) return;
    setState(() {
      _settings = settings;
      _vault = vault;
      _recent = recent;
      _catalog = catalog;
    });

    // If app was launched via Share / Open-With Intent, inspect immediately
    final initial = await NativeBridge.getInitialSharedFile();
    if (initial != null && mounted) {
      await _analyzeTarget(initial);
    }
  }

  Future<List<CatalogTool>> _loadCatalog() async {
    try {
      final raw = await rootBundle.loadString('assets/rea_catalog.json');
      final j = jsonDecode(raw);
      if (j is Map && j['tools'] is List) {
        return (j['tools'] as List)
            .whereType<Map>()
            .map((m) => CatalogTool.fromJson(m.cast<String, dynamic>()))
            .toList();
      }
    } catch (_) {}
    return const [];
  }

  void _toast(String msg) {
    _messengerKey.currentState?.hideCurrentSnackBar();
    _messengerKey.currentState?.showSnackBar(
      SnackBar(content: Text(msg), duration: const Duration(seconds: 2)),
    );
  }

  Future<void> _pickAndAnalyze() async {
    final target = await NativeBridge.pickFile();
    if (target != null) {
      await _analyzeTarget(target);
    }
  }

  Future<void> _inspectSelf() async {
    final self = await NativeBridge.getSelfApk();
    if (self != null) {
      await _analyzeTarget(self);
    } else {
      await _openSample('apk');
    }
  }

  Future<void> _openSample(String sampleId) async {
    try {
      final target = await SampleLab.materialize(sampleId);
      await _analyzeTarget(target);
    } catch (e) {
      _toast('Sample failed: $e');
    }
  }

  Future<void> _analyzeTarget(ArtifactTarget target) async {
    setState(() {
      _isAnalyzing = true;
      _navIndex = 1; // Switch straight to Analyze Workbench
    });
    try {
      final report = await AnalysisEngine.analyzeFile(
        target.path,
        displayName: target.name,
        minStringLength: _settings.minStringLength,
        maxStrings: _settings.maxStrings,
      );

      // Load bounded slice for Hex viewer & custom scanner
      Uint8List? raw;
      try {
        final f = File(target.path);
        final sz = await f.length();
        const hexCap = 12 * 1024 * 1024;
        if (sz <= hexCap) {
          raw = await f.readAsBytes();
        } else {
          final raf = await f.open();
          try {
            raw = await raf.read(hexCap);
          } finally {
            await raf.close();
          }
        }
      } catch (_) {}

      final nextRecent = [
        {
          'name': report.fileName,
          'path': report.filePath,
          'size': report.fileSize,
          'formatLabel': report.formatLabel,
          'category': report.category,
          'sha256': report.sha256,
          'at': report.analyzedAt.toIso8601String(),
        },
        ..._recent.where((r) => r['sha256'] != report.sha256 || r['name'] != report.fileName),
      ].take(20).toList();

      if (_settings.autoSaveRecent) {
        await StorageService.saveRecent(nextRecent);
      }

      if (!mounted) return;
      setState(() {
        _activeReport = report;
        _activeBytes = raw;
        _recent = nextRecent;
        _isAnalyzing = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _isAnalyzing = false);
      _toast('Analysis error: $e');
    }
  }

  Future<void> _saveToVault(AnalysisReport report) async {
    final existingIdx = _vault.indexWhere((r) => r.sha256 == report.sha256 && r.fileName == report.fileName);
    final rec = VaultRecord(
      id: existingIdx >= 0 ? _vault[existingIdx].id : report.id,
      fileName: report.fileName,
      filePath: report.filePath,
      fileSize: report.fileSize,
      formatId: report.formatId,
      formatLabel: report.formatLabel,
      sha256: report.sha256,
      entropy: report.overallEntropy,
      findingsCount: report.findings.length,
      savedAt: DateTime.now(),
      notes: existingIdx >= 0 ? _vault[existingIdx].notes : '',
      tags: [report.category, report.formatId],
      evidenceJson: report.toEvidenceJson(),
    );
    final next = [rec, ..._vault.where((r) => r.id != rec.id)];
    await StorageService.saveVault(next);
    if (!mounted) return;
    setState(() => _vault = next);
    _toast('Saved "${report.fileName}" to Evidence Vault');
  }

  Future<void> _deleteVaultRecord(String id) async {
    final next = _vault.where((r) => r.id != id).toList();
    await StorageService.saveVault(next);
    if (!mounted) return;
    setState(() => _vault = next);
    _toast('Deleted record');
  }

  Future<void> _updateVaultRecord(VaultRecord updated) async {
    final next = _vault.map((r) => r.id == updated.id ? updated : r).toList();
    await StorageService.saveVault(next);
    if (!mounted) return;
    setState(() => _vault = next);
  }

  Future<void> _saveSettings(AppSettings next) async {
    await StorageService.saveSettings(next);
    if (!mounted) return;
    setState(() => _settings = next);
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'REA Mobile',
      debugShowCheckedModeBanner: false,
      scaffoldMessengerKey: _messengerKey,
      theme: ReaTheme.light(),
      darkTheme: ReaTheme.dark(),
      themeMode: _settings.darkMode ? ThemeMode.dark : ThemeMode.light,
      home: Builder(
        builder: (innerCtx) => Scaffold(
          body: IndexedStack(
            index: _navIndex,
            children: [
              HomeScreen(
                catalogCount: _catalog.length,
                vaultCount: _vault.length,
                bridgeConfigured: _settings.bridge.url.trim().isNotEmpty,
                isAnalyzing: _isAnalyzing,
                recent: _recent,
                onPickFile: _pickAndAnalyze,
                onOpenApps: () => setState(() {
                  _appsVisited = true;
                  _navIndex = 2;
                }),
                onInspectSelf: _inspectSelf,
                onOpenDiff: () => setState(() {
                  _vaultInitialTab = 1;
                  _navIndex = 3;
                }),
                onOpenBridge: () => setState(() {
                  _connectInitialTab = 0;
                  _navIndex = 4;
                }),
                onOpenSample: _openSample,
                onOpenRecent: (path, name) => _analyzeTarget(
                  ArtifactTarget(path: path, name: name, size: 0, sourceLabel: 'Recent'),
                ),
              ),
              AnalyzeScreen(
                report: _activeReport,
                rawBytes: _activeBytes,
                isAnalyzing: _isAnalyzing,
                onPickFile: _pickAndAnalyze,
                onSaveToVault: _saveToVault,
                onAskAi: () => setState(() {
                  _connectInitialTab = 1;
                  _navIndex = 4;
                }),
                onInspectExtracted: _analyzeTarget,
              ),
              _appsVisited
                  ? AppsScreen(onAnalyzeApp: _analyzeTarget)
                  : const SizedBox.shrink(),
              VaultScreen(
                records: _vault,
                initialTab: _vaultInitialTab,
                onDeleteRecord: _deleteVaultRecord,
                onUpdateRecord: _updateVaultRecord,
                onReopenFile: (path, name) async {
                  if (!File(path).existsSync()) {
                    showToast(innerCtx, 'Original file is no longer accessible.');
                    return;
                  }
                  await _analyzeTarget(ArtifactTarget(path: path, name: name, size: 0));
                },
              ),
              ConnectScreen(
                settings: _settings,
                catalog: _catalog,
                activeReport: _activeReport,
                initialTab: _connectInitialTab,
                onSaveSettings: _saveSettings,
              ),
            ],
          ),
          bottomNavigationBar: NavigationBar(
            selectedIndex: _navIndex,
            onDestinationSelected: (idx) => setState(() {
              if (idx == 2) _appsVisited = true;
              _navIndex = idx;
            }),
            destinations: const [
              NavigationDestination(icon: Icon(Icons.dashboard_outlined), selectedIcon: Icon(Icons.dashboard_rounded), label: 'Home'),
              NavigationDestination(icon: Icon(Icons.radar_outlined), selectedIcon: Icon(Icons.radar_rounded), label: 'Analyze'),
              NavigationDestination(icon: Icon(Icons.android_outlined), selectedIcon: Icon(Icons.android_rounded), label: 'Apps'),
              NavigationDestination(icon: Icon(Icons.inventory_2_outlined), selectedIcon: Icon(Icons.inventory_2_rounded), label: 'Vault'),
              NavigationDestination(icon: Icon(Icons.hub_outlined), selectedIcon: Icon(Icons.hub_rounded), label: 'Connect'),
            ],
          ),
        ),
      ),
    );
  }
}
