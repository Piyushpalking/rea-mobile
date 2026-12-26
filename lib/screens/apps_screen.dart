import 'dart:typed_data';
import 'package:material_ui/material_ui.dart';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';
import '../services/native_bridge.dart';
import '../theme/rea_theme.dart';
import '../widgets/common_widgets.dart';

class AppsScreen extends StatefulWidget {
  final Future<void> Function(ArtifactTarget target) onAnalyzeApp;

  const AppsScreen({super.key, required this.onAnalyzeApp});

  @override
  State<AppsScreen> createState() => _AppsScreenState();
}

class _AppsScreenState extends State<AppsScreen> {
  List<InstalledAppInfo> _apps = [];
  bool _loading = true;
  bool _showSystem = false;
  String _query = '';
  String _sortBy = 'name'; // name, size, updated
  final Map<String, Uint8List?> _iconCache = {};

  @override
  void initState() {
    super.initState();
    _loadApps();
  }

  Future<void> _loadApps() async {
    setState(() => _loading = true);
    final list = await NativeBridge.getInstalledApps();
    if (!mounted) return;
    setState(() {
      _apps = list;
      _loading = false;
    });
  }

  Future<Uint8List?> _loadIcon(String pkg) {
    if (_iconCache.containsKey(pkg)) return Future.value(_iconCache[pkg]);
    return NativeBridge.getAppIcon(pkg).then((bytes) {
      _iconCache[pkg] = bytes;
      return bytes;
    });
  }

  List<InstalledAppInfo> get _filtered {
    final q = _query.trim().toLowerCase();
    final list = _apps.where((a) {
      if (!_showSystem && a.isSystem) return false;
      if (q.isEmpty) return true;
      return a.name.toLowerCase().contains(q) || a.packageName.toLowerCase().contains(q);
    }).toList();

    switch (_sortBy) {
      case 'size':
        list.sort((a, b) => b.size.compareTo(a.size));
        break;
      case 'updated':
        list.sort((a, b) => b.lastUpdateTime.compareTo(a.lastUpdateTime));
        break;
      default:
        list.sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));
    }
    return list;
  }

  @override
  Widget build(BuildContext context) {
    final list = _filtered;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Installed Apps', style: TextStyle(fontWeight: FontWeight.w800)),
        actions: [
          PopupMenuButton<String>(
            icon: const Icon(Icons.sort_rounded),
            onSelected: (v) => setState(() => _sortBy = v),
            itemBuilder: (_) => const [
              PopupMenuItem(value: 'name', child: Text('Sort by Name')),
              PopupMenuItem(value: 'size', child: Text('Sort by APK Size')),
              PopupMenuItem(value: 'updated', child: Text('Sort by Last Updated')),
            ],
          ),
          IconButton(icon: const Icon(Icons.refresh_rounded), onPressed: _loadApps),
        ],
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 4, 16, 8),
            child: Column(
              children: [
                TextField(
                  decoration: const InputDecoration(
                    hintText: 'Search app name or package ID...',
                    prefixIcon: Icon(Icons.search_rounded),
                  ),
                  onChanged: (v) => setState(() => _query = v),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    FilterChip(
                      label: Text(_showSystem ? 'All Apps (${_apps.length})' : 'User Apps'),
                      selected: _showSystem,
                      onSelected: (v) => setState(() => _showSystem = v),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      '${list.length} shown',
                      style: TextStyle(fontSize: 12, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.6)),
                    ),
                  ],
                ),
              ],
            ),
          ),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : list.isEmpty
                    ? Center(
                        child: Padding(
                          padding: const EdgeInsets.all(24),
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.android_rounded, size: 48, color: ReaColors.textMutedDark),
                              const SizedBox(height: 10),
                              const Text(
                                'No apps matched or package query unavailable on this platform.',
                                textAlign: TextAlign.center,
                              ),
                              const SizedBox(height: 8),
                              FilledButton.icon(
                                onPressed: _loadApps,
                                icon: const Icon(Icons.refresh_rounded),
                                label: const Text('Retry'),
                              ),
                            ],
                          ),
                        ),
                      )
                    : ListView.builder(
                        padding: const EdgeInsets.fromLTRB(16, 0, 16, 20),
                        itemCount: list.length,
                        itemBuilder: (context, idx) {
                          final app = list[idx];
                          return Card(
                            margin: const EdgeInsets.only(bottom: 8),
                            child: ListTile(
                              contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                              leading: FutureBuilder<Uint8List?>(
                                future: _loadIcon(app.packageName),
                                builder: (context, snap) {
                                  if (snap.data != null && snap.data!.isNotEmpty) {
                                    return ClipRRect(
                                      borderRadius: BorderRadius.circular(10),
                                      child: Image.memory(snap.data!, width: 42, height: 42, fit: BoxFit.cover),
                                    );
                                  }
                                  return Container(
                                    width: 42,
                                    height: 42,
                                    decoration: BoxDecoration(
                                      color: ReaColors.emerald.withValues(alpha: 0.14),
                                      borderRadius: BorderRadius.circular(10),
                                    ),
                                    child: const Icon(Icons.android_rounded, color: ReaColors.emerald),
                                  );
                                },
                              ),
                              title: Row(
                                children: [
                                  Expanded(
                                    child: Text(
                                      app.name,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14),
                                    ),
                                  ),
                                  if (app.debuggable) const ReaPill(text: 'DEBUG', color: ReaColors.rose),
                                ],
                              ),
                              subtitle: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    app.packageName,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
                                  ),
                                  const SizedBox(height: 3),
                                  Text(
                                    'v${app.versionName} • ${FormatUtils.formatBytes(app.size)} • API ${app.minSdk}-${app.targetSdk}'
                                    '${app.splitCount > 0 ? ' • +${app.splitCount} splits' : ''}',
                                    style: TextStyle(fontSize: 11, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.6)),
                                  ),
                                ],
                              ),
                              trailing: PopupMenuButton<String>(
                                onSelected: (action) async {
                                  if (action == 'analyze') {
                                    await widget.onAnalyzeApp(
                                      ArtifactTarget(
                                        path: app.sourceDir,
                                        name: '${app.packageName}.apk',
                                        size: app.size,
                                        sourceLabel: 'Installed App',
                                      ),
                                    );
                                  } else if (action == 'share') {
                                    final ok = await NativeBridge.shareFile(
                                      app.sourceDir,
                                      mimeType: 'application/vnd.android.package-archive',
                                      title: 'Share ${app.name} APK',
                                    );
                                    if (!ok && context.mounted) {
                                      showToast(context, 'Unable to share this APK directly.');
                                    }
                                  } else if (action == 'copy') {
                                    copyWithToast(context, app.packageName, label: 'Package ID');
                                  }
                                },
                                itemBuilder: (_) => const [
                                  PopupMenuItem(value: 'analyze', child: Text('Analyze APK')),
                                  PopupMenuItem(value: 'share', child: Text('Export / Share APK')),
                                  PopupMenuItem(value: 'copy', child: Text('Copy Package ID')),
                                ],
                              ),
                              onTap: () => widget.onAnalyzeApp(
                                ArtifactTarget(
                                  path: app.sourceDir,
                                  name: '${app.packageName}.apk',
                                  size: app.size,
                                  sourceLabel: 'Installed App',
                                ),
                              ),
                            ),
                          );
                        },
                      ),
          ),
        ],
      ),
    );
  }
}
