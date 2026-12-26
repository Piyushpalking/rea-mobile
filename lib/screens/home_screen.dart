import 'package:material_ui/material_ui.dart';
import '../core/format_utils.dart';
import '../services/sample_lab.dart';
import '../theme/rea_theme.dart';
import '../widgets/common_widgets.dart';

class HomeScreen extends StatelessWidget {
  final int catalogCount;
  final int vaultCount;
  final bool bridgeConfigured;
  final bool isAnalyzing;
  final List<Map<String, dynamic>> recent;
  final VoidCallback onPickFile;
  final VoidCallback onOpenApps;
  final VoidCallback onInspectSelf;
  final VoidCallback onOpenDiff;
  final VoidCallback onOpenBridge;
  final Future<void> Function(String sampleId) onOpenSample;
  final Future<void> Function(String path, String name) onOpenRecent;

  const HomeScreen({
    super.key,
    required this.catalogCount,
    required this.vaultCount,
    required this.bridgeConfigured,
    required this.isAnalyzing,
    required this.recent,
    required this.onPickFile,
    required this.onOpenApps,
    required this.onInspectSelf,
    required this.onOpenDiff,
    required this.onOpenBridge,
    required this.onOpenSample,
    required this.onOpenRecent,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Scaffold(
      appBar: AppBar(
        titleSpacing: 16,
        title: Row(
          children: [
            ClipRRect(
              borderRadius: BorderRadius.circular(10),
              child: Image.asset('assets/rea_logo.png', width: 34, height: 34, fit: BoxFit.cover),
            ),
            const SizedBox(width: 10),
            const Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('REA Mobile', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w800, height: 1.1)),
                Text('Reverse Engineer Anything', style: TextStyle(fontSize: 11, color: ReaColors.textMutedDark, height: 1.2)),
              ],
            ),
          ],
        ),
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: ReaPill(text: 'v7.1.0 CORE', color: ReaColors.accentAmber),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
        children: [
          // Status Hero Card
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: isDark
                    ? [const Color(0xFF13203A), const Color(0xFF0E1525)]
                    : [const Color(0xFFEAF2FF), const Color(0xFFF6F9FF)],
              ),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: ReaColors.accentBlue.withValues(alpha: 0.35)),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Understand any app, binary,\nor capture — right on your phone.',
                  style: TextStyle(fontSize: 17, fontWeight: FontWeight.w800, height: 1.25),
                ),
                const SizedBox(height: 8),
                Text(
                  'Offline static parsers for APK, DEX, ELF, PE, Mach-O, JS/Electron, HAR, WASM, EVM, SQLite, GGUF, Safetensors, ROMs & firmware. Connect a PC REA Bridge for Ghidra, IDA, JADX & Frida.',
                  style: TextStyle(fontSize: 12.5, height: 1.4, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.72)),
                ),
                const SizedBox(height: 14),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    _StatusChip(
                      icon: Icons.offline_bolt_rounded,
                      label: '40+ Formats Offline',
                      color: ReaColors.emerald,
                    ),
                    _StatusChip(
                      icon: Icons.hub_outlined,
                      label: bridgeConfigured ? 'Bridge Configured' : 'Bridge Optional',
                      color: bridgeConfigured ? ReaColors.accentBlue : ReaColors.textMutedDark,
                      onTap: onOpenBridge,
                    ),
                    _StatusChip(
                      icon: Icons.apps_rounded,
                      label: '$catalogCount Tools Catalog',
                      color: ReaColors.purple,
                    ),
                    _StatusChip(
                      icon: Icons.inventory_2_outlined,
                      label: '$vaultCount Saved',
                      color: ReaColors.accentAmber,
                    ),
                  ],
                ),
              ],
            ),
          ),

          if (isAnalyzing) ...[
            const SizedBox(height: 14),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Row(
                  children: [
                    const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2.5)),
                    const SizedBox(width: 12),
                    const Expanded(child: Text('Analyzing artifact on-device...', style: TextStyle(fontWeight: FontWeight.w600))),
                  ],
                ),
              ),
            ),
          ],

          const SizedBox(height: 18),
          const _SectionHeader(title: 'Quick Actions'),
          const SizedBox(height: 10),
          GridView.count(
            crossAxisCount: 2,
            crossAxisSpacing: 10,
            mainAxisSpacing: 10,
            childAspectRatio: 1.45,
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            children: [
              _ActionTile(
                icon: Icons.folder_open_rounded,
                title: 'Open Any File',
                subtitle: 'APK, ELF, PE, JS, HAR, DB',
                color: ReaColors.accentBlue,
                onTap: onPickFile,
              ),
              _ActionTile(
                icon: Icons.android_rounded,
                title: 'Installed Apps',
                subtitle: 'Extract & inspect APKs',
                color: ReaColors.emerald,
                onTap: onOpenApps,
              ),
              _ActionTile(
                icon: Icons.compare_arrows_rounded,
                title: 'Binary Diff',
                subtitle: 'Compare 2 files or APKs',
                color: ReaColors.purple,
                onTap: onOpenDiff,
              ),
              _ActionTile(
                icon: Icons.biotech_rounded,
                title: 'Inspect This App',
                subtitle: 'Self-analyze REA Mobile',
                color: ReaColors.accentAmber,
                onTap: onInspectSelf,
              ),
            ],
          ),

          const SizedBox(height: 20),
          const _SectionHeader(
            title: 'Sample Lab',
            trailing: 'Tap to test offline',
          ),
          const SizedBox(height: 10),
          SizedBox(
            height: 112,
            child: ListView.separated(
              scrollDirection: Axis.horizontal,
              itemCount: SampleLab.samples.length,
              separatorBuilder: (_, _) => const SizedBox(width: 10),
              itemBuilder: (context, idx) {
                final s = SampleLab.samples[idx];
                final c = categoryColor(s.category);
                return SizedBox(
                  width: 190,
                  child: Card(
                    child: InkWell(
                      onTap: () => onOpenSample(s.id),
                      borderRadius: BorderRadius.circular(14),
                      child: Padding(
                        padding: const EdgeInsets.all(12),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            ReaPill(text: s.category.toUpperCase(), color: c),
                            const SizedBox(height: 8),
                            Text(
                              s.title,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
                            ),
                            const SizedBox(height: 3),
                            Expanded(
                              child: Text(
                                s.subtitle,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontSize: 11,
                                  color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65),
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                );
              },
            ),
          ),

          if (recent.isNotEmpty) ...[
            const SizedBox(height: 22),
            const _SectionHeader(title: 'Recent Investigations'),
            const SizedBox(height: 10),
            ...recent.take(8).map((item) {
              final name = item['name']?.toString() ?? 'artifact';
              final path = item['path']?.toString() ?? '';
              final fmt = item['formatLabel']?.toString() ?? 'Binary';
              final cat = item['category']?.toString() ?? 'Binary';
              final sz = (item['size'] as num?)?.toInt() ?? 0;
              final sha = item['sha256']?.toString() ?? '';
              final dt = DateTime.tryParse(item['at']?.toString() ?? '') ?? DateTime.now();
              return Card(
                margin: const EdgeInsets.only(bottom: 8),
                child: ListTile(
                  dense: true,
                  contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
                  leading: Container(
                    width: 38,
                    height: 38,
                    decoration: BoxDecoration(
                      color: categoryColor(cat).withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Icon(Icons.insert_drive_file_outlined, color: categoryColor(cat), size: 20),
                  ),
                  title: Text(name, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 13)),
                  subtitle: Text(
                    '$fmt • ${FormatUtils.formatBytes(sz)} • ${sha.length >= 10 ? sha.substring(0, 10) : sha}…',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
                  ),
                  trailing: Text(
                    FormatUtils.formatRelativeDate(dt),
                    style: TextStyle(fontSize: 11, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.5)),
                  ),
                  onTap: path.isNotEmpty ? () => onOpenRecent(path, name) : null,
                ),
              );
            }),
          ],

          const SizedBox(height: 16),
          Center(
            child: Text(
              'Based on morluto/rea (MIT) • For lawful & authorized analysis',
              style: TextStyle(fontSize: 11, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.45)),
            ),
          ),
        ],
      ),
    );
  }
}

class _SectionHeader extends StatelessWidget {
  final String title;
  final String? trailing;
  const _SectionHeader({required this.title, this.trailing});

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Text(title, style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w800)),
        if (trailing != null)
          Text(
            trailing!,
            style: TextStyle(fontSize: 11, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.55)),
          ),
      ],
    );
  }
}

class _StatusChip extends StatelessWidget {
  final IconData icon;
  final String label;
  final Color color;
  final VoidCallback? onTap;
  const _StatusChip({required this.icon, required this.label, required this.color, this.onTap});

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(20),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.14),
          borderRadius: BorderRadius.circular(20),
          border: Border.all(color: color.withValues(alpha: 0.35)),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 13, color: color),
            const SizedBox(width: 5),
            Text(label, style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: color)),
          ],
        ),
      ),
    );
  }
}

class _ActionTile extends StatelessWidget {
  final IconData icon;
  final String title;
  final String subtitle;
  final Color color;
  final VoidCallback onTap;

  const _ActionTile({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.color,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(14),
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Container(
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.15),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Icon(icon, color: color, size: 22),
              ),
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w800)),
                  Text(
                    subtitle,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 11, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.62)),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
