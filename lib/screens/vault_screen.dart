import 'dart:convert';
import 'package:material_ui/material_ui.dart';
import '../analyzers/diff_engine.dart';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';
import '../services/native_bridge.dart';
import '../services/storage_service.dart';
import '../theme/rea_theme.dart';
import '../widgets/common_widgets.dart';

class VaultScreen extends StatefulWidget {
  final List<VaultRecord> records;
  final int initialTab;
  final Future<void> Function(String id) onDeleteRecord;
  final Future<void> Function(VaultRecord updated) onUpdateRecord;
  final Future<void> Function(String path, String name) onReopenFile;

  const VaultScreen({
    super.key,
    required this.records,
    this.initialTab = 0,
    required this.onDeleteRecord,
    required this.onUpdateRecord,
    required this.onReopenFile,
  });

  @override
  State<VaultScreen> createState() => _VaultScreenState();
}

class _VaultScreenState extends State<VaultScreen> with SingleTickerProviderStateMixin {
  late TabController _tabCtrl;
  String _query = '';

  // Diff tool state
  ArtifactTarget? _leftTarget;
  ArtifactTarget? _rightTarget;
  bool _diffLoading = false;
  DiffReport? _diffReport;
  String? _diffError;

  @override
  void initState() {
    super.initState();
    _tabCtrl = TabController(length: 2, vsync: this, initialIndex: widget.initialTab.clamp(0, 1));
  }

  @override
  void didUpdateWidget(covariant VaultScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.initialTab != oldWidget.initialTab && widget.initialTab != _tabCtrl.index) {
      _tabCtrl.animateTo(widget.initialTab.clamp(0, 1));
    }
  }

  @override
  void dispose() {
    _tabCtrl.dispose();
    super.dispose();
  }

  Future<void> _pickDiffFile(bool isLeft) async {
    final t = await NativeBridge.pickFile(secondary: !isLeft);
    if (t == null || !mounted) return;
    setState(() {
      if (isLeft) {
        _leftTarget = t;
      } else {
        _rightTarget = t;
      }
      _diffError = null;
    });
  }

  Future<void> _runDiff() async {
    if (_leftTarget == null || _rightTarget == null) return;
    setState(() {
      _diffLoading = true;
      _diffError = null;
    });
    try {
      final res = await DiffEngine.compareFiles(
        _leftTarget!.path,
        _leftTarget!.name,
        _rightTarget!.path,
        _rightTarget!.name,
      );
      if (!mounted) return;
      setState(() {
        _diffReport = res;
        _diffLoading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _diffError = '$e';
        _diffLoading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final filtered = widget.records.where((r) {
      final q = _query.trim().toLowerCase();
      if (q.isEmpty) return true;
      return r.fileName.toLowerCase().contains(q) ||
          r.sha256.toLowerCase().contains(q) ||
          r.notes.toLowerCase().contains(q) ||
          r.formatLabel.toLowerCase().contains(q);
    }).toList();

    return Scaffold(
      appBar: AppBar(
        title: const Text('Vault & Diff', style: TextStyle(fontWeight: FontWeight.w800)),
        bottom: TabBar(
          controller: _tabCtrl,
          tabs: [
            Tab(text: 'Evidence Vault (${widget.records.length})'),
            const Tab(text: 'Binary Diff'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabCtrl,
        children: [
          // Tab 1: Vault
          Column(
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
                child: TextField(
                  decoration: const InputDecoration(
                    hintText: 'Search saved evidence, hashes, or notes...',
                    prefixIcon: Icon(Icons.search_rounded),
                  ),
                  onChanged: (v) => setState(() => _query = v),
                ),
              ),
              Expanded(
                child: filtered.isEmpty
                    ? Center(
                        child: Padding(
                          padding: const EdgeInsets.all(24),
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.inventory_2_outlined, size: 48, color: ReaColors.textMutedDark),
                              const SizedBox(height: 10),
                              Text(
                                widget.records.isEmpty
                                    ? 'No saved Evidence records yet.\nAnalyze any file and tap "Save to Vault".'
                                    : 'No records match your search.',
                                textAlign: TextAlign.center,
                                style: TextStyle(color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65)),
                              ),
                            ],
                          ),
                        ),
                      )
                    : ListView.builder(
                        padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
                        itemCount: filtered.length,
                        itemBuilder: (context, idx) {
                          final rec = filtered[idx];
                          return Card(
                            margin: const EdgeInsets.only(bottom: 10),
                            child: InkWell(
                              borderRadius: BorderRadius.circular(14),
                              onTap: () => _showRecordSheet(rec),
                              child: Padding(
                                padding: const EdgeInsets.all(14),
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Row(
                                      children: [
                                        Expanded(
                                          child: Text(
                                            rec.fileName,
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 14),
                                          ),
                                        ),
                                        ReaPill(text: rec.formatId.toUpperCase(), color: ReaColors.accentBlue),
                                      ],
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      '${FormatUtils.formatBytes(rec.fileSize)} • Ent ${rec.entropy.toStringAsFixed(2)} • ${rec.findingsCount} findings',
                                      style: TextStyle(fontSize: 11.5, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.7)),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      'SHA-256: ${rec.sha256.length >= 24 ? '${rec.sha256.substring(0, 24)}…' : rec.sha256}',
                                      style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: ReaColors.textMutedDark),
                                    ),
                                    if (rec.notes.isNotEmpty) ...[
                                      const SizedBox(height: 6),
                                      Text(rec.notes, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12)),
                                    ],
                                  ],
                                ),
                              ),
                            ),
                          );
                        },
                      ),
              ),
            ],
          ),

          // Tab 2: Binary Diff
          ListView(
            padding: const EdgeInsets.all(16),
            children: [
              Row(
                children: [
                  Expanded(
                    child: _DiffPickerCard(
                      label: 'BASELINE (A)',
                      target: _leftTarget,
                      onTap: () => _pickDiffFile(true),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: _DiffPickerCard(
                      label: 'TARGET (B)',
                      target: _rightTarget,
                      onTap: () => _pickDiffFile(false),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              FilledButton.icon(
                onPressed: (_leftTarget != null && _rightTarget != null && !_diffLoading) ? _runDiff : null,
                icon: _diffLoading
                    ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white))
                    : const Icon(Icons.compare_arrows_rounded),
                label: Text(_diffLoading ? 'Comparing...' : 'Run Binary Diff'),
              ),
              if (_diffError != null) ...[
                const SizedBox(height: 10),
                Text(_diffError!, style: const TextStyle(color: ReaColors.rose)),
              ],
              if (_diffReport != null) ..._buildDiffResults(_diffReport!),
            ],
          ),
        ],
      ),
    );
  }

  List<Widget> _buildDiffResults(DiffReport d) {
    return [
      const SizedBox(height: 16),
      Card(
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  const Text('Similarity Overview', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w800)),
                  ReaPill(
                    text: '${d.byteSimilarityPercent.toStringAsFixed(1)}% MATCH',
                    color: d.byteSimilarityPercent > 90
                        ? ReaColors.emerald
                        : d.byteSimilarityPercent > 50
                            ? ReaColors.accentAmber
                            : ReaColors.rose,
                  ),
                ],
              ),
              const SizedBox(height: 10),
              if (d.diffHeatmap.isNotEmpty) ...[
                const Text('Byte Change Heatmap (Green = Identical, Red = Changed)', style: TextStyle(fontSize: 11, color: ReaColors.textMutedDark)),
                const SizedBox(height: 6),
                DiffHeatmapBar(percents: d.diffHeatmap),
                const SizedBox(height: 12),
              ],
              KeyValueRow(
                entry: KeyValueEntry(
                  key: 'Size Delta',
                  value: '${d.sizeDelta >= 0 ? '+' : ''}${FormatUtils.formatBytes(d.sizeDelta)}',
                ),
              ),
              KeyValueRow(
                entry: KeyValueEntry(
                  key: 'Entropy Delta',
                  value: '${d.entropyDelta >= 0 ? '+' : ''}${d.entropyDelta.toStringAsFixed(3)} bits/byte',
                ),
              ),
              KeyValueRow(
                entry: KeyValueEntry(
                  key: 'First Diff Offset',
                  value: d.firstDiffOffset < 0 ? 'Identical!' : FormatUtils.toHex(d.firstDiffOffset),
                  isSuccess: d.firstDiffOffset < 0,
                ),
              ),
              KeyValueRow(
                entry: KeyValueEntry(
                  key: 'SHA-256 Match',
                  value: d.left.sha256 == d.right.sha256 ? 'IDENTICAL' : 'DIFFERENT',
                  isSuccess: d.left.sha256 == d.right.sha256,
                  isWarning: d.left.sha256 != d.right.sha256,
                ),
              ),
            ],
          ),
        ),
      ),
      if (d.addedPermissions.isNotEmpty || d.removedPermissions.isNotEmpty) ...[
        const SizedBox(height: 12),
        StructureSectionCard(
          section: StructureSection(
            title: 'APK Permission Delta (+${d.addedPermissions.length} / -${d.removedPermissions.length})',
            iconName: 'security',
            chips: [
              ...d.addedPermissions.map((p) => '+ ${p.replaceFirst('android.permission.', '')}'),
              ...d.removedPermissions.map((p) => '- ${p.replaceFirst('android.permission.', '')}'),
            ],
          ),
        ),
      ],
      if (d.addedMembers.isNotEmpty || d.removedMembers.isNotEmpty) ...[
        const SizedBox(height: 12),
        StructureSectionCard(
          section: StructureSection(
            title: 'Archive Members Delta (+${d.addedMembers.length} / -${d.removedMembers.length})',
            iconName: 'archive',
            codeBlock: [
              ...d.addedMembers.take(30).map((m) => '+ $m'),
              ...d.removedMembers.take(30).map((m) => '- $m'),
            ].join('\n'),
          ),
        ),
      ],
      if (d.addedStrings.isNotEmpty || d.removedStrings.isNotEmpty) ...[
        const SizedBox(height: 12),
        StructureSectionCard(
          section: StructureSection(
            title: 'Strings Delta (+${d.addedStrings.length} / -${d.removedStrings.length})',
            iconName: 'code',
            codeBlock: [
              ...d.addedStrings.take(30).map((s) => '+ $s'),
              ...d.removedStrings.take(30).map((s) => '- $s'),
            ].join('\n'),
          ),
        ),
      ],
    ];
  }

  void _showRecordSheet(VaultRecord rec) {
    final notesCtrl = TextEditingController(text: rec.notes);
    final pretty = const JsonEncoder.withIndent('  ').convert(rec.evidenceJson);
    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      backgroundColor: Theme.of(context).colorScheme.surface,
      shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(20))),
      builder: (ctx) => DraggableScrollableSheet(
        expand: false,
        initialChildSize: 0.78,
        maxChildSize: 0.94,
        builder: (_, scrollCtrl) => ListView(
          controller: scrollCtrl,
          padding: const EdgeInsets.all(16),
          children: [
            Row(
              children: [
                Expanded(child: Text(rec.fileName, style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w800))),
                IconButton(
                  icon: const Icon(Icons.delete_outline_rounded, color: ReaColors.rose),
                  onPressed: () async {
                    await widget.onDeleteRecord(rec.id);
                    if (ctx.mounted) Navigator.pop(ctx);
                  },
                ),
              ],
            ),
            Text(rec.sha256, style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: ReaColors.textMutedDark)),
            const SizedBox(height: 12),
            TextField(
              controller: notesCtrl,
              maxLines: 3,
              decoration: const InputDecoration(labelText: 'Investigation Notes'),
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.icon(
                  onPressed: () async {
                    await widget.onUpdateRecord(rec.copyWith(notes: notesCtrl.text.trim()));
                    if (ctx.mounted) showToast(ctx, 'Notes saved');
                  },
                  icon: const Icon(Icons.save_outlined, size: 16),
                  label: const Text('Save Notes'),
                ),
                OutlinedButton.icon(
                  onPressed: () async {
                    final f = await StorageService.writeExportFile('${rec.fileName}.evidence.json', pretty);
                    await NativeBridge.shareFile(f.path, mimeType: 'application/json', title: 'Export Evidence');
                  },
                  icon: const Icon(Icons.share_rounded, size: 16),
                  label: const Text('Share JSON'),
                ),
                if (rec.filePath.isNotEmpty)
                  OutlinedButton.icon(
                    onPressed: () {
                      Navigator.pop(ctx);
                      widget.onReopenFile(rec.filePath, rec.fileName);
                    },
                    icon: const Icon(Icons.open_in_new_rounded, size: 16),
                    label: const Text('Re-Analyze'),
                  ),
              ],
            ),
            const SizedBox(height: 14),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: const Color(0xFF0A0E14),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: Theme.of(context).dividerColor),
              ),
              child: SelectableText(
                pretty.length > 10000 ? '${pretty.substring(0, 10000)}\n... (truncated preview)' : pretty,
                style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: Color(0xFFE2E8F0)),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _DiffPickerCard extends StatelessWidget {
  final String label;
  final ArtifactTarget? target;
  final VoidCallback onTap;

  const _DiffPickerCard({required this.label, required this.target, required this.onTap});

  @override
  Widget build(BuildContext context) {
    return Card(
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(14),
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(label, style: const TextStyle(fontSize: 10, fontWeight: FontWeight.w800, color: ReaColors.accentBlue)),
              const SizedBox(height: 6),
              Text(
                target?.name ?? 'Tap to choose file…',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 2),
              Text(
                target != null ? FormatUtils.formatBytes(target!.size) : 'APK, ELF, PE, JS, ZIP…',
                style: TextStyle(fontSize: 11, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.6)),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
