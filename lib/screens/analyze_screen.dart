import 'dart:convert';
import 'dart:typed_data';
import 'package:material_ui/material_ui.dart';
import '../analyzers/analysis_engine.dart';
import '../analyzers/strings_and_scanner.dart';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';
import '../services/native_bridge.dart';
import '../services/storage_service.dart';
import '../theme/rea_theme.dart';
import '../widgets/common_widgets.dart';

class AnalyzeScreen extends StatefulWidget {
  final AnalysisReport? report;
  final Uint8List? rawBytes;
  final bool isAnalyzing;
  final VoidCallback onPickFile;
  final Future<void> Function(AnalysisReport report) onSaveToVault;
  final VoidCallback onAskAi;
  final Future<void> Function(ArtifactTarget extracted) onInspectExtracted;

  const AnalyzeScreen({
    super.key,
    required this.report,
    required this.rawBytes,
    required this.isAnalyzing,
    required this.onPickFile,
    required this.onSaveToVault,
    required this.onAskAi,
    required this.onInspectExtracted,
  });

  @override
  State<AnalyzeScreen> createState() => _AnalyzeScreenState();
}

class _AnalyzeScreenState extends State<AnalyzeScreen> with SingleTickerProviderStateMixin {
  late TabController _tabCtrl;

  // Strings tab state
  String _strQuery = '';
  String _strCategory = 'All';

  // Archive browser filter
  String _archiveQuery = '';
  String _archiveCat = 'all';

  // Hex viewer state
  final ScrollController _hexScroll = ScrollController();
  int _hexBytesPerRow = 8;
  String _hexSearchQuery = '';
  int _hexHighlightOffset = -1;

  // Custom YARA-style scanner state
  final TextEditingController _customRuleCtrl = TextEditingController();
  bool _customRuleHex = false;
  List<ScanFinding> _customResults = const [];

  @override
  void initState() {
    super.initState();
    _tabCtrl = TabController(length: 6, vsync: this);
  }

  @override
  void didUpdateWidget(covariant AnalyzeScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.report?.id != oldWidget.report?.id) {
      _customResults = const [];
      _hexHighlightOffset = -1;
      _strQuery = '';
      _archiveQuery = '';
    }
  }

  @override
  void dispose() {
    _tabCtrl.dispose();
    _hexScroll.dispose();
    _customRuleCtrl.dispose();
    super.dispose();
  }

  void _jumpToHexOffset(int offset) {
    _tabCtrl.animateTo(3);
    setState(() => _hexHighlightOffset = offset);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!_hexScroll.hasClients) return;
      final row = (offset ~/ _hexBytesPerRow).clamp(0, 1000000);
      final target = (row * 22.0 - 60.0).clamp(0.0, _hexScroll.position.maxScrollExtent);
      _hexScroll.animateTo(target, duration: const Duration(milliseconds: 280), curve: Curves.easeOut);
    });
  }

  void _searchHex() {
    final bytes = widget.rawBytes;
    final q = _hexSearchQuery.trim();
    if (bytes == null || q.isEmpty) return;

    final isLikelyHex = RegExp(r'^[0-9a-fA-F\s]+$').hasMatch(q) && q.replaceAll(' ', '').length % 2 == 0;
    final results = StringsAndScanner.customScan(bytes, q, isHex: isLikelyHex);
    if (results.isEmpty) {
      showToast(context, 'Pattern not found');
      return;
    }
    _jumpToHexOffset(results.first.offset);
    showToast(context, 'Found ${results.length} match(es) • first @ ${FormatUtils.toHex(results.first.offset)}');
  }

  void _showJumpDialog() {
    final ctrl = TextEditingController();
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Jump to Hex Offset'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(hintText: 'e.g. 0x100 or 256'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(
            onPressed: () {
              final raw = ctrl.text.trim().toLowerCase();
              final val = raw.startsWith('0x') ? int.tryParse(raw.substring(2), radix: 16) : int.tryParse(raw);
              Navigator.pop(ctx);
              if (val != null && val >= 0) {
                _jumpToHexOffset(val);
              }
            },
            child: const Text('Jump'),
          ),
        ],
      ),
    );
  }

  Future<void> _extractAndAction(ArchiveMember member, {required bool inspect, required bool download}) async {
    final r = widget.report;
    if (r == null || r.filePath.isEmpty) return;
    final data = await AnalysisEngine.extractZipMember(r.filePath, member.name);
    if (!mounted) return;
    if (data == null) {
      showToast(context, 'Could not extract ${member.name}');
      return;
    }
    final baseName = member.name.split('/').last;
    final file = await StorageService.writeExportBytes(baseName, data);
    if (!mounted) return;
    if (download) {
      final saved = await NativeBridge.saveToDownloads(file.path, baseName);
      if (mounted) {
        showToast(context, saved != null ? 'Saved to $saved' : 'Export failed');
      }
    } else if (inspect) {
      await widget.onInspectExtracted(
        ArtifactTarget(path: file.path, name: baseName, size: data.length, sourceLabel: 'Extracted'),
      );
    } else {
      await NativeBridge.shareFile(file.path, title: 'Share $baseName');
    }
  }

  @override
  Widget build(BuildContext context) {
    final report = widget.report;
    if (widget.isAnalyzing) {
      return Scaffold(
        appBar: AppBar(title: const Text('Analyzing…')),
        body: const Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              CircularProgressIndicator(),
              SizedBox(height: 14),
              Text('Parsing headers, hashes, entropy, strings & signatures…'),
            ],
          ),
        ),
      );
    }

    if (report == null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Analyze', style: TextStyle(fontWeight: FontWeight.w800))),
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(28),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(Icons.radar_rounded, size: 64, color: ReaColors.accentBlue.withValues(alpha: 0.7)),
                const SizedBox(height: 14),
                const Text('No Artifact Loaded', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w800)),
                const SizedBox(height: 6),
                Text(
                  'Pick any APK, ELF, PE, Mach-O, JS/Electron, HAR, WASM, EVM, SQLite, GGUF, ROM, or archive — or test a sample from Home.',
                  textAlign: TextAlign.center,
                  style: TextStyle(color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65)),
                ),
                const SizedBox(height: 18),
                FilledButton.icon(
                  onPressed: widget.onPickFile,
                  icon: const Icon(Icons.folder_open_rounded),
                  label: const Text('Open File'),
                ),
              ],
            ),
          ),
        ),
      );
    }

    return Scaffold(
      appBar: AppBar(
        titleSpacing: 16,
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              report.fileName,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w800),
            ),
            Text(
              '${report.formatLabel} • ${FormatUtils.formatBytes(report.fileSize)}',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 11, color: ReaColors.textMutedDark),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Save to Evidence Vault',
            icon: const Icon(Icons.bookmark_add_outlined),
            onPressed: () => widget.onSaveToVault(report),
          ),
          IconButton(
            tooltip: 'Open another file',
            icon: const Icon(Icons.folder_open_rounded),
            onPressed: widget.onPickFile,
          ),
        ],
        bottom: TabBar(
          controller: _tabCtrl,
          isScrollable: true,
          tabAlignment: TabAlignment.start,
          tabs: [
            const Tab(text: 'Overview'),
            Tab(text: 'Structure (${report.sections.length})'),
            Tab(text: 'Strings (${report.strings.length})'),
            const Tab(text: 'Hex'),
            Tab(text: 'Scan (${report.findings.length})'),
            const Tab(text: 'Evidence'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabCtrl,
        children: [
          _buildOverviewTab(report),
          _buildStructureTab(report),
          _buildStringsTab(report),
          _buildHexTab(report),
          _buildScanTab(report),
          _buildEvidenceTab(report),
        ],
      ),
    );
  }

  Widget _buildOverviewTab(AnalysisReport r) {
    final c = categoryColor(r.category);
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    ReaPill(text: r.category.toUpperCase(), color: c, solid: true),
                    ReaPill(text: r.formatId.toUpperCase(), color: c),
                    if (r.isSampled) const ReaPill(text: 'SAMPLED 32MB', color: ReaColors.accentAmber),
                    if (r.overallEntropy >= 7.2) const ReaPill(text: 'HIGH ENTROPY', color: ReaColors.rose),
                  ],
                ),
                const SizedBox(height: 12),
                KeyValueRow(entry: KeyValueEntry(key: 'File Size', value: '${FormatUtils.formatBytes(r.fileSize)} (${r.fileSize} bytes)')),
                KeyValueRow(entry: KeyValueEntry(key: 'Magic Hex', value: r.magicHex)),
                KeyValueRow(entry: KeyValueEntry(key: 'MD5', value: r.md5)),
                KeyValueRow(entry: KeyValueEntry(key: 'SHA-1', value: r.sha1)),
                KeyValueRow(entry: KeyValueEntry(key: 'SHA-256', value: r.sha256)),
                KeyValueRow(
                  entry: KeyValueEntry(
                    key: 'Entropy',
                    value: '${r.overallEntropy.toStringAsFixed(3)} / 8.0 (${FormatUtils.entropyLabel(r.overallEntropy)})',
                    isWarning: r.overallEntropy >= 7.2,
                  ),
                ),
              ],
            ),
          ),
        ),
        if (r.summaryCards.isNotEmpty) ...[
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('Key Highlights', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w800)),
                  const SizedBox(height: 6),
                  ...r.summaryCards.map((kv) => KeyValueRow(entry: kv)),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        Row(
          children: [
            _MetricCard(label: 'Findings', value: '${r.findings.length}', color: r.criticalCount > 0 ? ReaColors.rose : ReaColors.accentBlue, onTap: () => _tabCtrl.animateTo(4)),
            const SizedBox(width: 8),
            _MetricCard(label: 'Strings', value: '${r.strings.length}', color: ReaColors.emerald, onTap: () => _tabCtrl.animateTo(2)),
            const SizedBox(width: 8),
            _MetricCard(
              label: r.archiveMembers.isNotEmpty ? 'Members' : 'Sections',
              value: '${r.archiveMembers.isNotEmpty ? r.archiveMembers.length : r.sections.length}',
              color: ReaColors.purple,
              onTap: () => _tabCtrl.animateTo(1),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Entropy Distribution (red line = 7.2 packed)', style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700)),
                const SizedBox(height: 8),
                EntropyChart(values: r.entropyMap, height: 92),
              ],
            ),
          ),
        ),
        if (r.limitations.isNotEmpty) ...[
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Row(
                    children: [
                      Icon(Icons.info_outline_rounded, size: 16, color: ReaColors.accentAmber),
                      SizedBox(width: 6),
                      Text('Scope & Limitations', style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700)),
                    ],
                  ),
                  const SizedBox(height: 6),
                  ...r.limitations.map(
                    (l) => Padding(
                      padding: const EdgeInsets.only(bottom: 4),
                      child: Text('• $l', style: TextStyle(fontSize: 12, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.72))),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        FilledButton.icon(
          onPressed: widget.onAskAi,
          icon: const Icon(Icons.auto_awesome_rounded),
          label: const Text('Ask AI Assistant About This File'),
        ),
      ],
    );
  }

  Widget _buildStructureTab(AnalysisReport r) {
    final filteredMembers = r.archiveMembers.where((m) {
      if (_archiveCat != 'all' && m.category != _archiveCat) return false;
      if (_archiveQuery.trim().isEmpty) return true;
      return m.name.toLowerCase().contains(_archiveQuery.trim().toLowerCase());
    }).toList();

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        ...r.sections.asMap().entries.map(
              (entry) => StructureSectionCard(
                section: entry.value,
                initiallyExpanded: entry.key < 3,
              ),
            ),
        if (r.harEntries.isNotEmpty) ...[
          const SizedBox(height: 4),
          const Text('Interactive HTTP Requests', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w800)),
          const SizedBox(height: 8),
          ...r.harEntries.take(120).map(
                (e) => Card(
                  margin: const EdgeInsets.only(bottom: 8),
                  child: ListTile(
                    dense: true,
                    leading: ReaPill(
                      text: e.method,
                      color: e.method == 'POST' ? ReaColors.accentAmber : ReaColors.accentBlue,
                    ),
                    title: Text(e.path, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
                    subtitle: Text('${e.host} • ${e.timeMs.toStringAsFixed(0)}ms • ${FormatUtils.formatBytes(e.size)}', style: const TextStyle(fontSize: 11)),
                    trailing: ReaPill(
                      text: '${e.status}',
                      color: e.status >= 400 ? ReaColors.rose : ReaColors.emerald,
                    ),
                    onTap: () => _showHarDetail(e),
                  ),
                ),
              ),
        ],
        if (r.archiveMembers.isNotEmpty) ...[
          const SizedBox(height: 8),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Archive Browser (${filteredMembers.length} of ${r.archiveMembers.length})', style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w800)),
                  const SizedBox(height: 8),
                  TextField(
                    decoration: const InputDecoration(hintText: 'Filter files (e.g. libapp.so, .dex, .xml)…', prefixIcon: Icon(Icons.search_rounded, size: 18)),
                    onChanged: (v) => setState(() => _archiveQuery = v),
                  ),
                  const SizedBox(height: 8),
                  SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Row(
                      children: ['all', 'dex', 'native', 'manifest', 'signature', 'code', 'resource'].map((cat) {
                        return Padding(
                          padding: const EdgeInsets.only(right: 6),
                          child: ChoiceChip(
                            label: Text(cat.toUpperCase(), style: const TextStyle(fontSize: 10)),
                            selected: _archiveCat == cat,
                            onSelected: (_) => setState(() => _archiveCat = cat),
                          ),
                        );
                      }).toList(),
                    ),
                  ),
                  const SizedBox(height: 8),
                  ...filteredMembers.take(80).map(
                        (m) => ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          leading: Icon(
                            m.isDirectory ? Icons.folder_outlined : Icons.insert_drive_file_outlined,
                            size: 18,
                            color: m.category == 'native'
                                ? ReaColors.accentBlue
                                : m.category == 'dex'
                                    ? ReaColors.emerald
                                    : ReaColors.textMutedDark,
                          ),
                          title: Text(m.name, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
                          subtitle: Text('${FormatUtils.formatBytes(m.uncompressedSize)} • ${m.method}', style: const TextStyle(fontSize: 10.5)),
                          trailing: (!m.isDirectory && (r.formatId == 'apk' || r.formatId == 'zip' || r.formatId == 'jar' || r.formatId == 'aab'))
                              ? PopupMenuButton<String>(
                                  icon: const Icon(Icons.more_vert_rounded, size: 18),
                                  onSelected: (act) {
                                    if (act == 'inspect') _extractAndAction(m, inspect: true, download: false);
                                    if (act == 'download') _extractAndAction(m, inspect: false, download: true);
                                    if (act == 'share') _extractAndAction(m, inspect: false, download: false);
                                  },
                                  itemBuilder: (_) => const [
                                    PopupMenuItem(value: 'inspect', child: Text('Extract & Inspect')),
                                    PopupMenuItem(value: 'download', child: Text('Save to Downloads/REA')),
                                    PopupMenuItem(value: 'share', child: Text('Share Member')),
                                  ],
                                )
                              : null,
                        ),
                      ),
                ],
              ),
            ),
          ),
        ],
      ],
    );
  }

  void _showHarDetail(HarEntryItem e) {
    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      backgroundColor: Theme.of(context).colorScheme.surface,
      shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(20))),
      builder: (_) => DraggableScrollableSheet(
        expand: false,
        initialChildSize: 0.72,
        maxChildSize: 0.92,
        builder: (_, sc) => ListView(
          controller: sc,
          padding: const EdgeInsets.all(16),
          children: [
            Row(
              children: [
                ReaPill(text: e.method, color: ReaColors.accentBlue, solid: true),
                const SizedBox(width: 8),
                ReaPill(text: 'HTTP ${e.status}', color: e.status >= 400 ? ReaColors.rose : ReaColors.emerald),
                const SizedBox(width: 8),
                Text('${e.timeMs.toStringAsFixed(1)} ms', style: const TextStyle(fontSize: 12)),
              ],
            ),
            const SizedBox(height: 10),
            SelectableText(e.url, style: const TextStyle(fontSize: 12, fontFamily: 'monospace', fontWeight: FontWeight.w700)),
            if (e.requestHeaders.isNotEmpty) ...[
              const SizedBox(height: 14),
              const Text('Request Headers', style: TextStyle(fontWeight: FontWeight.w800)),
              ...e.requestHeaders.entries.map((h) => Text('${h.key}: ${h.value}', style: const TextStyle(fontSize: 11, fontFamily: 'monospace'))),
            ],
            if (e.postData != null && e.postData!.isNotEmpty) ...[
              const SizedBox(height: 14),
              const Text('POST Payload', style: TextStyle(fontWeight: FontWeight.w800)),
              SelectableText(e.postData!, style: const TextStyle(fontSize: 11, fontFamily: 'monospace')),
            ],
            if (e.responseBody != null && e.responseBody!.isNotEmpty) ...[
              const SizedBox(height: 14),
              const Text('Response Body', style: TextStyle(fontWeight: FontWeight.w800)),
              SelectableText(
                e.responseBody!.length > 6000 ? '${e.responseBody!.substring(0, 6000)}...' : e.responseBody!,
                style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildStringsTab(AnalysisReport r) {
    final cats = ['All', 'URL', 'IP', 'Email', 'Path', 'Crypto/Key', 'Java/JNI', 'SQL'];
    final q = _strQuery.trim().toLowerCase();
    final filtered = r.strings.where((s) {
      if (_strCategory != 'All' && s.category != _strCategory) return false;
      if (q.isEmpty) return true;
      return s.value.toLowerCase().contains(q);
    }).toList();

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: Column(
            children: [
              TextField(
                decoration: InputDecoration(
                  hintText: 'Search ${r.strings.length} ASCII & UTF-16 strings…',
                  prefixIcon: const Icon(Icons.search_rounded),
                ),
                onChanged: (v) => setState(() => _strQuery = v),
              ),
              const SizedBox(height: 8),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: cats.map((cat) {
                    return Padding(
                      padding: const EdgeInsets.only(right: 6),
                      child: ChoiceChip(
                        label: Text(cat, style: const TextStyle(fontSize: 11)),
                        selected: _strCategory == cat,
                        onSelected: (_) => setState(() => _strCategory = cat),
                      ),
                    );
                  }).toList(),
                ),
              ),
            ],
          ),
        ),
        Expanded(
          child: filtered.isEmpty
              ? const Center(child: Text('No strings matched filter.'))
              : ListView.separated(
                  padding: const EdgeInsets.fromLTRB(16, 0, 16, 20),
                  itemCount: filtered.length,
                  separatorBuilder: (_, _) => const Divider(height: 1),
                  itemBuilder: (context, idx) {
                    final s = filtered[idx];
                    return InkWell(
                      onTap: () => copyWithToast(context, s.value, label: 'String'),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(vertical: 8),
                        child: Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            InkWell(
                              onTap: () => _jumpToHexOffset(s.offset),
                              child: Text(
                                FormatUtils.toHex(s.offset, pad: 6, prefix: false),
                                style: const TextStyle(fontSize: 10.5, fontFamily: 'monospace', color: ReaColors.accentBlue, fontWeight: FontWeight.w700),
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(s.value, style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
                                  const SizedBox(height: 2),
                                  Text('${s.category} • ${s.encoding}', style: TextStyle(fontSize: 10, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.5))),
                                ],
                              ),
                            ),
                          ],
                        ),
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }

  Widget _buildHexTab(AnalysisReport r) {
    final bytes = widget.rawBytes;
    if (bytes == null || bytes.isEmpty) {
      return const Center(child: Text('Raw bytes not loaded for Hex view.'));
    }
    final bpr = _hexBytesPerRow;
    final totalRows = (bytes.length + bpr - 1) ~/ bpr;
    final isDark = Theme.of(context).brightness == Brightness.dark;

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 10, 12, 8),
          child: Row(
            children: [
              Expanded(
                child: TextField(
                  decoration: const InputDecoration(
                    hintText: 'Search ASCII or hex (e.g. 50 4B 03 04)',
                    isDense: true,
                    prefixIcon: Icon(Icons.search_rounded, size: 18),
                  ),
                  onChanged: (v) => _hexSearchQuery = v,
                  onSubmitted: (_) => _searchHex(),
                ),
              ),
              const SizedBox(width: 6),
              IconButton.filledTonal(onPressed: _searchHex, icon: const Icon(Icons.arrow_forward_rounded, size: 18)),
              IconButton(tooltip: 'Jump to offset', onPressed: _showJumpDialog, icon: const Icon(Icons.my_location_rounded, size: 20)),
              IconButton(
                tooltip: 'Toggle 8 / 16 bytes per row',
                onPressed: () => setState(() => _hexBytesPerRow = _hexBytesPerRow == 8 ? 16 : 8),
                icon: Text('${_hexBytesPerRow}B', style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w800)),
              ),
            ],
          ),
        ),
        Expanded(
          child: Container(
            color: isDark ? const Color(0xFF080C12) : const Color(0xFFF8FAFC),
            child: ListView.builder(
              controller: _hexScroll,
              itemExtent: 22,
              itemCount: totalRows,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
              itemBuilder: (context, rowIdx) {
                final off = rowIdx * bpr;
                final isHighlighted = _hexHighlightOffset >= off && _hexHighlightOffset < off + bpr;
                final hexBuf = StringBuffer();
                final ascBuf = StringBuffer();
                for (var i = 0; i < bpr; i++) {
                  final pos = off + i;
                  if (pos < bytes.length) {
                    final b = bytes[pos];
                    hexBuf.write(b.toRadixString(16).toUpperCase().padLeft(2, '0'));
                    hexBuf.write(' ');
                    ascBuf.writeCharCode(b >= 32 && b <= 126 ? b : 0x2E);
                  } else {
                    hexBuf.write('   ');
                    ascBuf.write(' ');
                  }
                }
                return Container(
                  color: isHighlighted ? ReaColors.accentBlue.withValues(alpha: 0.22) : null,
                  alignment: Alignment.centerLeft,
                  child: SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    physics: const NeverScrollableScrollPhysics(),
                    child: Text.rich(
                      TextSpan(
                        style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5),
                        children: [
                          TextSpan(
                            text: '${off.toRadixString(16).toUpperCase().padLeft(7, '0')}  ',
                            style: const TextStyle(color: ReaColors.accentBlue),
                          ),
                          TextSpan(text: hexBuf.toString()),
                          TextSpan(
                            text: ' |$ascBuf|',
                            style: const TextStyle(color: ReaColors.accentAmber),
                          ),
                        ],
                      ),
                    ),
                  ),
                );
              },
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildScanTab(AnalysisReport r) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Text('Shannon Entropy Map', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w800)),
                    ReaPill(
                      text: '${r.overallEntropy.toStringAsFixed(2)} b/B',
                      color: r.overallEntropy >= 7.2 ? ReaColors.rose : ReaColors.emerald,
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(FormatUtils.entropyLabel(r.overallEntropy), style: TextStyle(fontSize: 12, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65))),
                const SizedBox(height: 10),
                EntropyChart(values: r.entropyMap, height: 118),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Custom YARA-Style Rule Scanner', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w800)),
                const SizedBox(height: 4),
                Text('Scan raw bytes with regex or wildcard hex (e.g. 7F 45 4C 46 ?? 02).', style: TextStyle(fontSize: 11.5, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65))),
                const SizedBox(height: 8),
                TextField(
                  controller: _customRuleCtrl,
                  decoration: InputDecoration(
                    hintText: _customRuleHex ? '50 4B 03 04 ??' : 'secret|token|https://.*',
                  ),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    FilterChip(
                      label: const Text('Hex Mode'),
                      selected: _customRuleHex,
                      onSelected: (v) => setState(() => _customRuleHex = v),
                    ),
                    const Spacer(),
                    FilledButton.icon(
                      onPressed: () {
                        final bytes = widget.rawBytes;
                        if (bytes == null) return;
                        final found = StringsAndScanner.customScan(bytes, _customRuleCtrl.text, isHex: _customRuleHex);
                        setState(() => _customResults = found);
                        showToast(context, 'Custom scan found ${found.length} match(es)');
                      },
                      icon: const Icon(Icons.search_rounded, size: 16),
                      label: const Text('Run Scan'),
                    ),
                  ],
                ),
                if (_customResults.isNotEmpty) ...[
                  const SizedBox(height: 10),
                  ..._customResults.take(30).map((f) => _findingTile(f)),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Text('Built-In Security & IOC Findings (${r.findings.length})', style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w800)),
        const SizedBox(height: 8),
        if (r.findings.isEmpty)
          const Card(
            child: Padding(
              padding: EdgeInsets.all(16),
              child: Text('No hardcoded secrets, weak crypto, or high-risk IOC signatures triggered in scanned bytes.'),
            ),
          )
        else
          ...r.findings.map((f) => _findingTile(f)),
      ],
    );
  }

  Widget _findingTile(ScanFinding f) {
    final c = severityColor(f.severity);
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      child: ListTile(
        contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
        leading: ReaPill(text: f.severityLabel, color: c, solid: f.severity == FindingSeverity.critical),
        title: Text(f.title, style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700)),
        subtitle: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(f.match, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 11, fontFamily: 'monospace')),
            const SizedBox(height: 2),
            Text('${FormatUtils.toHex(f.offset, pad: 6)} • ${f.description}', style: TextStyle(fontSize: 10.5, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.6))),
          ],
        ),
        onTap: () => _jumpToHexOffset(f.offset),
      ),
    );
  }

  Widget _buildEvidenceTab(AnalysisReport r) {
    final jsonStr = const JsonEncoder.withIndent('  ').convert(r.toEvidenceJson());
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            FilledButton.icon(
              onPressed: () => widget.onSaveToVault(r),
              icon: const Icon(Icons.bookmark_add_outlined, size: 16),
              label: const Text('Save to Vault'),
            ),
            OutlinedButton.icon(
              onPressed: () => copyWithToast(context, jsonStr, label: 'Evidence JSON'),
              icon: const Icon(Icons.copy_rounded, size: 16),
              label: const Text('Copy JSON'),
            ),
            OutlinedButton.icon(
              onPressed: () async {
                final f = await StorageService.writeExportFile('${r.fileName}.evidence.json', jsonStr);
                await NativeBridge.shareFile(f.path, mimeType: 'application/json', title: 'Share Evidence JSON');
              },
              icon: const Icon(Icons.share_rounded, size: 16),
              label: const Text('Share .json'),
            ),
            OutlinedButton.icon(
              onPressed: () async {
                final f = await StorageService.writeExportFile('${r.fileName}.report.md', r.toMarkdownReport());
                await NativeBridge.shareFile(f.path, mimeType: 'text/markdown', title: 'Share Markdown Report');
              },
              icon: const Icon(Icons.article_outlined, size: 16),
              label: const Text('Share .md'),
            ),
            OutlinedButton.icon(
              onPressed: widget.onAskAi,
              icon: const Icon(Icons.auto_awesome_rounded, size: 16),
              label: const Text('Ask AI'),
            ),
          ],
        ),
        if (r.recommendedCliCommands.isNotEmpty) ...[
          const SizedBox(height: 14),
          StructureSectionCard(
            section: StructureSection(
              title: 'Desktop REA Follow-Up Commands',
              iconName: 'code',
              codeBlock: r.recommendedCliCommands.join('\n'),
              codeLanguage: 'bash',
            ),
          ),
        ],
        const SizedBox(height: 12),
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: const Color(0xFF0A0E14),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: Theme.of(context).dividerColor),
          ),
          child: SelectableText(
            jsonStr.length > 20000 ? '${jsonStr.substring(0, 20000)}\n... (full JSON copied/exported)' : jsonStr,
            style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: Color(0xFFE2E8F0), height: 1.4),
          ),
        ),
      ],
    );
  }
}

class _MetricCard extends StatelessWidget {
  final String label;
  final String value;
  final Color color;
  final VoidCallback onTap;

  const _MetricCard({required this.label, required this.value, required this.color, required this.onTap});

  @override
  Widget build(BuildContext context) {
    return Expanded(
      child: Card(
        child: InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(14),
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 12, horizontal: 8),
            child: Column(
              children: [
                Text(value, style: TextStyle(fontSize: 20, fontWeight: FontWeight.w900, color: color)),
                const SizedBox(height: 2),
                Text(label, style: TextStyle(fontSize: 11, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65))),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
