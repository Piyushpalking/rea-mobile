import 'dart:convert';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import '../models/analysis_models.dart';
import '../services/native_bridge.dart';
import '../services/remote_bridge_service.dart';
import '../theme/rea_theme.dart';
import '../widgets/common_widgets.dart';

class ConnectScreen extends StatefulWidget {
  final AppSettings settings;
  final List<CatalogTool> catalog;
  final AnalysisReport? activeReport;
  final int initialTab;
  final Future<void> Function(AppSettings next) onSaveSettings;

  const ConnectScreen({
    super.key,
    required this.settings,
    required this.catalog,
    required this.activeReport,
    this.initialTab = 0,
    required this.onSaveSettings,
  });

  @override
  State<ConnectScreen> createState() => _ConnectScreenState();
}

class _ConnectScreenState extends State<ConnectScreen> with SingleTickerProviderStateMixin {
  late TabController _tabCtrl;

  // Bridge state
  late TextEditingController _bridgeUrlCtrl;
  late TextEditingController _bridgeTokenCtrl;
  final TextEditingController _toolNameCtrl = TextEditingController(text: 'inspect_artifact');
  final TextEditingController _toolArgsCtrl = TextEditingController(text: '{}');
  bool _bridgeBusy = false;
  String? _bridgeStatus;
  List<String> _remoteTools = const [];
  String? _bridgeOutput;

  // AI Agent state
  late TextEditingController _aiEndpointCtrl;
  late TextEditingController _aiModelCtrl;
  late TextEditingController _aiKeyCtrl;
  late String _aiProvider;
  final TextEditingController _aiPromptCtrl = TextEditingController();
  final List<({String role, String text})> _chat = [];
  bool _aiBusy = false;

  // Catalog state
  String _catalogQuery = '';
  String _catalogTier = 'all';

  @override
  void initState() {
    super.initState();
    _tabCtrl = TabController(length: 4, vsync: this, initialIndex: widget.initialTab.clamp(0, 3));
    _bridgeUrlCtrl = TextEditingController(text: widget.settings.bridge.url);
    _bridgeTokenCtrl = TextEditingController(text: widget.settings.bridge.token);
    _aiProvider = widget.settings.ai.provider;
    _aiEndpointCtrl = TextEditingController(text: widget.settings.ai.endpoint);
    _aiModelCtrl = TextEditingController(text: widget.settings.ai.model);
    _aiKeyCtrl = TextEditingController(text: widget.settings.ai.apiKey);
  }

  @override
  void didUpdateWidget(covariant ConnectScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.initialTab != oldWidget.initialTab && widget.initialTab != _tabCtrl.index) {
      _tabCtrl.animateTo(widget.initialTab.clamp(0, 3));
    }
  }

  @override
  void dispose() {
    _tabCtrl.dispose();
    _bridgeUrlCtrl.dispose();
    _bridgeTokenCtrl.dispose();
    _toolNameCtrl.dispose();
    _toolArgsCtrl.dispose();
    _aiEndpointCtrl.dispose();
    _aiModelCtrl.dispose();
    _aiKeyCtrl.dispose();
    _aiPromptCtrl.dispose();
    super.dispose();
  }

  Future<void> _saveBridgeConfig() async {
    await widget.onSaveSettings(
      widget.settings.copyWith(
        bridge: BridgeConfig(url: _bridgeUrlCtrl.text.trim(), token: _bridgeTokenCtrl.text.trim()),
      ),
    );
    if (mounted) showToast(context, 'Bridge settings saved');
  }

  Future<void> _testBridge() async {
    await _saveBridgeConfig();
    setState(() {
      _bridgeBusy = true;
      _bridgeStatus = null;
    });
    final res = await RemoteBridgeService.testAndListTools(
      BridgeConfig(url: _bridgeUrlCtrl.text.trim(), token: _bridgeTokenCtrl.text.trim()),
    );
    if (!mounted) return;
    final tools = <String>[];
    if (res.ok && res.data is Map && res.data['tools'] is List) {
      for (final t in res.data['tools'] as List) {
        if (t is Map && t['name'] != null) tools.add(t['name'].toString());
      }
    }
    setState(() {
      _bridgeBusy = false;
      _bridgeStatus = res.ok ? '${res.message} • ${tools.length} remote tool(s)' : res.message;
      _remoteTools = tools;
      _bridgeOutput = res.data != null ? const JsonEncoder.withIndent('  ').convert(res.data) : null;
    });
  }

  Future<void> _runRemoteTool() async {
    Map<String, dynamic> args = {};
    try {
      final parsed = jsonDecode(_toolArgsCtrl.text.trim().isEmpty ? '{}' : _toolArgsCtrl.text.trim());
      if (parsed is Map<String, dynamic>) args = parsed;
    } catch (e) {
      showToast(context, 'Invalid JSON arguments: $e');
      return;
    }
    setState(() => _bridgeBusy = true);
    final res = await RemoteBridgeService.callTool(
      BridgeConfig(url: _bridgeUrlCtrl.text.trim(), token: _bridgeTokenCtrl.text.trim()),
      _toolNameCtrl.text.trim(),
      args,
    );
    if (!mounted) return;
    setState(() {
      _bridgeBusy = false;
      _bridgeStatus = res.message;
      _bridgeOutput = res.data != null ? const JsonEncoder.withIndent('  ').convert(res.data) : res.message;
    });
  }

  Future<void> _saveAiConfig() async {
    await widget.onSaveSettings(
      widget.settings.copyWith(
        ai: AiConfig(
          provider: _aiProvider,
          endpoint: _aiEndpointCtrl.text.trim(),
          model: _aiModelCtrl.text.trim(),
          apiKey: _aiKeyCtrl.text.trim(),
        ),
      ),
    );
    if (mounted) showToast(context, 'AI configuration saved locally');
  }

  Future<void> _sendAiPrompt(String prompt) async {
    final q = prompt.trim();
    if (q.isEmpty) return;
    _aiPromptCtrl.clear();
    setState(() {
      _chat.add((role: 'user', text: q));
      _aiBusy = true;
    });
    final res = await RemoteBridgeService.askAiAgent(
      config: AiConfig(
        provider: _aiProvider,
        endpoint: _aiEndpointCtrl.text.trim(),
        model: _aiModelCtrl.text.trim(),
        apiKey: _aiKeyCtrl.text.trim(),
      ),
      question: q,
      activeReport: widget.activeReport,
    );
    if (!mounted) return;
    setState(() {
      _aiBusy = false;
      _chat.add((role: 'assistant', text: res.ok ? res.data.toString() : '⚠️ ${res.message}'));
    });
  }

  Future<void> _showAssetDoc(String title, String assetPath) async {
    final text = await rootBundle.loadString(assetPath);
    if (!mounted) return;
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: double.maxFinite,
          height: 400,
          child: SingleChildScrollView(
            child: SelectableText(text, style: const TextStyle(fontSize: 11.5, fontFamily: 'monospace')),
          ),
        ),
        actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close'))],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Connect & Catalog', style: TextStyle(fontWeight: FontWeight.w800)),
        bottom: TabBar(
          controller: _tabCtrl,
          tabs: [
            const Tab(text: 'Bridge'),
            const Tab(text: 'AI Agent'),
            Tab(text: 'Catalog (${widget.catalog.length})'),
            const Tab(text: 'Settings'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabCtrl,
        children: [
          _buildBridgeTab(),
          _buildAiTab(),
          _buildCatalogTab(),
          _buildSettingsTab(),
        ],
      ),
    );
  }

  Widget _buildBridgeTab() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Remote REA MCP Bridge', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w800)),
                const SizedBox(height: 4),
                Text(
                  'Connect to a PC or Linux server running an HTTP/JSON-RPC MCP bridge for REA to run PC-only engines (Ghidra, IDA, Hopper, Kuna, JADX, Apktool, Frida, GDB, Rizin, TShark) from your phone.',
                  style: TextStyle(fontSize: 12, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.7)),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _bridgeUrlCtrl,
                  decoration: const InputDecoration(labelText: 'MCP Server URL', hintText: 'http://192.168.1.50:3000/mcp'),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _bridgeTokenCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(labelText: 'Bearer Token (optional)', hintText: 'Stored on-device only'),
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    FilledButton.icon(
                      onPressed: _bridgeBusy ? null : _testBridge,
                      icon: _bridgeBusy
                          ? const SizedBox(width: 15, height: 15, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white))
                          : const Icon(Icons.wifi_tethering_rounded, size: 17),
                      label: const Text('Connect & List Tools'),
                    ),
                    const SizedBox(width: 8),
                    OutlinedButton(onPressed: _saveBridgeConfig, child: const Text('Save')),
                  ],
                ),
                if (_bridgeStatus != null) ...[
                  const SizedBox(height: 10),
                  Text(_bridgeStatus!, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                ],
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
                const Text('Invoke Remote Tool', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w800)),
                const SizedBox(height: 8),
                if (_remoteTools.isNotEmpty) ...[
                  SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Row(
                      children: _remoteTools.take(20).map((t) {
                        return Padding(
                          padding: const EdgeInsets.only(right: 6, bottom: 8),
                          child: ActionChip(
                            label: Text(t, style: const TextStyle(fontSize: 10.5, fontFamily: 'monospace')),
                            onPressed: () => setState(() => _toolNameCtrl.text = t),
                          ),
                        );
                      }).toList(),
                    ),
                  ),
                ],
                TextField(controller: _toolNameCtrl, decoration: const InputDecoration(labelText: 'Tool Name')),
                const SizedBox(height: 8),
                TextField(
                  controller: _toolArgsCtrl,
                  maxLines: 3,
                  decoration: const InputDecoration(labelText: 'JSON Arguments', hintText: '{"path": "/tmp/app.apk"}'),
                ),
                const SizedBox(height: 10),
                FilledButton.tonalIcon(
                  onPressed: _bridgeBusy ? null : _runRemoteTool,
                  icon: const Icon(Icons.play_arrow_rounded),
                  label: const Text('Execute Remote Call'),
                ),
              ],
            ),
          ),
        ),
        if (_bridgeOutput != null) ...[
          const SizedBox(height: 12),
          StructureSectionCard(
            section: StructureSection(
              title: 'Bridge Response',
              iconName: 'code',
              codeBlock: _bridgeOutput!.length > 8000 ? '${_bridgeOutput!.substring(0, 8000)}\n...' : _bridgeOutput,
              codeLanguage: 'json',
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildAiTab() {
    final quickPrompts = [
      'Summarize what this artifact does and key risks.',
      'Audit Android permissions & exported components.',
      'Explain any suspicious findings or secrets.',
      'Give me next desktop REA commands to run.',
    ];

    return Column(
      children: [
        ExpansionTile(
          title: const Text('AI Provider Settings (Optional)', style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w700)),
          subtitle: Text(
            _aiKeyCtrl.text.isEmpty ? 'No API key set • Stored locally only' : '$_aiProvider • ${_aiModelCtrl.text}',
            style: const TextStyle(fontSize: 11),
          ),
          childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
          children: [
            DropdownButtonFormField<String>(
              initialValue: _aiProvider,
              decoration: const InputDecoration(labelText: 'Provider'),
              items: const [
                DropdownMenuItem(value: 'openai', child: Text('OpenAI / Compatible')),
                DropdownMenuItem(value: 'gemini', child: Text('Google Gemini')),
                DropdownMenuItem(value: 'anthropic', child: Text('Anthropic Claude')),
              ],
              onChanged: (v) {
                if (v == null) return;
                setState(() {
                  _aiProvider = v;
                  if (v == 'gemini') {
                    _aiModelCtrl.text = 'gemini-2.0-flash';
                  } else if (v == 'anthropic') {
                    _aiEndpointCtrl.text = 'https://api.anthropic.com/v1/messages';
                    _aiModelCtrl.text = 'claude-3-5-sonnet-latest';
                  } else {
                    _aiEndpointCtrl.text = 'https://api.openai.com/v1/chat/completions';
                    _aiModelCtrl.text = 'gpt-4o-mini';
                  }
                });
              },
            ),
            const SizedBox(height: 8),
            TextField(controller: _aiModelCtrl, decoration: const InputDecoration(labelText: 'Model')),
            if (_aiProvider != 'gemini') ...[
              const SizedBox(height: 8),
              TextField(controller: _aiEndpointCtrl, decoration: const InputDecoration(labelText: 'Endpoint URL')),
            ],
            const SizedBox(height: 8),
            TextField(controller: _aiKeyCtrl, obscureText: true, decoration: const InputDecoration(labelText: 'API Key (never uploaded except to provider)')),
            const SizedBox(height: 8),
            Align(
              alignment: Alignment.centerRight,
              child: FilledButton(onPressed: _saveAiConfig, child: const Text('Save Key Locally')),
            ),
          ],
        ),
        if (widget.activeReport != null)
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
            color: ReaColors.accentBlue.withValues(alpha: 0.12),
            child: Text(
              'Grounded in: ${widget.activeReport!.fileName} (${widget.activeReport!.formatId.toUpperCase()})',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600, color: ReaColors.accentBlue),
            ),
          ),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.fromLTRB(12, 8, 12, 4),
          child: Row(
            children: quickPrompts
                .map(
                  (p) => Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: ActionChip(
                      label: Text(p, style: const TextStyle(fontSize: 11)),
                      onPressed: _aiBusy ? null : () => _sendAiPrompt(p),
                    ),
                  ),
                )
                .toList(),
          ),
        ),
        Expanded(
          child: _chat.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(
                      'Ask questions about your active Evidence report.\nAdd your own OpenAI, Gemini, or Anthropic API key above to run AI investigations directly from mobile.',
                      textAlign: TextAlign.center,
                      style: TextStyle(color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.6)),
                    ),
                  ),
                )
              : ListView.builder(
                  padding: const EdgeInsets.all(14),
                  itemCount: _chat.length,
                  itemBuilder: (_, idx) {
                    final msg = _chat[idx];
                    final isUser = msg.role == 'user';
                    return Align(
                      alignment: isUser ? Alignment.centerRight : Alignment.centerLeft,
                      child: Container(
                        constraints: const BoxConstraints(maxWidth: 320),
                        margin: const EdgeInsets.only(bottom: 10),
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: isUser ? ReaColors.accentBlue : Theme.of(context).colorScheme.surface,
                          borderRadius: BorderRadius.circular(14),
                          border: isUser ? null : Border.all(color: Theme.of(context).dividerColor),
                        ),
                        child: SelectableText(
                          msg.text,
                          style: TextStyle(fontSize: 12.5, color: isUser ? Colors.white : null),
                        ),
                      ),
                    );
                  },
                ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 6, 12, 12),
          child: Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _aiPromptCtrl,
                  decoration: const InputDecoration(hintText: 'Ask REA Assistant…', isDense: true),
                  onSubmitted: _sendAiPrompt,
                ),
              ),
              const SizedBox(width: 8),
              IconButton.filled(
                onPressed: _aiBusy ? null : () => _sendAiPrompt(_aiPromptCtrl.text),
                icon: _aiBusy
                    ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white))
                    : const Icon(Icons.send_rounded, size: 18),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildCatalogTab() {
    final q = _catalogQuery.trim().toLowerCase();
    final filtered = widget.catalog.where((t) {
      if (_catalogTier != 'all' && t.tier != _catalogTier) return false;
      if (q.isEmpty) return true;
      return t.name.toLowerCase().contains(q) ||
          t.family.toLowerCase().contains(q) ||
          t.description.toLowerCase().contains(q);
    }).toList();

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: Column(
            children: [
              TextField(
                decoration: InputDecoration(
                  hintText: 'Search ${widget.catalog.length} REA 7.1.0 tools…',
                  prefixIcon: const Icon(Icons.search_rounded),
                ),
                onChanged: (v) => setState(() => _catalogQuery = v),
              ),
              const SizedBox(height: 8),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: [
                    ('all', 'All'),
                    ('on_device', 'On-Device'),
                    ('hybrid', 'Hybrid'),
                    ('remote_bridge', 'Remote Bridge'),
                  ].map((pair) {
                    return Padding(
                      padding: const EdgeInsets.only(right: 6),
                      child: ChoiceChip(
                        label: Text(pair.$2, style: const TextStyle(fontSize: 11)),
                        selected: _catalogTier == pair.$1,
                        onSelected: (_) => setState(() => _catalogTier = pair.$1),
                      ),
                    );
                  }).toList(),
                ),
              ),
            ],
          ),
        ),
        Expanded(
          child: ListView.builder(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 20),
            itemCount: filtered.length,
            itemBuilder: (_, idx) {
              final t = filtered[idx];
              final tierColor = t.tier == 'on_device'
                  ? ReaColors.emerald
                  : t.tier == 'hybrid'
                      ? ReaColors.accentAmber
                      : ReaColors.accentBlue;
              return Card(
                margin: const EdgeInsets.only(bottom: 8),
                child: ListTile(
                  contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                  title: Row(
                    children: [
                      Expanded(
                        child: Text(
                          t.name,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 12.5, fontFamily: 'monospace', fontWeight: FontWeight.w700),
                        ),
                      ),
                      const SizedBox(width: 6),
                      ReaPill(text: t.tier == 'on_device' ? 'MOBILE' : t.tier == 'hybrid' ? 'HYBRID' : 'BRIDGE', color: tierColor),
                    ],
                  ),
                  subtitle: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const SizedBox(height: 3),
                      Text(t.description, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 11.5)),
                      const SizedBox(height: 4),
                      Text(t.family.toUpperCase(), style: TextStyle(fontSize: 10, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.5))),
                    ],
                  ),
                  onTap: () => copyWithToast(context, t.cliCommand, label: 'CLI command'),
                ),
              );
            },
          ),
        ),
      ],
    );
  }

  Widget _buildSettingsTab() {
    final s = widget.settings;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Column(
            children: [
              SwitchListTile(
                title: const Text('Dark Mode', style: TextStyle(fontWeight: FontWeight.w700)),
                subtitle: const Text('Obsidian developer theme matching REA'),
                value: s.darkMode,
                onChanged: (v) => widget.onSaveSettings(s.copyWith(darkMode: v)),
              ),
              const Divider(height: 1),
              ListTile(
                title: const Text('Minimum String Length', style: TextStyle(fontWeight: FontWeight.w700)),
                subtitle: Text('Currently ${s.minStringLength} chars'),
                trailing: SegmentedButton<int>(
                  segments: const [
                    ButtonSegment(value: 4, label: Text('4')),
                    ButtonSegment(value: 5, label: Text('5')),
                    ButtonSegment(value: 8, label: Text('8')),
                  ],
                  selected: {s.minStringLength},
                  onSelectionChanged: (set) => widget.onSaveSettings(s.copyWith(minStringLength: set.first)),
                ),
              ),
              const Divider(height: 1),
              ListTile(
                title: const Text('Max Strings Extracted', style: TextStyle(fontWeight: FontWeight.w700)),
                subtitle: Text('Limit: ${s.maxStrings} strings'),
                trailing: DropdownButton<int>(
                  value: s.maxStrings,
                  items: const [
                    DropdownMenuItem(value: 1000, child: Text('1,000')),
                    DropdownMenuItem(value: 2000, child: Text('2,000')),
                    DropdownMenuItem(value: 5000, child: Text('5,000')),
                  ],
                  onChanged: (v) {
                    if (v != null) widget.onSaveSettings(s.copyWith(maxStrings: v));
                  },
                ),
              ),
              const Divider(height: 1),
              ListTile(
                leading: const Icon(Icons.cleaning_services_outlined),
                title: const Text('Clear Temporary Import/Export Cache'),
                onTap: () async {
                  await NativeBridge.clearCache();
                  if (mounted) showToast(context, 'Cache cleared');
                },
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Column(
            children: [
              ListTile(
                leading: ClipRRect(
                  borderRadius: BorderRadius.circular(8),
                  child: Image.asset('assets/rea_logo.png', width: 38, height: 38),
                ),
                title: const Text('REA Mobile v1.0.0', style: TextStyle(fontWeight: FontWeight.w800)),
                subtitle: const Text('Mobile port inspired by github.com/morluto/rea v7.1.0'),
              ),
              const Divider(height: 1),
              ListTile(
                leading: const Icon(Icons.gavel_outlined),
                title: const Text('MIT License'),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => _showAssetDoc('MIT License (morluto/rea)', 'assets/LICENSE.txt'),
              ),
              const Divider(height: 1),
              ListTile(
                leading: const Icon(Icons.shield_outlined),
                title: const Text('Responsible Use Disclaimer'),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => _showAssetDoc('Disclaimer', 'assets/DISCLAIMER.md'),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
