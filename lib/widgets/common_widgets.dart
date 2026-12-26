import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import '../models/analysis_models.dart';
import '../theme/rea_theme.dart';

void showToast(BuildContext context, String msg) {
  ScaffoldMessenger.of(context).hideCurrentSnackBar();
  ScaffoldMessenger.of(context).showSnackBar(
    SnackBar(content: Text(msg), duration: const Duration(seconds: 2)),
  );
}

void copyWithToast(BuildContext context, String text, {String label = 'Copied'}) {
  Clipboard.setData(ClipboardData(text: text));
  showToast(context, '$label to clipboard');
}

Color categoryColor(String category) {
  switch (category.toLowerCase()) {
    case 'android':
      return ReaColors.emerald;
    case 'native':
      return ReaColors.accentBlue;
    case 'vm / web':
    case 'web / network':
      return ReaColors.purple;
    case 'ai / gpu':
      return ReaColors.cyan;
    case 'firmware':
    case 'games / roms':
      return ReaColors.orange;
    case 'managed':
      return ReaColors.accentAmber;
    default:
      return const Color(0xFF64748B);
  }
}

Color severityColor(FindingSeverity s) {
  switch (s) {
    case FindingSeverity.critical:
      return ReaColors.rose;
    case FindingSeverity.high:
      return ReaColors.orange;
    case FindingSeverity.medium:
      return ReaColors.accentAmber;
    case FindingSeverity.info:
      return ReaColors.accentBlue;
  }
}

class ReaPill extends StatelessWidget {
  final String text;
  final Color color;
  final bool solid;

  const ReaPill({super.key, required this.text, required this.color, this.solid = false});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: solid ? color : color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: color.withValues(alpha: solid ? 1.0 : 0.4)),
      ),
      child: Text(
        text,
        style: TextStyle(
          fontSize: 10,
          fontWeight: FontWeight.w700,
          letterSpacing: 0.4,
          color: solid ? Colors.white : color,
        ),
      ),
    );
  }
}

class EntropyChart extends StatelessWidget {
  final List<double> values;
  final double height;

  const EntropyChart({super.key, required this.values, this.height = 110});

  @override
  Widget build(BuildContext context) {
    if (values.isEmpty) {
      return SizedBox(
        height: height,
        child: const Center(child: Text('No entropy data')),
      );
    }
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Container(
      height: height,
      padding: const EdgeInsets.fromLTRB(8, 10, 8, 8),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF0E1420) : const Color(0xFFF1F5F9),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: Theme.of(context).dividerColor),
      ),
      child: CustomPaint(
        painter: _EntropyPainter(values, isDark),
        size: Size.infinite,
      ),
    );
  }
}

class _EntropyPainter extends CustomPainter {
  final List<double> values;
  final bool isDark;
  _EntropyPainter(this.values, this.isDark);

  @override
  void paint(Canvas canvas, Size size) {
    // Reference line at 7.2 (packing threshold)
    final threshY = size.height * (1 - 7.2 / 8.0);
    final dashPaint = Paint()
      ..color = ReaColors.rose.withValues(alpha: 0.5)
      ..strokeWidth = 1;
    for (double x = 0; x < size.width; x += 8) {
      canvas.drawLine(Offset(x, threshY), Offset(x + 4, threshY), dashPaint);
    }

    final barW = size.width / values.length;
    for (var i = 0; i < values.length; i++) {
      final v = values[i].clamp(0.0, 8.0);
      final frac = v / 8.0;
      final bh = (frac * size.height).clamp(2.0, size.height);
      final Color c;
      if (v >= 7.2) {
        c = ReaColors.rose;
      } else if (v >= 6.2) {
        c = ReaColors.accentAmber;
      } else if (v >= 3.5) {
        c = ReaColors.accentBlue;
      } else {
        c = ReaColors.emerald;
      }
      final paint = Paint()..color = c.withValues(alpha: isDark ? 0.85 : 0.9);
      canvas.drawRRect(
        RRect.fromRectAndRadius(
          Rect.fromLTWH(i * barW + 0.5, size.height - bh, (barW - 1.0).clamp(1.0, 20.0), bh),
          const Radius.circular(1.5),
        ),
        paint,
      );
    }
  }

  @override
  bool shouldRepaint(covariant _EntropyPainter oldDelegate) => oldDelegate.values != values;
}

class DiffHeatmapBar extends StatelessWidget {
  final List<int> percents;
  const DiffHeatmapBar({super.key, required this.percents});

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: 28,
      child: Row(
        children: percents.map((pct) {
          final Color c;
          if (pct == 0) {
            c = ReaColors.emerald.withValues(alpha: 0.45);
          } else if (pct < 25) {
            c = ReaColors.accentAmber;
          } else if (pct < 70) {
            c = ReaColors.orange;
          } else {
            c = ReaColors.rose;
          }
          return Expanded(
            child: Container(
              margin: const EdgeInsets.symmetric(horizontal: 0.4),
              decoration: BoxDecoration(color: c, borderRadius: BorderRadius.circular(1.5)),
            ),
          );
        }).toList(),
      ),
    );
  }
}

class KeyValueRow extends StatelessWidget {
  final KeyValueEntry entry;
  const KeyValueRow({super.key, required this.entry});

  @override
  Widget build(BuildContext context) {
    final valueColor = entry.isWarning
        ? ReaColors.rose
        : entry.isSuccess
            ? ReaColors.emerald
            : Theme.of(context).colorScheme.onSurface;
    return InkWell(
      onLongPress: () => copyWithToast(context, entry.value, label: entry.key),
      onTap: () => copyWithToast(context, entry.value, label: entry.key),
      borderRadius: BorderRadius.circular(6),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 6, horizontal: 2),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SizedBox(
              width: 122,
              child: Text(
                entry.key,
                style: TextStyle(
                  fontSize: 12,
                  color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65),
                ),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Wrap(
                crossAxisAlignment: WrapCrossAlignment.center,
                spacing: 6,
                runSpacing: 4,
                children: [
                  Text(
                    entry.value,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      fontFamily: 'monospace',
                      color: valueColor,
                    ),
                  ),
                  if (entry.badge != null) ReaPill(text: entry.badge!, color: entry.isWarning ? ReaColors.rose : ReaColors.accentBlue),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class StructureSectionCard extends StatelessWidget {
  final StructureSection section;
  final bool initiallyExpanded;

  const StructureSectionCard({super.key, required this.section, this.initiallyExpanded = true});

  IconData _iconFor(String? name) {
    switch (name) {
      case 'android':
        return Icons.android_rounded;
      case 'security':
        return Icons.shield_outlined;
      case 'memory':
        return Icons.memory_rounded;
      case 'code':
        return Icons.code_rounded;
      case 'layers':
        return Icons.layers_outlined;
      case 'table':
        return Icons.table_chart_outlined;
      case 'link':
        return Icons.link_rounded;
      case 'network':
        return Icons.hub_outlined;
      case 'archive':
        return Icons.folder_zip_outlined;
      case 'storage':
        return Icons.storage_rounded;
      case 'warning':
        return Icons.warning_amber_rounded;
      default:
        return Icons.description_outlined;
    }
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Theme(
        data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
        child: ExpansionTile(
          initiallyExpanded: initiallyExpanded,
          tilePadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 2),
          childrenPadding: const EdgeInsets.fromLTRB(14, 0, 14, 14),
          leading: Icon(_iconFor(section.iconName), size: 20, color: ReaColors.accentBlue),
          title: Text(
            section.title,
            style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
          ),
          subtitle: section.subtitle != null
              ? Text(section.subtitle!, style: TextStyle(fontSize: 11, color: Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.6)))
              : null,
          children: [
            if (section.entries.isNotEmpty) ...[
              ...section.entries.map((e) => KeyValueRow(entry: e)),
              const SizedBox(height: 6),
            ],
            if (section.chips.isNotEmpty)
              Align(
                alignment: Alignment.centerLeft,
                child: Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: section.chips
                      .map(
                        (c) => InkWell(
                          onTap: () => copyWithToast(context, c),
                          borderRadius: BorderRadius.circular(8),
                          child: Container(
                            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 5),
                            decoration: BoxDecoration(
                              color: isDark ? ReaColors.surfaceElevatedDark : const Color(0xFFF1F5F9),
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(color: Theme.of(context).dividerColor),
                            ),
                            child: Text(c, style: const TextStyle(fontSize: 11, fontFamily: 'monospace')),
                          ),
                        ),
                      )
                      .toList(),
                ),
              ),
            if (section.tableRows.isNotEmpty && section.tableColumns.isNotEmpty) ...[
              const SizedBox(height: 6),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: DataTable(
                  headingRowHeight: 34,
                  dataRowMinHeight: 32,
                  dataRowMaxHeight: 46,
                  columnSpacing: 16,
                  horizontalMargin: 8,
                  columns: section.tableColumns
                      .map((c) => DataColumn(
                            label: Text(c, style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w700)),
                          ))
                      .toList(),
                  rows: section.tableRows
                      .map((row) => DataRow(
                            cells: section.tableColumns
                                .map((c) => DataCell(
                                      Text(row[c] ?? '', style: const TextStyle(fontSize: 11, fontFamily: 'monospace')),
                                      onTap: () => copyWithToast(context, row[c] ?? ''),
                                    ))
                                .toList(),
                          ))
                      .toList(),
                ),
              ),
            ],
            if (section.codeBlock != null && section.codeBlock!.isNotEmpty) ...[
              const SizedBox(height: 6),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: isDark ? const Color(0xFF0A0E14) : const Color(0xFFF8FAFC),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: Theme.of(context).dividerColor),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Text(
                          (section.codeLanguage ?? 'text').toUpperCase(),
                          style: const TextStyle(fontSize: 10, fontWeight: FontWeight.w700, color: ReaColors.accentAmber),
                        ),
                        InkWell(
                          onTap: () => copyWithToast(context, section.codeBlock!, label: 'Code'),
                          child: const Row(
                            children: [
                              Icon(Icons.copy_rounded, size: 13, color: ReaColors.accentBlue),
                              SizedBox(width: 4),
                              Text('Copy', style: TextStyle(fontSize: 11, color: ReaColors.accentBlue)),
                            ],
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 6),
                    SingleChildScrollView(
                      scrollDirection: Axis.horizontal,
                      child: SelectableText(
                        section.codeBlock!,
                        style: const TextStyle(fontSize: 11, fontFamily: 'monospace', height: 1.4),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
