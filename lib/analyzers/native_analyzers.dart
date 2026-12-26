import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';
import '../core/format_utils.dart';
import '../models/analysis_models.dart';

class NativeAnalyzers {
  static List<StructureSection> analyzeElf(Uint8List bytes) {
    if (bytes.length < 52) return const [];
    final r = ByteReader(bytes);
    final elfClass = r.u8(4); // 1=32, 2=64
    final is64 = elfClass == 2;
    final endianByte = r.u8(5); // 1=LE, 2=BE
    final le = endianByte != 2;
    final osAbi = r.u8(7);
    final eType = r.u16(le, 16);
    final eMachine = r.u16(le, 18);

    final entry = is64 ? r.u64(le, 24) : r.u32(le, 24);
    final phoff = is64 ? r.u64(le, 32) : r.u32(le, 28);
    final shoff = is64 ? r.u64(le, 40) : r.u32(le, 32);
    final phentsize = is64 ? r.u16(le, 54) : r.u16(le, 42);
    final phnum = is64 ? r.u16(le, 56) : r.u16(le, 44);
    final shentsize = is64 ? r.u16(le, 58) : r.u16(le, 46);
    final shnum = is64 ? r.u16(le, 60) : r.u16(le, 48);
    final shstrndx = is64 ? r.u16(le, 62) : r.u16(le, 50);

    bool hasNx = false;
    bool hasRelro = false;
    bool hasBindNow = false;
    bool hasInterpreter = false;
    String interpreter = '';
    String buildId = '';
    bool hasRwxSegment = false;
    final phRows = <Map<String, String>>[];

    final maxPh = math.min(phnum, 48);
    for (var i = 0; i < maxPh; i++) {
      final p = phoff + i * phentsize;
      if (phentsize < 32 || !r.has(is64 ? 56 : 32, p)) break;
      final pType = r.u32(le, p);
      final pFlags = is64 ? r.u32(le, p + 4) : r.u32(le, p + 24);
      final pOffset = is64 ? r.u64(le, p + 8) : r.u32(le, p + 4);
      final pVaddr = is64 ? r.u64(le, p + 16) : r.u32(le, p + 8);
      final pFilesz = is64 ? r.u64(le, p + 32) : r.u32(le, p + 16);
      final pMemsz = is64 ? r.u64(le, p + 40) : r.u32(le, p + 20);

      final flagStr = '${(pFlags & 4) != 0 ? 'R' : '-'}${(pFlags & 2) != 0 ? 'W' : '-'}${(pFlags & 1) != 0 ? 'X' : '-'}';
      if (pType == 0x6474E551) {
        // PT_GNU_STACK
        hasNx = (pFlags & 1) == 0;
      } else if (pType == 0x6474E552) {
        hasRelro = true;
      } else if (pType == 3 && pOffset > 0 && pFilesz > 0 && pOffset + pFilesz <= bytes.length) {
        hasInterpreter = true;
        interpreter = r.cString(pOffset, maxLen: math.min(pFilesz, 128));
      } else if (pType == 1 && (pFlags & 2) != 0 && (pFlags & 1) != 0) {
        hasRwxSegment = true;
      } else if (pType == 4 && pOffset > 0 && pFilesz >= 16 && pOffset + pFilesz <= bytes.length) {
        // PT_NOTE — try to extract GNU Build ID
        final nr = ByteReader(bytes);
        var np = pOffset;
        final nEnd = math.min(bytes.length, pOffset + pFilesz);
        while (np + 12 <= nEnd) {
          final namesz = nr.u32(le, np);
          final descsz = nr.u32(le, np + 4);
          final ntype = nr.u32(le, np + 8);
          np += 12;
          final nameEnd = np + ((namesz + 3) & ~3);
          final descStart = nameEnd;
          final descEnd = descStart + ((descsz + 3) & ~3);
          if (descEnd > nEnd) break;
          if (ntype == 3 && namesz >= 3 && r.ascii(np, 3) == 'GNU' && descsz > 0 && descsz <= 32) {
            buildId = FormatUtils.bytesToHex(r.slice(descStart, descsz), maxBytes: 32, sep: '').toLowerCase();
          }
          np = descEnd;
        }
      }

      phRows.add({
        'Type': _elfPhType(pType),
        'Flags': flagStr,
        'Offset': FormatUtils.toHex(pOffset, pad: 6),
        'VAddr': FormatUtils.toHex(pVaddr, pad: is64 ? 8 : 6),
        'FileSz': FormatUtils.formatBytes(pFilesz),
        'MemSz': FormatUtils.formatBytes(pMemsz),
      });
    }

    // Section headers + shstrtab
    var shstrOff = 0;
    var shstrSize = 0;
    if (shoff > 0 && shstrndx < shnum && shentsize >= 40) {
      final sp = shoff + shstrndx * shentsize;
      if (r.has(is64 ? 64 : 40, sp)) {
        shstrOff = is64 ? r.u64(le, sp + 24) : r.u32(le, sp + 16);
        shstrSize = is64 ? r.u64(le, sp + 32) : r.u32(le, sp + 20);
      }
    }

    final shRows = <Map<String, String>>[];
    final dwarfSections = <String>[];
    final neededLibs = <String>[];
    bool hasStackCanary = false;
    bool hasGoBuildInfo = false;
    bool hasRustMarker = false;
    bool hasDartSnapshot = false;

    final maxSh = math.min(shnum, 80);
    for (var i = 0; i < maxSh; i++) {
      final sp = shoff + i * shentsize;
      if (shoff == 0 || shentsize < 40 || !r.has(is64 ? 64 : 40, sp)) break;
      final nameIdx = r.u32(le, sp);
      final sType = r.u32(le, sp + 4);
      final sFlags = is64 ? r.u64(le, sp + 8) : r.u32(le, sp + 8);
      final sAddr = is64 ? r.u64(le, sp + 16) : r.u32(le, sp + 12);
      final sOff = is64 ? r.u64(le, sp + 24) : r.u32(le, sp + 16);
      final sSize = is64 ? r.u64(le, sp + 32) : r.u32(le, sp + 20);

      var sName = '';
      if (shstrOff > 0 && nameIdx < shstrSize && shstrOff + nameIdx < bytes.length) {
        sName = r.cString(shstrOff + nameIdx, maxLen: 64);
      }
      if (sName.startsWith('.debug_')) dwarfSections.add(sName);
      if (sName == '.go.buildinfo') hasGoBuildInfo = true;

      var entStr = '-';
      if (sType != 8 && sOff > 0 && sSize > 0 && sOff < bytes.length) {
        final end = math.min(bytes.length, sOff + math.min(sSize, 262144)).toInt();
        entStr = FormatUtils.shannonEntropy(bytes, sOff, end).toStringAsFixed(2);
      }

      shRows.add({
        'Name': sName.isEmpty ? '[$i]' : sName,
        'Type': _elfShType(sType),
        'Offset': FormatUtils.toHex(sOff, pad: 6),
        'Addr': FormatUtils.toHex(sAddr, pad: 6),
        'Size': FormatUtils.formatBytes(sSize),
        'Flags': '${(sFlags & 2) != 0 ? 'A' : ''}${(sFlags & 1) != 0 ? 'W' : ''}${(sFlags & 4) != 0 ? 'X' : ''}',
        'Ent': entStr,
      });
    }

    // Quick binary signature checks (canary, Go, Rust, Dart, BIND_NOW)
    final scanText = latin1.decode(
      bytes.length > 2 * 1024 * 1024 ? Uint8List.sublistView(bytes, 0, 2 * 1024 * 1024) : bytes,
    );
    if (scanText.contains('__stack_chk_fail')) hasStackCanary = true;
    if (scanText.contains('\xff Go buildinf:')) hasGoBuildInfo = true;
    if (scanText.contains('rustc/') || scanText.contains('.cargo/registry')) hasRustMarker = true;
    if (scanText.contains('_kDartIsolateSnapshotData') || scanText.contains('_kDartVmSnapshotData')) {
      hasDartSnapshot = true;
    }
    if (scanText.contains('BIND_NOW')) hasBindNow = true;

    // Extract .so library references heuristic
    final libMatches = RegExp(r'lib[A-Za-z0-9_+-]{1,40}\.so(?:\.[0-9]+)*').allMatches(scanText);
    final libSet = <String>{};
    for (final m in libMatches) {
      libSet.add(m.group(0)!);
      if (libSet.length >= 25) break;
    }
    neededLibs.addAll(libSet.toList()..sort());

    final isPie = eType == 3;
    final sections = <StructureSection>[
      StructureSection(
        title: 'ELF Header (${is64 ? 'ELF64' : 'ELF32'})',
        iconName: 'memory',
        entries: [
          KeyValueEntry(key: 'Class / Endian', value: '${is64 ? '64-bit' : '32-bit'} / ${le ? 'Little Endian' : 'Big Endian'}'),
          KeyValueEntry(key: 'Machine Arch', value: _elfMachine(eMachine), badge: _elfMachine(eMachine).split(' ').first),
          KeyValueEntry(key: 'Object Type', value: _elfType(eType)),
          KeyValueEntry(key: 'OS / ABI', value: _elfAbi(osAbi)),
          KeyValueEntry(key: 'Entry Point', value: FormatUtils.toHex(entry, pad: is64 ? 16 : 8)),
          KeyValueEntry(key: 'Program / Section Headers', value: '$phnum / $shnum'),
          if (hasInterpreter) KeyValueEntry(key: 'Interpreter', value: interpreter),
          if (buildId.isNotEmpty) KeyValueEntry(key: 'GNU Build ID', value: buildId),
        ],
      ),
      StructureSection(
        title: 'Binary Hardening & Toolchain',
        iconName: 'security',
        entries: [
          KeyValueEntry(
            key: 'NX (Non-Exec Stack)',
            value: hasNx ? 'Enabled (PT_GNU_STACK RW)' : 'Disabled / Missing',
            isSuccess: hasNx,
            isWarning: !hasNx,
          ),
          KeyValueEntry(
            key: 'PIE / ASLR',
            value: isPie ? 'Enabled (ET_DYN)' : 'Disabled (ET_EXEC/other)',
            isSuccess: isPie,
            isWarning: !isPie && eType == 2,
          ),
          KeyValueEntry(
            key: 'RELRO',
            value: hasRelro ? (hasBindNow ? 'Full (RELRO + BIND_NOW)' : 'Partial (PT_GNU_RELRO)') : 'Missing',
            isSuccess: hasRelro,
            isWarning: !hasRelro,
          ),
          KeyValueEntry(
            key: 'Stack Canary',
            value: hasStackCanary ? 'Detected (__stack_chk_fail)' : 'Not detected',
            isSuccess: hasStackCanary,
          ),
          if (hasRwxSegment)
            const KeyValueEntry(
              key: 'RWX Segment',
              value: 'Writable + Executable segment detected!',
              isWarning: true,
            ),
          if (hasGoBuildInfo) const KeyValueEntry(key: 'Go Runtime', value: 'Go buildinfo marker detected', badge: 'GO'),
          if (hasRustMarker) const KeyValueEntry(key: 'Rust Runtime', value: 'rustc / cargo symbols detected', badge: 'RUST'),
          if (hasDartSnapshot) const KeyValueEntry(key: 'Flutter / Dart AOT', value: 'Dart VM/Isolate snapshot detected', badge: 'DART'),
          if (dwarfSections.isNotEmpty)
            KeyValueEntry(key: 'DWARF Debug Info', value: '${dwarfSections.length} sections (${dwarfSections.take(5).join(', ')})'),
        ],
      ),
      if (neededLibs.isNotEmpty)
        StructureSection(
          title: 'Referenced Shared Libraries (${neededLibs.length})',
          iconName: 'link',
          chips: neededLibs,
        ),
      if (phRows.isNotEmpty)
        StructureSection(
          title: 'Program Headers (${phRows.length})',
          iconName: 'layers',
          tableColumns: const ['Type', 'Flags', 'Offset', 'VAddr', 'FileSz', 'MemSz'],
          tableRows: phRows,
        ),
      if (shRows.isNotEmpty)
        StructureSection(
          title: 'Section Headers (${shRows.length})',
          iconName: 'table',
          tableColumns: const ['Name', 'Type', 'Offset', 'Addr', 'Size', 'Flags', 'Ent'],
          tableRows: shRows,
        ),
    ];
    return sections;
  }

  static List<StructureSection> analyzePe(Uint8List bytes) {
    if (bytes.length < 64) return const [];
    final r = ByteReader(bytes);
    final peOff = r.u32le(0x3C);
    if (peOff + 24 > bytes.length || r.u32le(peOff) != 0x00004550) {
      return const [];
    }

    final coffOff = peOff + 4;
    final machine = r.u16le(coffOff);
    final numSections = r.u16le(coffOff + 2);
    final timestamp = r.u32le(coffOff + 4);
    final optSize = r.u16le(coffOff + 16);
    final chars = r.u16le(coffOff + 18);

    final optOff = coffOff + 20;
    final optMagic = r.has(2, optOff) ? r.u16le(optOff) : 0;
    final isPePlus = optMagic == 0x20B;
    final entryRva = r.has(20, optOff) ? r.u32le(optOff + 16) : 0;
    final imageBase = isPePlus
        ? (r.has(8, optOff + 24) ? r.u64le(optOff + 24) : 0)
        : (r.has(4, optOff + 28) ? r.u32le(optOff + 28) : 0);
    final subsystem = r.has(2, optOff + 68) ? r.u16le(optOff + 68) : 0;
    final dllChars = r.has(2, optOff + 70) ? r.u16le(optOff + 70) : 0;

    final hasAslr = (dllChars & 0x0040) != 0;
    final hasDep = (dllChars & 0x0100) != 0;
    final hasCfg = (dllChars & 0x4000) != 0;
    final hasNoSeh = (dllChars & 0x0400) != 0;
    final isDll = (chars & 0x2000) != 0;

    // Data directories
    final ddOff = isPePlus ? optOff + 112 : optOff + 96;
    const ddNames = [
      'Exports', 'Imports', 'Resources', 'Exceptions', 'Security (Cert)',
      'Relocations', 'Debug', 'Architecture', 'Global Ptr', 'TLS',
      'Load Config', 'Bound Import', 'IAT', 'Delay Import', 'CLR (.NET)', 'Reserved'
    ];
    bool isDotNet = false;
    bool hasCert = false;
    final ddRows = <Map<String, String>>[];
    for (var i = 0; i < 15; i++) {
      final p = ddOff + i * 8;
      if (p + 8 > optOff + optSize || !r.has(8, p)) break;
      final va = r.u32le(p);
      final sz = r.u32le(p + 4);
      if (va != 0 || sz != 0) {
        if (i == 14) isDotNet = true;
        if (i == 4) hasCert = true;
        ddRows.add({
          'Directory': ddNames[i],
          'RVA': FormatUtils.toHex(va, pad: 8),
          'Size': FormatUtils.formatBytes(sz),
        });
      }
    }

    // Sections
    final secTableOff = optOff + optSize;
    final secRows = <Map<String, String>>[];
    var rwxCount = 0;
    for (var i = 0; i < math.min(numSections, 64); i++) {
      final sp = secTableOff + i * 40;
      if (!r.has(40, sp)) break;
      final sName = r.ascii(sp, 8);
      final vSize = r.u32le(sp + 8);
      final vAddr = r.u32le(sp + 12);
      final rawSize = r.u32le(sp + 16);
      final rawPtr = r.u32le(sp + 20);
      final sChars = r.u32le(sp + 36);
      final isW = (sChars & 0x80000000) != 0;
      final isX = (sChars & 0x20000000) != 0;
      final isR = (sChars & 0x40000000) != 0;
      if (isW && isX) rwxCount++;
      var entStr = '-';
      if (rawPtr > 0 && rawSize > 0 && rawPtr < bytes.length) {
        final end = math.min(bytes.length, rawPtr + math.min(rawSize, 262144)).toInt();
        entStr = FormatUtils.shannonEntropy(bytes, rawPtr, end).toStringAsFixed(2);
      }
      secRows.add({
        'Name': sName,
        'VAddr': FormatUtils.toHex(vAddr, pad: 6),
        'VSize': FormatUtils.formatBytes(vSize),
        'RawSize': FormatUtils.formatBytes(rawSize),
        'Flags': '${isR ? 'R' : '-'}${isW ? 'W' : '-'}${isX ? 'X' : '-'}',
        'Ent': entStr,
      });
    }

    return [
      StructureSection(
        title: 'PE Header (${isPePlus ? 'PE32+ 64-bit' : 'PE32 32-bit'}${isDll ? ' DLL' : ' EXE'})',
        iconName: 'memory',
        entries: [
          KeyValueEntry(key: 'Machine', value: _peMachine(machine), badge: _peMachine(machine).split(' ').first),
          KeyValueEntry(key: 'Timestamp', value: FormatUtils.formatTimestamp(timestamp)),
          KeyValueEntry(key: 'Subsystem', value: _peSubsystem(subsystem)),
          KeyValueEntry(key: 'Entry Point RVA', value: FormatUtils.toHex(entryRva, pad: 8)),
          KeyValueEntry(key: 'Image Base', value: FormatUtils.toHex(imageBase, pad: isPePlus ? 16 : 8)),
          KeyValueEntry(key: 'Sections', value: '$numSections'),
          KeyValueEntry(key: 'Runtime', value: isDotNet ? '.NET CLR Assembly Detected' : 'Native Windows PE', badge: isDotNet ? '.NET' : null),
          KeyValueEntry(key: 'Authenticode Cert', value: hasCert ? 'Present in Security Directory' : 'Not signed'),
        ],
      ),
      StructureSection(
        title: 'Windows Binary Mitigations',
        iconName: 'security',
        entries: [
          KeyValueEntry(key: 'ASLR (DYNAMIC_BASE)', value: hasAslr ? 'Enabled' : 'Disabled', isSuccess: hasAslr, isWarning: !hasAslr),
          KeyValueEntry(key: 'DEP / NX_COMPAT', value: hasDep ? 'Enabled' : 'Disabled', isSuccess: hasDep, isWarning: !hasDep),
          KeyValueEntry(key: 'Control Flow Guard', value: hasCfg ? 'Enabled' : 'Not set', isSuccess: hasCfg),
          KeyValueEntry(key: 'NO_SEH', value: hasNoSeh ? 'Yes' : 'Uses SEH'),
          if (rwxCount > 0)
            KeyValueEntry(key: 'RWX Sections', value: '$rwxCount writable+executable section(s)!', isWarning: true),
        ],
      ),
      if (secRows.isNotEmpty)
        StructureSection(
          title: 'PE Sections (${secRows.length})',
          iconName: 'table',
          tableColumns: const ['Name', 'VAddr', 'VSize', 'RawSize', 'Flags', 'Ent'],
          tableRows: secRows,
        ),
      if (ddRows.isNotEmpty)
        StructureSection(
          title: 'Data Directories (${ddRows.length})',
          iconName: 'layers',
          tableColumns: const ['Directory', 'RVA', 'Size'],
          tableRows: ddRows,
        ),
    ];
  }

  static List<StructureSection> analyzeMachO(Uint8List bytes) {
    if (bytes.length < 28) return const [];
    final r = ByteReader(bytes);
    final magicBe = r.u32be(0);

    // Universal Fat Binary
    if (magicBe == 0xCAFEBABE && bytes.length >= 8) {
      final nArch = r.u32be(4);
      final rows = <Map<String, String>>[];
      for (var i = 0; i < math.min(nArch, 16); i++) {
        final p = 8 + i * 20;
        if (!r.has(20, p)) break;
        final cpu = r.u32be(p);
        final off = r.u32be(p + 8);
        final sz = r.u32be(p + 12);
        rows.add({
          'Arch': _machCpu(cpu),
          'Offset': FormatUtils.toHex(off, pad: 8),
          'Size': FormatUtils.formatBytes(sz),
        });
      }
      return [
        StructureSection(
          title: 'Universal Mach-O (Fat Binary)',
          iconName: 'memory',
          entries: [KeyValueEntry(key: 'Slices', value: '$nArch architecture(s)')],
          tableColumns: const ['Arch', 'Offset', 'Size'],
          tableRows: rows,
        ),
      ];
    }

    final le = magicBe == 0xCFFAEDFE || magicBe == 0xCEFAEDFE;
    final is64 = magicBe == 0xCFFAEDFE || magicBe == 0xFEEDFACF;
    final cpu = r.u32(le, 4);
    final fileType = r.u32(le, 12);
    final ncmds = r.u32(le, 16);
    final flags = r.u32(le, 24);
    final isPie = (flags & 0x200000) != 0;

    final dylibs = <String>[];
    final segments = <Map<String, String>>[];
    bool hasCodeSig = false;
    var p = is64 ? 32 : 28;

    for (var i = 0; i < math.min(ncmds, 128); i++) {
      if (!r.has(8, p)) break;
      final cmd = r.u32(le, p);
      final cmdsize = r.u32(le, p + 4);
      if (cmdsize < 8 || p + cmdsize > bytes.length) break;

      if (cmd == 0x19 && cmdsize >= 72) {
        // LC_SEGMENT_64
        final segName = r.ascii(p + 8, 16);
        final vmAddr = r.u64(le, p + 24);
        final vmSize = r.u64(le, p + 32);
        final fileSize = r.u64(le, p + 48);
        segments.add({
          'Segment': segName,
          'VMAddr': FormatUtils.toHex(vmAddr, pad: 8),
          'VMSize': FormatUtils.formatBytes(vmSize),
          'FileSize': FormatUtils.formatBytes(fileSize),
        });
      } else if (cmd == 0x0C || cmd == 0x80000018 || cmd == 0x8000001F) {
        // LC_LOAD_DYLIB / WEAK / REEXPORT
        final strOff = r.u32(le, p + 8);
        if (strOff >= 12 && strOff < cmdsize) {
          dylibs.add(r.cString(p + strOff, maxLen: cmdsize - strOff));
        }
      } else if (cmd == 0x1D) {
        hasCodeSig = true;
      }
      p += cmdsize;
    }

    return [
      StructureSection(
        title: 'Mach-O Header (${is64 ? '64-bit' : '32-bit'})',
        iconName: 'memory',
        entries: [
          KeyValueEntry(key: 'CPU Architecture', value: _machCpu(cpu), badge: _machCpu(cpu)),
          KeyValueEntry(key: 'File Type', value: _machFileType(fileType)),
          KeyValueEntry(key: 'Load Commands', value: '$ncmds'),
          KeyValueEntry(key: 'PIE Flag', value: isPie ? 'Enabled (MH_PIE)' : 'Not set', isSuccess: isPie),
          KeyValueEntry(key: 'Code Signature', value: hasCodeSig ? 'Present (LC_CODE_SIGNATURE)' : 'None found'),
        ],
      ),
      if (segments.isNotEmpty)
        StructureSection(
          title: 'Segments (${segments.length})',
          iconName: 'table',
          tableColumns: const ['Segment', 'VMAddr', 'VMSize', 'FileSize'],
          tableRows: segments,
        ),
      if (dylibs.isNotEmpty)
        StructureSection(
          title: 'Linked Dylibs (${dylibs.length})',
          iconName: 'link',
          chips: dylibs.take(30).toList(),
        ),
    ];
  }

  static String _elfMachine(int m) {
    switch (m) {
      case 0x03: return 'x86 (i386)';
      case 0x08: return 'MIPS';
      case 0x14: return 'PowerPC';
      case 0x15: return 'PowerPC64';
      case 0x28: return 'ARM (32-bit)';
      case 0x3E: return 'x86_64 (AMD64)';
      case 0xB7: return 'ARM64 (AArch64)';
      case 0xF3: return 'RISC-V';
      case 0xF7: return 'eBPF';
      case 0x102: return 'LoongArch';
      default: return 'Machine 0x${m.toRadixString(16)}';
    }
  }

  static String _elfType(int t) {
    switch (t) {
      case 1: return 'ET_REL (Relocatable)';
      case 2: return 'ET_EXEC (Executable)';
      case 3: return 'ET_DYN (Shared / PIE)';
      case 4: return 'ET_CORE (Core dump)';
      default: return 'Type $t';
    }
  }

  static String _elfAbi(int a) {
    switch (a) {
      case 0: return 'System V';
      case 3: return 'Linux';
      case 9: return 'FreeBSD';
      default: return 'ABI $a';
    }
  }

  static String _elfPhType(int t) {
    switch (t) {
      case 1: return 'LOAD';
      case 2: return 'DYNAMIC';
      case 3: return 'INTERP';
      case 4: return 'NOTE';
      case 6: return 'PHDR';
      case 7: return 'TLS';
      case 0x6474E550: return 'EH_FRAME';
      case 0x6474E551: return 'GNU_STACK';
      case 0x6474E552: return 'GNU_RELRO';
      default: return '0x${t.toRadixString(16)}';
    }
  }

  static String _elfShType(int t) {
    switch (t) {
      case 0: return 'NULL';
      case 1: return 'PROGBITS';
      case 2: return 'SYMTAB';
      case 3: return 'STRTAB';
      case 4: return 'RELA';
      case 5: return 'HASH';
      case 6: return 'DYNAMIC';
      case 7: return 'NOTE';
      case 8: return 'NOBITS';
      case 11: return 'DYNSYM';
      case 14: return 'INIT_ARRAY';
      case 15: return 'FINI_ARRAY';
      default: return '0x${t.toRadixString(16)}';
    }
  }

  static String _peMachine(int m) {
    switch (m) {
      case 0x014C: return 'x86 (i386)';
      case 0x8664: return 'x86_64 (AMD64)';
      case 0x01C0: return 'ARM';
      case 0x01C4: return 'ARMv7 Thumb-2';
      case 0xAA64: return 'ARM64';
      default: return '0x${m.toRadixString(16)}';
    }
  }

  static String _peSubsystem(int s) {
    switch (s) {
      case 1: return 'Native / Driver';
      case 2: return 'Windows GUI';
      case 3: return 'Windows CUI (Console)';
      case 10: return 'EFI Application';
      default: return 'Subsystem $s';
    }
  }

  static String _machCpu(int c) {
    switch (c) {
      case 7: return 'x86';
      case 0x01000007: return 'x86_64';
      case 12: return 'ARM';
      case 0x0100000C: return 'ARM64';
      case 0x0200000C: return 'ARM64e';
      default: return 'CPU 0x${c.toRadixString(16)}';
    }
  }

  static String _machFileType(int t) {
    switch (t) {
      case 1: return 'MH_OBJECT';
      case 2: return 'MH_EXECUTE';
      case 6: return 'MH_DYLIB';
      case 7: return 'MH_DYLINKER';
      case 8: return 'MH_BUNDLE';
      default: return 'Type $t';
    }
  }
}
