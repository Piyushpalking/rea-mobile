import 'dart:convert';
import 'dart:typed_data';

class DetectedFormat {
  final String id;
  final String label;
  final String category;

  const DetectedFormat(this.id, this.label, this.category);
}

class FormatDetector {
  static DetectedFormat detect(String fileName, Uint8List bytes) {
    final lower = fileName.toLowerCase();
    final ext = lower.contains('.') ? lower.substring(lower.lastIndexOf('.') + 1) : '';

    bool startsWith(List<int> sig, [int offset = 0]) {
      if (bytes.length < offset + sig.length) return false;
      for (var i = 0; i < sig.length; i++) {
        if (bytes[offset + i] != sig[i]) return false;
      }
      return true;
    }

    // Android & Java
    if (startsWith([0x64, 0x65, 0x78, 0x0A])) {
      return const DetectedFormat('dex', 'Android Dalvik Executable (DEX)', 'Android');
    }
    if (startsWith([0x03, 0x00, 0x08, 0x00])) {
      return const DetectedFormat('axml', 'Android Binary XML (AXML)', 'Android');
    }
    if (startsWith([0x41, 0x4E, 0x44, 0x52, 0x4F, 0x49, 0x44, 0x21])) {
      return const DetectedFormat('android_boot', 'Android Boot Image', 'Firmware');
    }
    if (startsWith([0xD7, 0xB7, 0xAB, 0x1E])) {
      return const DetectedFormat('android_dtbo', 'Android DTBO Table', 'Firmware');
    }

    // Native executables
    if (startsWith([0x7F, 0x45, 0x4C, 0x46])) {
      if (ext == 'ko') return const DetectedFormat('elf_ko', 'Linux Kernel Module (ELF)', 'Native');
      if (ext == 'so') return const DetectedFormat('elf_so', 'Shared Library (ELF .so)', 'Native');
      return const DetectedFormat('elf', 'ELF Binary (Linux/Android)', 'Native');
    }
    if (startsWith([0x4D, 0x5A]) && bytes.length >= 64) {
      final peOff = ByteData.sublistView(bytes).getUint32(0x3C, Endian.little);
      if (peOff + 4 <= bytes.length && startsWith([0x50, 0x45, 0x00, 0x00], peOff)) {
        return const DetectedFormat('pe', 'Windows PE Executable / DLL', 'Native');
      }
    }
    if (startsWith([0xFE, 0xED, 0xFA, 0xCF]) ||
        startsWith([0xCF, 0xFA, 0xED, 0xFE]) ||
        startsWith([0xFE, 0xED, 0xFA, 0xCE]) ||
        startsWith([0xCE, 0xFA, 0xED, 0xFE])) {
      return const DetectedFormat('macho', 'Mach-O Binary (macOS/iOS)', 'Native');
    }
    if (startsWith([0xCA, 0xFE, 0xBA, 0xBE])) {
      if (ext == 'class') {
        return const DetectedFormat('jvm_class', 'JVM Bytecode (.class)', 'Managed');
      }
      if (bytes.length >= 8) {
        final narch = ByteData.sublistView(bytes).getUint32(4, Endian.big);
        if (narch > 0 && narch <= 20) {
          return const DetectedFormat('macho_fat', 'Universal Mach-O (Fat Binary)', 'Native');
        }
      }
      return const DetectedFormat('jvm_class', 'JVM Bytecode (.class)', 'Managed');
    }

    // WebAssembly / VM / Scripts
    if (startsWith([0x00, 0x61, 0x73, 0x6D])) {
      return const DetectedFormat('wasm', 'WebAssembly Module (.wasm)', 'VM / Web');
    }
    if (startsWith([0x1B, 0x4C, 0x75, 0x61])) {
      return const DetectedFormat('lua_chunk', 'Lua Precompiled Chunk', 'VM / Web');
    }
    if (startsWith([0x46, 0x4F, 0x52, 0x31]) && startsWith([0x42, 0x45, 0x41, 0x4D], 8)) {
      return const DetectedFormat('beam', 'Erlang BEAM Bytecode', 'VM / Web');
    }
    if (startsWith([0x46, 0x57, 0x53]) || startsWith([0x43, 0x57, 0x53]) || startsWith([0x5A, 0x57, 0x53])) {
      return const DetectedFormat('swf', 'Adobe Flash SWF', 'VM / Web');
    }

    // Databases & AI Models
    if (startsWith(utf8.encode('SQLite format 3\x00'))) {
      return const DetectedFormat('sqlite', 'SQLite 3 Database', 'Data');
    }
    if (startsWith([0x47, 0x47, 0x55, 0x46])) {
      return const DetectedFormat('gguf', 'GGUF AI Model', 'AI / GPU');
    }
    if (ext == 'safetensors' && bytes.length >= 16) {
      final headerLen = ByteData.sublistView(bytes).getUint64(0, Endian.little);
      if (headerLen > 2 && headerLen < 100 * 1024 * 1024 && bytes[8] == 0x7B) {
        return const DetectedFormat('safetensors', 'Safetensors AI Model', 'AI / GPU');
      }
    }

    // Game Engines & ROMs
    if (startsWith([0xAF, 0x1B, 0xB1, 0xFA])) {
      return const DetectedFormat('il2cpp', 'Unity IL2CPP Metadata', 'Games / ROMs');
    }
    if (startsWith([0x47, 0x44, 0x50, 0x43])) {
      return const DetectedFormat('godot_pck', 'Godot PCK Archive', 'Games / ROMs');
    }
    if (startsWith([0x4E, 0x53, 0x4F, 0x30]) || startsWith([0x4E, 0x52, 0x4F, 0x30])) {
      return const DetectedFormat('switch_nro', 'Nintendo Switch NSO/NRO', 'Games / ROMs');
    }
    if (startsWith([0x80, 0x37, 0x12, 0x40]) || startsWith([0x37, 0x80, 0x40, 0x12]) || startsWith([0x40, 0x12, 0x37, 0x80])) {
      return const DetectedFormat('n64_rom', 'Nintendo 64 ROM', 'Games / ROMs');
    }
    if (startsWith([0x50, 0x53, 0x2D, 0x58, 0x20, 0x45, 0x58, 0x45])) {
      return const DetectedFormat('psx_exe', 'PlayStation (PSX) Executable', 'Games / ROMs');
    }
    if (startsWith([0x53, 0x45, 0x47, 0x41], 0x100)) {
      return const DetectedFormat('megadrive', 'Sega Mega Drive / Genesis ROM', 'Games / ROMs');
    }
    if (ext == 'gb' || ext == 'gbc') {
      return const DetectedFormat('gameboy', 'Game Boy / Color ROM', 'Games / ROMs');
    }
    if (ext == 'gba' && bytes.length >= 0xC0) {
      return const DetectedFormat('gba', 'Game Boy Advance ROM', 'Games / ROMs');
    }
    if (ext == 'nds' && bytes.length >= 0x160) {
      return const DetectedFormat('nds', 'Nintendo DS ROM', 'Games / ROMs');
    }

    // Firmware & Assets
    if (startsWith([0x55, 0x46, 0x32, 0x0A, 0x57, 0x51, 0x5D, 0x9E])) {
      return const DetectedFormat('uf2', 'UF2 Firmware Container', 'Firmware');
    }
    if (startsWith([0x27, 0x05, 0x19, 0x56])) {
      return const DetectedFormat('uimage', 'U-Boot uImage Firmware', 'Firmware');
    }
    if (startsWith([0xD0, 0x0D, 0xFE, 0xED])) {
      return const DetectedFormat('fdt', 'Flattened Devicetree / FIT Image', 'Firmware');
    }
    if (startsWith([0x44, 0x44, 0x53, 0x20])) {
      return const DetectedFormat('dds', 'DirectDraw Surface (DDS)', 'AI / GPU');
    }
    if (startsWith([0x67, 0x6C, 0x54, 0x46])) {
      return const DetectedFormat('glb', 'glTF Binary 3D Asset (GLB)', 'AI / GPU');
    }
    if (startsWith([0xAB, 0x4B, 0x54, 0x58])) {
      return const DetectedFormat('ktx', 'Khronos Texture (KTX/KTX2)', 'AI / GPU');
    }
    if (startsWith([0x2D, 0x72, 0x6F, 0x6D, 0x31, 0x66, 0x73, 0x2D])) {
      return const DetectedFormat('romfs', 'Linux romfs Image', 'Firmware');
    }

    // Archives
    if (startsWith([0x50, 0x4B, 0x03, 0x04]) ||
        startsWith([0x50, 0x4B, 0x05, 0x06]) ||
        startsWith([0x50, 0x4B, 0x07, 0x08])) {
      if (ext == 'apk' || ext == 'xapk' || ext == 'apks') {
        return const DetectedFormat('apk', 'Android Application Package (APK)', 'Android');
      }
      if (ext == 'aab') return const DetectedFormat('aab', 'Android App Bundle (AAB)', 'Android');
      if (ext == 'hap' || ext == 'hsp') return const DetectedFormat('hap', 'HarmonyOS Package (HAP)', 'Android');
      if (ext == 'jar' || ext == 'war' || ext == 'ear') return const DetectedFormat('jar', 'Java Archive (JAR/WAR/EAR)', 'Archive');
      if (ext == 'whl') return const DetectedFormat('whl', 'Python Wheel (.whl)', 'Archive');
      if (ext == 'vsix') return const DetectedFormat('vsix', 'VS Code Extension (.vsix)', 'Archive');
      if (ext == 'nupkg') return const DetectedFormat('nupkg', 'NuGet Package (.nupkg)', 'Archive');
      return const DetectedFormat('zip', 'ZIP Archive', 'Archive');
    }
    if (startsWith([0x1F, 0x8B])) {
      if (lower.endsWith('.tar.gz') || ext == 'tgz') {
        return const DetectedFormat('targz', 'Gzipped TAR Archive (.tar.gz)', 'Archive');
      }
      return const DetectedFormat('gzip', 'GZIP Compressed File', 'Archive');
    }
    if (startsWith([0x21, 0x3C, 0x61, 0x72, 0x63, 0x68, 0x3E, 0x0A])) {
      if (ext == 'deb') return const DetectedFormat('deb', 'Debian Package (.deb)', 'Archive');
      return const DetectedFormat('ar', 'Unix ar Archive', 'Archive');
    }
    if (bytes.length > 265 && startsWith(utf8.encode('ustar'), 257)) {
      return const DetectedFormat('tar', 'TAR Archive', 'Archive');
    }

    // Windows extras
    if (startsWith([0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) {
      return const DetectedFormat('lnk', 'Windows Shortcut (.lnk)', 'Native');
    }
    if (startsWith(utf8.encode('ElfFile\x00'))) {
      return const DetectedFormat('evtx', 'Windows Event Log (.evtx)', 'Data');
    }

    // Python .pyc
    if (ext == 'pyc' && bytes.length >= 16) {
      return const DetectedFormat('pyc', 'Python Bytecode (.pyc)', 'VM / Web');
    }

    // Extension / Text-based formats
    if (bytes.isNotEmpty) {
      final sampleLen = bytes.length < 4096 ? bytes.length : 4096;
      var textLike = 0;
      for (var i = 0; i < sampleLen; i++) {
        final b = bytes[i];
        if ((b >= 32 && b < 127) || b == 9 || b == 10 || b == 13 || b >= 128) textLike++;
      }
      final isMostlyText = (textLike / sampleLen) > 0.90;

      if (isMostlyText) {
        final head = utf8.decode(Uint8List.sublistView(bytes, 0, sampleLen), allowMalformed: true).trimLeft();
        if (ext == 'har' || (head.startsWith('{') && head.contains('"log"') && head.contains('"entries"'))) {
          return const DetectedFormat('har', 'HTTP Archive Capture (.har)', 'Web / Network');
        }
        if (ext == 'ips' || (head.contains('"bug_type"') && head.contains('"usedImages"'))) {
          return const DetectedFormat('ips', 'Apple IPS Crash Report', 'Data');
        }
        if (ext == 'js' || ext == 'mjs' || ext == 'cjs' || ext == 'jsx' || ext == 'ts' || ext == 'tsx') {
          return const DetectedFormat('javascript', 'JavaScript / TypeScript Source', 'VM / Web');
        }
        if (ext == 'html' || ext == 'htm' || head.toLowerCase().startsWith('<!doctype html') || head.toLowerCase().startsWith('<html')) {
          return const DetectedFormat('html', 'HTML / Web Document', 'VM / Web');
        }
        if (ext == 'json' || ext == 'map' || head.startsWith('{') || head.startsWith('[')) {
          if (ext == 'map' || head.contains('"mappings"')) {
            return const DetectedFormat('sourcemap', 'JavaScript Source Map', 'VM / Web');
          }
          return const DetectedFormat('json', 'JSON Document', 'Data');
        }
        if (ext == 'xml' || head.startsWith('<?xml')) {
          return const DetectedFormat('xml', 'XML Document', 'Data');
        }
        if (ext == 'hex' && head.startsWith(':')) {
          return const DetectedFormat('ihex', 'Intel HEX Firmware Record', 'Firmware');
        }
        if (ext == 'evm' || RegExp(r'^(?:0x)?[0-9a-fA-F]{16,}$').hasMatch(head.replaceAll(RegExp(r'\s+'), ''))) {
          return const DetectedFormat('evm_hex', 'EVM Bytecode (Hex)', 'VM / Web');
        }
        return const DetectedFormat('text', 'Plain Text / Script', 'Data');
      }
    }

    if (ext == 'evm' || ext == 'bytecode') {
      return const DetectedFormat('evm', 'EVM Bytecode (Raw Binary)', 'VM / Web');
    }
    return const DetectedFormat('binary', 'Generic Binary Artifact', 'Binary');
  }
}
