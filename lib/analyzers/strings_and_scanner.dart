import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';
import '../models/analysis_models.dart';

class _IocRule {
  final String id;
  final String title;
  final String category;
  final FindingSeverity severity;
  final RegExp regex;
  final String description;

  const _IocRule({
    required this.id,
    required this.title,
    required this.category,
    required this.severity,
    required this.regex,
    required this.description,
  });
}

class StringsAndScanner {
  static final List<_IocRule> _rules = [
    _IocRule(
      id: 'SEC_PRIVATE_KEY',
      title: 'Private Key Material',
      category: 'Secret',
      severity: FindingSeverity.critical,
      regex: RegExp(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),
      description: 'Embedded PEM private key header detected in artifact.',
    ),
    _IocRule(
      id: 'SEC_AWS_KEY',
      title: 'AWS Access Key ID',
      category: 'Secret',
      severity: FindingSeverity.critical,
      regex: RegExp(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
      description: 'Matches AWS Access Key ID pattern.',
    ),
    _IocRule(
      id: 'SEC_GOOGLE_API',
      title: 'Google / Firebase API Key',
      category: 'Secret',
      severity: FindingSeverity.high,
      regex: RegExp(r'\bAIza[0-9A-Za-z\-_]{35}\b'),
      description: 'Google Cloud / Firebase API key pattern detected.',
    ),
    _IocRule(
      id: 'SEC_GITHUB_TOKEN',
      title: 'GitHub Token',
      category: 'Secret',
      severity: FindingSeverity.critical,
      regex: RegExp(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b'),
      description: 'GitHub personal/OAuth access token pattern.',
    ),
    _IocRule(
      id: 'SEC_OPENAI_KEY',
      title: 'OpenAI-style API Key',
      category: 'Secret',
      severity: FindingSeverity.critical,
      regex: RegExp(r'\bsk-[A-Za-z0-9\-_]{24,}\b'),
      description: 'Matches OpenAI/LLM secret key prefix.',
    ),
    _IocRule(
      id: 'SEC_STRIPE_KEY',
      title: 'Stripe Live Secret Key',
      category: 'Secret',
      severity: FindingSeverity.critical,
      regex: RegExp(r'\bsk_live_[0-9a-zA-Z]{24,}\b'),
      description: 'Stripe production secret key detected.',
    ),
    _IocRule(
      id: 'SEC_SLACK_TOKEN',
      title: 'Slack API Token',
      category: 'Secret',
      severity: FindingSeverity.high,
      regex: RegExp(r'\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b'),
      description: 'Slack bot/user/app token pattern.',
    ),
    _IocRule(
      id: 'SEC_JWT',
      title: 'JSON Web Token (JWT)',
      category: 'Auth',
      severity: FindingSeverity.medium,
      regex: RegExp(r'\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{8,}\b'),
      description: 'Hardcoded JWT bearer token detected.',
    ),
    _IocRule(
      id: 'SEC_HARDCODED_AUTH',
      title: 'Hardcoded Credential Assignment',
      category: 'Secret',
      severity: FindingSeverity.high,
      regex: RegExp(r'''(?:api[_-]?key|secret[_-]?key|client[_-]?secret|password|auth[_-]?token)\s*[:=]\s*['"][A-Za-z0-9+/=_\-]{10,}['"]''', caseSensitive: false),
      description: 'Possible hardcoded API key, token, or password literal.',
    ),
    _IocRule(
      id: 'NET_CLEARTEXT_HTTP',
      title: 'Cleartext HTTP URL',
      category: 'Network',
      severity: FindingSeverity.medium,
      regex: RegExp(r'http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|schemas\.android\.com|www\.w3\.org|ns\.adobe\.com)[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s"\x27<>]*)?'),
      description: 'Unencrypted HTTP endpoint found (check transport security).',
    ),
    _IocRule(
      id: 'NET_FIREBASE_DB',
      title: 'Firebase Database / Storage URL',
      category: 'Network',
      severity: FindingSeverity.info,
      regex: RegExp(r'https://[a-z0-9\-]+\.(?:firebaseio\.com|firebasestorage\.app|cloudfunctions\.net)'),
      description: 'Firebase backend endpoint discovered.',
    ),
    _IocRule(
      id: 'NET_IPV4',
      title: 'Embedded IPv4 Address',
      category: 'Network',
      severity: FindingSeverity.info,
      regex: RegExp(r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b'),
      description: 'Literal IPv4 address reference found.',
    ),
    _IocRule(
      id: 'AND_SHELL_EXEC',
      title: 'Shell / Process Execution',
      category: 'Runtime',
      severity: FindingSeverity.high,
      regex: RegExp(r'Runtime\.getRuntime\(\)\.exec|ProcessBuilder|/system/bin/sh|/system/xbin/su'),
      description: 'Indicates command execution or root-binary probing.',
    ),
    _IocRule(
      id: 'AND_DYN_LOAD',
      title: 'Dynamic Code Loading',
      category: 'Runtime',
      severity: FindingSeverity.high,
      regex: RegExp(r'DexClassLoader|InMemoryDexClassLoader|PathClassLoader'),
      description: 'Loads external DEX bytecode dynamically at runtime.',
    ),
    _IocRule(
      id: 'AND_ANTI_TAMPER',
      title: 'Anti-Debug / Frida Detection',
      category: 'Defense',
      severity: FindingSeverity.info,
      regex: RegExp(r'frida-server|re\.frida\.server|TracerPid|isDebuggerConnected|XposedBridge', caseSensitive: false),
      description: 'Contains instrumentation, debugger, or hooking checks.',
    ),
    _IocRule(
      id: 'CRYPTO_WEAK_ALG',
      title: 'Weak Hash / Cipher Reference',
      category: 'Crypto',
      severity: FindingSeverity.medium,
      regex: RegExp(r'AES/ECB/|DES/ECB/|DESede/|RC4|MD5withRSA'),
      description: 'References legacy or ECB-mode cryptographic primitive.',
    ),
    _IocRule(
      id: 'NET_WEBHOOK',
      title: 'Webhook / Messaging Endpoint',
      category: 'Network',
      severity: FindingSeverity.medium,
      regex: RegExp(r'https://(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services)[^\s"\x27<>]*'),
      description: 'External webhook or bot API endpoint discovered.',
    ),
    _IocRule(
      id: 'SQL_QUERY',
      title: 'Embedded SQL Statement',
      category: 'Data',
      severity: FindingSeverity.info,
      regex: RegExp(r'(?:SELECT\s+.{1,40}\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\s+[A-Za-z0-9_]+', caseSensitive: false),
      description: 'Raw SQL query detected in binary/script.',
    ),
  ];

  static List<ExtractedString> extractStrings(
    Uint8List bytes, {
    int minLength = 5,
    int maxStrings = 2000,
    bool includeUtf16 = true,
  }) {
    final results = <ExtractedString>[];
    final seen = <String>{};
    final limit = math.min(bytes.length, 8 * 1024 * 1024);

    // 1. ASCII pass
    var start = -1;
    for (var i = 0; i < limit; i++) {
      final b = bytes[i];
      final printable = (b >= 32 && b <= 126) || b == 9;
      if (printable) {
        if (start < 0) start = i;
      } else {
        if (start >= 0) {
          final len = i - start;
          if (len >= minLength && len <= 320) {
            final s = ascii.decode(Uint8List.sublistView(bytes, start, i), allowInvalid: true).trim();
            if (s.length >= minLength && seen.add(s)) {
              results.add(
                ExtractedString(
                  offset: start,
                  value: s,
                  encoding: 'ASCII',
                  category: classifyString(s),
                ),
              );
              if (results.length >= maxStrings) return results;
            }
          }
          start = -1;
        }
      }
    }
    if (start >= 0 && results.length < maxStrings) {
      final len = limit - start;
      if (len >= minLength && len <= 320) {
        final s = ascii.decode(Uint8List.sublistView(bytes, start, limit), allowInvalid: true).trim();
        if (s.length >= minLength && seen.add(s)) {
          results.add(ExtractedString(offset: start, value: s, encoding: 'ASCII', category: classifyString(s)));
        }
      }
    }

    // 2. UTF-16LE pass (great for PE/Windows, AXML, .NET binaries)
    if (includeUtf16 && results.length < maxStrings) {
      final u16Limit = math.min(bytes.length, 3 * 1024 * 1024);
      final buf = StringBuffer();
      var uStart = -1;
      for (var i = 0; i + 1 < u16Limit; i += 2) {
        final lo = bytes[i];
        final hi = bytes[i + 1];
        if (hi == 0 && lo >= 32 && lo <= 126) {
          if (uStart < 0) uStart = i;
          buf.writeCharCode(lo);
        } else {
          if (buf.length >= minLength && buf.length <= 240) {
            final s = buf.toString().trim();
            if (s.length >= minLength && seen.add(s)) {
              results.add(ExtractedString(offset: uStart, value: s, encoding: 'UTF-16LE', category: classifyString(s)));
              if (results.length >= maxStrings) return results;
            }
          }
          buf.clear();
          uStart = -1;
        }
      }
    }

    return results;
  }

  static String classifyString(String s) {
    final lower = s.toLowerCase();
    if (lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('ws://') || lower.startsWith('wss://')) {
      return 'URL';
    }
    if (RegExp(r'^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$').hasMatch(s)) return 'IP';
    if (RegExp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$').hasMatch(s)) return 'Email';
    if (s.contains('BEGIN ') && s.contains('KEY') || lower.contains('apikey') || lower.contains('secret') || lower.contains('bearer ')) {
      return 'Crypto/Key';
    }
    if ((s.startsWith('L') && s.endsWith(';') && s.contains('/')) || s.startsWith('Java_') || s.startsWith('android.') || s.startsWith('androidx.')) {
      return 'Java/JNI';
    }
    if (s.contains('SELECT ') || s.contains('CREATE TABLE') || s.contains('INSERT INTO')) {
      return 'SQL';
    }
    if (s.startsWith('/') && s.length > 3 && !s.startsWith('//') && s.contains('/')) {
      return 'Path';
    }
    return 'Text';
  }

  static List<ScanFinding> scanFindings(Uint8List bytes) {
    final findings = <ScanFinding>[];
    final seen = <String>{};
    final limit = math.min(bytes.length, 6 * 1024 * 1024);
    final text = latin1.decode(Uint8List.sublistView(bytes, 0, limit));

    for (final rule in _rules) {
      var countForRule = 0;
      for (final m in rule.regex.allMatches(text)) {
        final match = m.group(0) ?? '';
        if (match.isEmpty) continue;
        // Skip uninteresting private/version-like IPs
        if (rule.id == 'NET_IPV4' && (match.startsWith('0.') || match.startsWith('127.0.0.') || match.startsWith('255.'))) {
          continue;
        }
        final key = '${rule.id}:$match';
        if (!seen.add(key)) continue;
        findings.add(
          ScanFinding(
            ruleId: rule.id,
            title: rule.title,
            category: rule.category,
            severity: rule.severity,
            match: match,
            offset: m.start,
            description: rule.description,
          ),
        );
        countForRule++;
        if (countForRule >= 10 || findings.length >= 120) break;
      }
      if (findings.length >= 120) break;
    }

    findings.sort((a, b) => a.severity.index.compareTo(b.severity.index));
    return findings;
  }

  /// Custom YARA-style pattern search: supports either plain regex or hex byte pattern like "7F 45 4C 46 ?? 02".
  static List<ScanFinding> customScan(Uint8List bytes, String pattern, {required bool isHex}) {
    final out = <ScanFinding>[];
    if (pattern.trim().isEmpty) return out;
    final limit = math.min(bytes.length, 8 * 1024 * 1024);

    if (isHex) {
      final tokens = pattern.trim().split(RegExp(r'[\s,]+'));
      final pat = <int?>[];
      for (final t in tokens) {
        if (t == '??' || t == '?') {
          pat.add(null);
        } else {
          final v = int.tryParse(t.replaceAll('0x', ''), radix: 16);
          if (v == null || v < 0 || v > 255) continue;
          pat.add(v);
        }
      }
      if (pat.isEmpty) return out;
      for (var i = 0; i <= limit - pat.length; i++) {
        var matched = true;
        for (var j = 0; j < pat.length; j++) {
          if (pat[j] != null && bytes[i + j] != pat[j]) {
            matched = false;
            break;
          }
        }
        if (matched) {
          final sliceEnd = math.min(bytes.length, i + pat.length);
          final matchedHex = Uint8List.sublistView(bytes, i, sliceEnd)
              .map((b) => b.toRadixString(16).toUpperCase().padLeft(2, '0'))
              .join(' ');
          out.add(
            ScanFinding(
              ruleId: 'CUSTOM_HEX',
              title: 'Hex Signature Match',
              category: 'Custom Rule',
              severity: FindingSeverity.info,
              match: matchedHex,
              offset: i,
              description: 'Matched custom byte pattern "$pattern".',
            ),
          );
          if (out.length >= 100) break;
        }
      }
    } else {
      final text = latin1.decode(Uint8List.sublistView(bytes, 0, limit));
      RegExp re;
      try {
        re = RegExp(pattern, caseSensitive: false);
      } catch (_) {
        re = RegExp(RegExp.escape(pattern), caseSensitive: false);
      }
      for (final m in re.allMatches(text)) {
        out.add(
          ScanFinding(
            ruleId: 'CUSTOM_REGEX',
            title: 'Custom Pattern Match',
            category: 'Custom Rule',
            severity: FindingSeverity.info,
            match: m.group(0) ?? '',
            offset: m.start,
            description: 'Matched custom rule "$pattern".',
          ),
        );
        if (out.length >= 100) break;
      }
    }
    return out;
  }
}
