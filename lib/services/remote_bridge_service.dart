import 'dart:convert';
import 'dart:io';
import '../models/analysis_models.dart';

class RemoteBridgeResult {
  final bool ok;
  final String message;
  final dynamic data;

  const RemoteBridgeResult({required this.ok, required this.message, this.data});
}

class RemoteBridgeService {
  static Future<RemoteBridgeResult> _jsonRpc(
    BridgeConfig config,
    String method,
    Map<String, dynamic> params,
  ) async {
    final rawUrl = config.url.trim();
    if (rawUrl.isEmpty) {
      return const RemoteBridgeResult(ok: false, message: 'Enter a Remote REA Bridge URL first.');
    }
    final uri = Uri.tryParse(rawUrl);
    if (uri == null || !uri.hasScheme) {
      return const RemoteBridgeResult(ok: false, message: 'Invalid URL (include http:// or https://).');
    }

    final client = HttpClient()..connectionTimeout = const Duration(seconds: 12);
    try {
      final req = await client.postUrl(uri);
      req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
      req.headers.set(HttpHeaders.acceptHeader, 'application/json, text/event-stream');
      if (config.token.trim().isNotEmpty) {
        req.headers.set(HttpHeaders.authorizationHeader, 'Bearer ${config.token.trim()}');
      }
      final body = jsonEncode({
        'jsonrpc': '2.0',
        'id': DateTime.now().millisecondsSinceEpoch,
        'method': method,
        'params': params,
      });
      req.add(utf8.encode(body));
      final resp = await req.close().timeout(const Duration(seconds: 25));
      final text = await resp.transform(utf8.decoder).join();

      if (resp.statusCode >= 400) {
        return RemoteBridgeResult(ok: false, message: 'HTTP ${resp.statusCode}: ${text.length > 240 ? text.substring(0, 240) : text}');
      }

      // Support both plain JSON and SSE "data: {...}" responses
      String jsonText = text.trim();
      if (jsonText.startsWith('event:') || jsonText.contains('\ndata:')) {
        final dataLine = jsonText.split('\n').lastWhere((l) => l.startsWith('data:'), orElse: () => '');
        if (dataLine.isNotEmpty) jsonText = dataLine.substring(5).trim();
      }
      final decoded = jsonDecode(jsonText);
      if (decoded is Map && decoded['error'] != null) {
        return RemoteBridgeResult(ok: false, message: decoded['error'].toString(), data: decoded['error']);
      }
      return RemoteBridgeResult(
        ok: true,
        message: 'Connected (HTTP ${resp.statusCode})',
        data: decoded is Map ? (decoded['result'] ?? decoded) : decoded,
      );
    } catch (e) {
      return RemoteBridgeResult(ok: false, message: 'Connection failed: $e');
    } finally {
      client.close();
    }
  }

  static Future<RemoteBridgeResult> testAndListTools(BridgeConfig config) async {
    final init = await _jsonRpc(config, 'initialize', {
      'protocolVersion': '2024-11-05',
      'capabilities': {},
      'clientInfo': {'name': 'rea-mobile', 'version': '1.0.0'},
    });
    if (!init.ok) return init;
    return _jsonRpc(config, 'tools/list', {});
  }

  static Future<RemoteBridgeResult> callTool(
    BridgeConfig config,
    String toolName,
    Map<String, dynamic> arguments,
  ) {
    return _jsonRpc(config, 'tools/call', {
      'name': toolName,
      'arguments': arguments,
    });
  }

  /// Sends an Evidence-grounded question to the user's configured AI provider.
  static Future<RemoteBridgeResult> askAiAgent({
    required AiConfig config,
    required String question,
    AnalysisReport? activeReport,
  }) async {
    if (config.apiKey.trim().isEmpty) {
      return const RemoteBridgeResult(
        ok: false,
        message: 'Add your API key in Connect → AI Assistant to enable live AI analysis.',
      );
    }

    final contextJson = activeReport != null
        ? jsonEncode(activeReport.toEvidenceJson())
        : '{}';
    final trimmedContext = contextJson.length > 14000 ? '${contextJson.substring(0, 14000)}\n... (truncated)' : contextJson;

    final systemPrompt =
        'You are REA Mobile Assistant (based on morluto/rea v7.1.0), an expert reverse engineering and security analyst. '
        'Answer concisely using ONLY observations from the provided Evidence JSON. Cite offsets, hashes, permissions, '
        'sections, or findings when present, and clearly state limitations when deeper decompilation is needed.';
    final userPrompt = activeReport != null
        ? 'Active Artifact Evidence:\n```json\n$trimmedContext\n```\n\nUser Question: $question'
        : question;

    final client = HttpClient()..connectionTimeout = const Duration(seconds: 15);
    try {
      if (config.provider == 'gemini') {
        final model = config.model.trim().isEmpty ? 'gemini-2.0-flash' : config.model.trim();
        final uri = Uri.parse(
          'https://generativelanguage.googleapis.com/v1beta/models/$model:generateContent?key=${Uri.encodeQueryComponent(config.apiKey.trim())}',
        );
        final req = await client.postUrl(uri);
        req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
        req.add(utf8.encode(jsonEncode({
          'systemInstruction': {
            'parts': [{'text': systemPrompt}],
          },
          'contents': [
            {
              'role': 'user',
              'parts': [{'text': userPrompt}],
            }
          ],
        })));
        final resp = await req.close().timeout(const Duration(seconds: 45));
        final text = await resp.transform(utf8.decoder).join();
        if (resp.statusCode >= 400) {
          return RemoteBridgeResult(ok: false, message: 'Gemini HTTP ${resp.statusCode}: ${text.substring(0, text.length > 260 ? 260 : text.length)}');
        }
        final j = jsonDecode(text);
        final answer = j['candidates']?[0]?['content']?['parts']?[0]?['text']?.toString() ?? text;
        return RemoteBridgeResult(ok: true, message: 'OK', data: answer);
      } else if (config.provider == 'anthropic') {
        final uri = Uri.parse(config.endpoint.trim().isEmpty ? 'https://api.anthropic.com/v1/messages' : config.endpoint.trim());
        final req = await client.postUrl(uri);
        req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
        req.headers.set('x-api-key', config.apiKey.trim());
        req.headers.set('anthropic-version', '2023-06-01');
        req.add(utf8.encode(jsonEncode({
          'model': config.model.trim().isEmpty ? 'claude-3-5-sonnet-latest' : config.model.trim(),
          'max_tokens': 1200,
          'system': systemPrompt,
          'messages': [
            {'role': 'user', 'content': userPrompt}
          ],
        })));
        final resp = await req.close().timeout(const Duration(seconds: 45));
        final text = await resp.transform(utf8.decoder).join();
        if (resp.statusCode >= 400) {
          return RemoteBridgeResult(ok: false, message: 'Anthropic HTTP ${resp.statusCode}: ${text.substring(0, text.length > 260 ? 260 : text.length)}');
        }
        final j = jsonDecode(text);
        final answer = j['content']?[0]?['text']?.toString() ?? text;
        return RemoteBridgeResult(ok: true, message: 'OK', data: answer);
      } else {
        // OpenAI / OpenAI-compatible endpoint
        final uri = Uri.parse(config.endpoint.trim().isEmpty ? 'https://api.openai.com/v1/chat/completions' : config.endpoint.trim());
        final req = await client.postUrl(uri);
        req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
        req.headers.set(HttpHeaders.authorizationHeader, 'Bearer ${config.apiKey.trim()}');
        req.add(utf8.encode(jsonEncode({
          'model': config.model.trim().isEmpty ? 'gpt-4o-mini' : config.model.trim(),
          'messages': [
            {'role': 'system', 'content': systemPrompt},
            {'role': 'user', 'content': userPrompt},
          ],
        })));
        final resp = await req.close().timeout(const Duration(seconds: 45));
        final text = await resp.transform(utf8.decoder).join();
        if (resp.statusCode >= 400) {
          return RemoteBridgeResult(ok: false, message: 'API HTTP ${resp.statusCode}: ${text.substring(0, text.length > 260 ? 260 : text.length)}');
        }
        final j = jsonDecode(text);
        final answer = j['choices']?[0]?['message']?['content']?.toString() ?? text;
        return RemoteBridgeResult(ok: true, message: 'OK', data: answer);
      }
    } catch (e) {
      return RemoteBridgeResult(ok: false, message: 'AI request failed: $e');
    } finally {
      client.close();
    }
  }
}
