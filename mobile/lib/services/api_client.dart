import 'dart:convert';
import 'dart:io';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';

class ApiException implements Exception {
  final int statusCode;
  final String message;
  const ApiException(this.statusCode, this.message);

  @override
  String toString() => message;
}

class AegisApiClient {
  static const _keyServerUrl = 'aegis_server_url';
  static const _keyToken = 'aegis_jwt_token';
  static const _keyUserJson = 'aegis_user_json';
  static const _keyLastAlertId = 'aegis_last_alert_id';

  String baseUrl = Platform.isAndroid ? 'http://10.0.2.2:8000' : 'http://127.0.0.1:8000';
  String? token;
  Map<String, dynamic>? currentUser;
  int lastSeenAlertId = 0;

  bool get isAuthenticated => token != null && token!.isNotEmpty && currentUser != null;
  String get role => (currentUser?['role'] ?? '').toString().toLowerCase();
  bool get isAdmin => role == 'admin';
  bool get isAnalyst => role == 'analyst';

  Future<void> init() async {
    final prefs = await SharedPreferences.getInstance();
    final savedUrl = prefs.getString(_keyServerUrl);
    if (savedUrl != null && savedUrl.trim().isNotEmpty) {
      baseUrl = _normalizeUrl(savedUrl);
    }
    token = prefs.getString(_keyToken);
    final rawUser = prefs.getString(_keyUserJson);
    if (rawUser != null && rawUser.isNotEmpty) {
      try {
        currentUser = jsonDecode(rawUser) as Map<String, dynamic>;
      } catch (_) {
        currentUser = null;
      }
    }
    lastSeenAlertId = prefs.getInt(_keyLastAlertId) ?? 0;
  }

  static String _normalizeUrl(String url) {
    var trimmed = url.trim();
    if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) {
      trimmed = 'http://$trimmed';
    }
    while (trimmed.endsWith('/')) {
      trimmed = trimmed.substring(0, trimmed.length - 1);
    }
    return trimmed;
  }

  Future<void> setBaseUrl(String url) async {
    baseUrl = _normalizeUrl(url);
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_keyServerUrl, baseUrl);
  }

  Future<void> setLastSeenAlertId(int id, {bool forceReset = false}) async {
    if (!forceReset && id <= lastSeenAlertId) return;
    lastSeenAlertId = id;
    final prefs = await SharedPreferences.getInstance();
    await prefs.setInt(_keyLastAlertId, id);
  }

  Future<Map<String, dynamic>> testHealth([String? overrideUrl]) async {
    final target = overrideUrl != null ? _normalizeUrl(overrideUrl) : baseUrl;
    final uri = Uri.parse('$target/api/auth/health');
    final res = await http.get(uri).timeout(const Duration(seconds: 6));
    if (res.statusCode != 200) {
      throw ApiException(res.statusCode, 'Server responded with HTTP ${res.statusCode}');
    }
    return jsonDecode(res.body) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> login(String username, String password) async {
    final data = await _request(
      'POST',
      '/api/auth/login',
      auth: false,
      body: {'username': username.trim(), 'password': password},
    ) as Map<String, dynamic>;

    final user = data['user'] as Map<String, dynamic>;
    final userRole = (user['role'] ?? '').toString().toLowerCase();
    if (userRole != 'admin' && userRole != 'analyst') {
      throw const ApiException(
        403,
        'Access Restricted: Mobile SOC app is strictly for Administrator & Security Analyst roles.',
      );
    }

    token = data['access_token'] as String;
    currentUser = user;

    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_keyToken, token!);
    await prefs.setString(_keyUserJson, jsonEncode(user));
    return user;
  }

  Future<void> logout() async {
    token = null;
    currentUser = null;
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_keyToken);
    await prefs.remove(_keyUserJson);
  }

  Future<dynamic> _request(
    String method,
    String path, {
    bool auth = true,
    Map<String, dynamic>? body,
    Map<String, String>? query,
  }) async {
    var uri = Uri.parse('$baseUrl$path');
    if (query != null && query.isNotEmpty) {
      final filtered = <String, String>{};
      query.forEach((k, v) {
        if (v.trim().isNotEmpty) filtered[k] = v.trim();
      });
      if (filtered.isNotEmpty) {
        uri = uri.replace(queryParameters: filtered);
      }
    }

    final headers = <String, String>{
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    };
    if (auth && token != null) {
      headers['Authorization'] = 'Bearer $token';
    }

    late http.Response res;
    const timeout = Duration(seconds: 12);
    if (method == 'GET') {
      res = await http.get(uri, headers: headers).timeout(timeout);
    } else if (method == 'POST') {
      res = await http.post(uri, headers: headers, body: body != null ? jsonEncode(body) : null).timeout(timeout);
    } else if (method == 'PATCH') {
      res = await http.patch(uri, headers: headers, body: body != null ? jsonEncode(body) : null).timeout(timeout);
    } else {
      throw ApiException(500, 'Unsupported HTTP method $method');
    }

    dynamic decoded;
    try {
      decoded = res.body.isNotEmpty ? jsonDecode(res.body) : null;
    } catch (_) {
      decoded = null;
    }

    if (res.statusCode == 401 && auth) {
      await logout();
      throw const ApiException(401, 'Session expired. Please sign in again.');
    }
    if (res.statusCode >= 400) {
      final msg = (decoded is Map && decoded['detail'] != null)
          ? decoded['detail'].toString()
          : 'Request failed (${res.statusCode})';
      throw ApiException(res.statusCode, msg);
    }
    return decoded;
  }

  // --- Shared SOC & MPTC Integrated Watchdog Endpoints ---
  Future<Map<String, dynamic>> fetchOverview() async =>
      await _request('GET', '/api/monitor/overview') as Map<String, dynamic>;

  Future<Map<String, dynamic>> fetchAlerts({
    int sinceId = 0,
    String? moduleName,
    String? severity,
    String? status,
    String? q,
  }) async {
    return await _request('GET', '/api/monitor/alerts', query: {
      if (sinceId > 0) 'since_id': '$sinceId',
      'module_name': ?moduleName,
      'severity': ?severity,
      'status': ?status,
      'q': ?q,
    }) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> fetchIncidents({String? status, String? severity, String? q}) async {
    return await _request('GET', '/api/monitor/incidents', query: {
      'status': ?status,
      'severity': ?severity,
      'q': ?q,
    }) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> updateIncident(int id, String status, String notes) async {
    return await _request(
      'PATCH',
      '/api/monitor/incidents/$id',
      body: {'status': status, 'resolution_notes': notes},
    ) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> fetchLogs({String? deviceName, String? logLevel, String? q}) async {
    return await _request('GET', '/api/monitor/logs', query: {
      'device_name': ?deviceName,
      'log_level': ?logLevel,
      'q': ?q,
    }) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> acknowledgeAdvisory(String checkCode) async {
    return await _request('POST', '/api/monitor/advisories/${Uri.encodeComponent(checkCode)}/acknowledge')
        as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> triggerScanNow() async {
    return await _request('POST', '/api/monitor/scan-now') as Map<String, dynamic>;
  }

  // --- Admin Controls ---
  Future<Map<String, dynamic>> rebaselineFiles() async {
    return await _request('POST', '/api/admin/mptc/rebaseline') as Map<String, dynamic>;
  }

  Future<List<dynamic>> fetchRules() async => await _request('GET', '/api/admin/rules') as List<dynamic>;

  Future<Map<String, dynamic>> updateRule(int id, Map<String, dynamic> patch) async {
    return await _request('PATCH', '/api/admin/rules/$id', body: patch) as Map<String, dynamic>;
  }

  Future<List<dynamic>> fetchSources() async => await _request('GET', '/api/admin/sources') as List<dynamic>;

  Future<Map<String, dynamic>> toggleSource(int id, String status) async {
    return await _request('PATCH', '/api/admin/sources/$id', body: {'status': status}) as Map<String, dynamic>;
  }

  Future<List<dynamic>> fetchUsers() async => await _request('GET', '/api/admin/users') as List<dynamic>;

  Future<Map<String, dynamic>> createUser({
    required String username,
    required String email,
    required String fullName,
    required String password,
    required String role,
  }) async {
    return await _request('POST', '/api/admin/users', body: {
      'username': username,
      'email': email,
      'full_name': fullName,
      'password': password,
      'role': role,
    }) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> toggleUserStatus(int id, bool isActive) async {
    return await _request('PATCH', '/api/admin/users/$id', body: {'is_active': isActive}) as Map<String, dynamic>;
  }

  Future<List<dynamic>> fetchReports() async => await _request('GET', '/api/admin/reports') as List<dynamic>;

  Future<Map<String, dynamic>> generateReport({String title = 'MPTC Mobile SOC Audit Report', int days = 7}) async {
    return await _request('POST', '/api/admin/reports', body: {
      'report_title': title,
      'report_type': 'Mobile Executive Summary',
      'period_days': days,
    }) as Map<String, dynamic>;
  }

  Future<List<dynamic>> fetchAuditLogs({String? q}) async {
    final path = isAdmin ? '/api/admin/audit-logs' : '/api/analyst/audit-logs';
    return await _request('GET', path, query: {'q': ?q}) as List<dynamic>;
  }
}
