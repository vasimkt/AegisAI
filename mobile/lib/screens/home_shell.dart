import 'dart:async';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import '../services/api_client.dart';
import '../widgets/soc_badges.dart';
import 'alerts_incidents_screen.dart';
import 'control_center_screen.dart';
import 'mptc_watchdog_screen.dart';
import 'website_logs_screen.dart';

class HomeShell extends StatefulWidget {
  final AegisApiClient api;
  final VoidCallback onSignedOut;

  const HomeShell({super.key, required this.api, required this.onSignedOut});

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _tabIndex = 0;
  int _unreadAlerts = 0;
  Map<String, dynamic>? _overview;
  Map<String, dynamic>? _liveBannerAlert;
  Timer? _pollTimer;

  @override
  void initState() {
    super.initState();
    _loadOverview();
    _pollTimer = Timer.periodic(const Duration(seconds: 10), (_) => _pollForNewAlerts());
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    super.dispose();
  }

  void _notify(String msg, {bool isError = false}) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(msg),
        backgroundColor: isError ? SocColors.rose : SocColors.emerald.withValues(alpha: 0.9),
      ),
    );
  }

  Future<void> _loadOverview() async {
    try {
      final data = await widget.api.fetchOverview();
      if (!mounted) return;
      final latestId = int.tryParse('${data['latest_alert_id'] ?? 0}') ?? 0;
      if (widget.api.lastSeenAlertId == 0 && latestId > 0) {
        await widget.api.setLastSeenAlertId(latestId);
      }
      setState(() => _overview = data);
    } on ApiException catch (e) {
      if (e.statusCode == 401) {
        widget.onSignedOut();
      } else {
        _notify(e.message, isError: true);
      }
    } catch (e) {
      _notify('Connection error: $e', isError: true);
    }
  }

  Future<void> _pollForNewAlerts() async {
    if (!widget.api.isAuthenticated) return;
    try {
      final since = widget.api.lastSeenAlertId;
      final res = await widget.api.fetchAlerts(sinceId: since);
      final items = (res['items'] as List<dynamic>?) ?? [];
      final maxId = int.tryParse('${res['latest_alert_id'] ?? 0}') ?? 0;

      if (items.isNotEmpty && since > 0 && mounted) {
        await HapticFeedback.heavyImpact();
        await SystemSound.play(SystemSoundType.alert);
        setState(() {
          _unreadAlerts += items.length;
          _liveBannerAlert = items.first as Map<String, dynamic>;
        });
      }
      if (maxId != since) {
        await widget.api.setLastSeenAlertId(maxId, forceReset: maxId < since);
      }
      await _loadOverview();
    } catch (_) {
      // Quietly retry on next 10s interval
    }
  }

  @override
  Widget build(BuildContext context) {
    final pages = [
      MptcWatchdogScreen(
        api: widget.api,
        overview: _overview,
        onRefresh: _loadOverview,
        onNotify: _notify,
      ),
      AlertsIncidentsScreen(
        api: widget.api,
        onNotify: _notify,
        onAlertsViewed: () {
          if (_unreadAlerts > 0 && mounted) {
            setState(() => _unreadAlerts = 0);
          }
        },
      ),
      WebsiteLogsScreen(api: widget.api, onNotify: _notify),
      ControlCenterScreen(
        api: widget.api,
        onSignedOut: widget.onSignedOut,
        onNotify: _notify,
      ),
    ];

    return Scaffold(
      appBar: AppBar(
        backgroundColor: SocColors.surface,
        titleSpacing: 14,
        title: Row(
          children: [
            const Icon(Icons.shield_outlined, color: SocColors.emerald, size: 22),
            const SizedBox(width: 8),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('AegisAI SOC', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w800)),
                  Text(
                    'MPTC Watchdog · ${widget.api.role.toUpperCase()}',
                    style: const TextStyle(fontSize: 11, color: SocColors.cyan),
                  ),
                ],
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Refresh Telemetry',
            icon: const Icon(Icons.refresh),
            onPressed: _loadOverview,
          ),
        ],
      ),
      body: Column(
        children: [
          if (_liveBannerAlert != null)
            Material(
              color: SocColors.rose.withValues(alpha: 0.22),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 9),
                child: Row(
                  children: [
                    const Icon(Icons.notifications_active, color: SocColors.rose, size: 20),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'NEW ALERT (${_liveBannerAlert!['risk_score']}/100): ${_liveBannerAlert!['attack_type']}',
                            style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w800, color: SocColors.rose),
                          ),
                          Text(
                            _liveBannerAlert!['title']?.toString() ?? '',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(fontSize: 12),
                          ),
                        ],
                      ),
                    ),
                    TextButton(
                      onPressed: () {
                        setState(() {
                          _tabIndex = 1;
                          _liveBannerAlert = null;
                          _unreadAlerts = 0;
                        });
                      },
                      child: const Text('Inspect', style: TextStyle(color: SocColors.textPrimary, fontWeight: FontWeight.w700)),
                    ),
                    IconButton(
                      icon: const Icon(Icons.close, size: 18),
                      onPressed: () => setState(() => _liveBannerAlert = null),
                    ),
                  ],
                ),
              ),
            ),
          Expanded(child: IndexedStack(index: _tabIndex, children: pages)),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        backgroundColor: SocColors.surface,
        indicatorColor: SocColors.emerald.withValues(alpha: 0.2),
        selectedIndex: _tabIndex,
        onDestinationSelected: (idx) {
          setState(() {
            _tabIndex = idx;
            if (idx == 1) _unreadAlerts = 0;
          });
        },
        destinations: [
          const NavigationDestination(
            icon: Icon(Icons.radar_outlined),
            selectedIcon: Icon(Icons.radar, color: SocColors.emerald),
            label: 'Watchdog',
          ),
          NavigationDestination(
            icon: Badge(
              isLabelVisible: _unreadAlerts > 0,
              label: Text('$_unreadAlerts'),
              child: const Icon(Icons.warning_amber_outlined),
            ),
            selectedIcon: const Icon(Icons.warning_amber, color: SocColors.emerald),
            label: 'Alerts',
          ),
          const NavigationDestination(
            icon: Icon(Icons.receipt_long_outlined),
            selectedIcon: Icon(Icons.receipt_long, color: SocColors.emerald),
            label: 'Logs',
          ),
          NavigationDestination(
            icon: const Icon(Icons.tune_outlined),
            selectedIcon: const Icon(Icons.tune, color: SocColors.emerald),
            label: widget.api.isAdmin ? 'Admin' : 'Audit',
          ),
        ],
      ),
    );
  }
}
