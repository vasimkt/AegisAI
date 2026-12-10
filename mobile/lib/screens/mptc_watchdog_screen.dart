import 'package:material_ui/material_ui.dart';
import '../services/api_client.dart';
import '../widgets/soc_badges.dart';

class MptcWatchdogScreen extends StatefulWidget {
  final AegisApiClient api;
  final Map<String, dynamic>? overview;
  final Future<void> Function() onRefresh;
  final void Function(String msg, {bool isError}) onNotify;

  const MptcWatchdogScreen({
    super.key,
    required this.api,
    required this.overview,
    required this.onRefresh,
    required this.onNotify,
  });

  @override
  State<MptcWatchdogScreen> createState() => _MptcWatchdogScreenState();
}

class _MptcWatchdogScreenState extends State<MptcWatchdogScreen> {
  bool _scanning = false;

  Future<void> _scanNow() async {
    setState(() => _scanning = true);
    try {
      await widget.api.triggerScanNow();
      await widget.onRefresh();
      widget.onNotify('Live MPTC watchdog scan finished.');
    } catch (e) {
      widget.onNotify(e.toString(), isError: true);
    } finally {
      if (mounted) setState(() => _scanning = false);
    }
  }

  Future<void> _rebaseline() async {
    setState(() => _scanning = true);
    try {
      final res = await widget.api.rebaselineFiles();
      await widget.onRefresh();
      widget.onNotify('Approved SHA-256 baseline for ${res['rebaselined'] ?? 0} MPTC files.');
    } catch (e) {
      widget.onNotify(e.toString(), isError: true);
    } finally {
      if (mounted) setState(() => _scanning = false);
    }
  }

  Future<void> _acknowledge(String checkCode) async {
    try {
      await widget.api.acknowledgeAdvisory(checkCode);
      await widget.onRefresh();
      widget.onNotify('Marked $checkCode as mitigated.');
    } catch (e) {
      widget.onNotify(e.toString(), isError: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final ov = widget.overview;
    if (ov == null) {
      return const Center(child: CircularProgressIndicator());
    }

    final mptc = (ov['mptc'] as Map<String, dynamic>?) ?? {};
    final lastRun = (mptc['last_run'] as Map<String, dynamic>?) ?? {};
    final mysqlSnap = (lastRun['mysql_snapshot'] as Map<String, dynamic>?) ?? {};
    final counts = (mysqlSnap['counts'] as Map<String, dynamic>?) ?? {};
    final fim = (mptc['fim_summary'] as Map<String, dynamic>?) ?? {};
    final kpis = (ov['kpis'] as Map<String, dynamic>?) ?? {};
    final advisories = (mptc['advisories'] as List<dynamic>?) ?? [];
    final score = int.tryParse((mptc['security_score'] ?? 85).toString()) ?? 85;
    final fimIssues = int.tryParse((fim['issues'] ?? 0).toString()) ?? 0;

    return RefreshIndicator(
      onRefresh: widget.onRefresh,
      child: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          // Security Score + Watchdog Hero Card
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: SocColors.surface,
              borderRadius: BorderRadius.circular(18),
              border: Border.all(color: SocColors.cardBorder),
            ),
            child: Column(
              children: [
                Row(
                  children: [
                    SecurityScoreRing(score: score, size: 88),
                    const SizedBox(width: 14),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const SocBadge(label: 'MPTC Read-Only Watchdog', color: SocColors.emerald),
                          const SizedBox(height: 6),
                          const Text(
                            'Website Security Posture',
                            style: TextStyle(fontSize: 16, fontWeight: FontWeight.w800),
                          ),
                          const SizedBox(height: 3),
                          Text(
                            'Last scan: ${formatIsoShort(lastRun['last_scan_at'])} · Every ${mptc['poll_interval_seconds'] ?? 12}s',
                            style: const TextStyle(fontSize: 11, color: SocColors.textMuted),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            'DB: ${mysqlSnap['connected'] == true ? 'Connected' : 'Offline'} · HTTP: ${lastRun['apache_http_reachable'] == true ? 'Online' : 'Offline'}',
                            style: const TextStyle(fontSize: 11, color: SocColors.cyan, fontWeight: FontWeight.w600),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.icon(
                        onPressed: _scanning ? null : _scanNow,
                        style: FilledButton.styleFrom(
                          backgroundColor: SocColors.emerald,
                          foregroundColor: SocColors.bg,
                        ),
                        icon: _scanning
                            ? const SizedBox(width: 15, height: 15, child: CircularProgressIndicator(strokeWidth: 2))
                            : const Icon(Icons.radar, size: 17),
                        label: const Text('Scan Website Now', style: TextStyle(fontWeight: FontWeight.w700, fontSize: 12)),
                      ),
                    ),
                    if (widget.api.isAdmin) ...[
                      const SizedBox(width: 8),
                      OutlinedButton.icon(
                        onPressed: _scanning ? null : _rebaseline,
                        icon: const Icon(Icons.verified_user_outlined, size: 16),
                        label: const Text('Re-baseline', style: TextStyle(fontSize: 12)),
                      ),
                    ],
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),

          // Live Metrics Grid
          GridView.count(
            crossAxisCount: 2,
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            mainAxisSpacing: 8,
            crossAxisSpacing: 8,
            childAspectRatio: 2.05,
            children: [
              _statTile('Open Incidents', '${kpis['open_incidents'] ?? 0}', '${kpis['critical_high_incidents'] ?? 0} high/critical', SocColors.rose),
              _statTile('Live Alerts', '${kpis['open_alerts'] ?? 0}', '${kpis['total_alerts'] ?? 0} total detections', SocColors.amber),
              _statTile('MPTC Accounts', '${counts['users'] ?? '—'}', '${counts['students'] ?? 0} students · ${counts['teachers'] ?? 0} staff', SocColors.cyan),
              _statTile(
                'File Integrity',
                '${fim['total'] ?? 0} files',
                fimIssues == 0 ? 'All SHA-256 clean' : '$fimIssues tampered/missing!',
                fimIssues == 0 ? SocColors.emerald : SocColors.rose,
              ),
            ],
          ),
          const SizedBox(height: 16),

          // Security Advisor Hardening Checklist
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text(
                'Security Advisor & Fixes',
                style: TextStyle(fontSize: 15, fontWeight: FontWeight.w800),
              ),
              Text(
                '${advisories.where((a) => a['status'] == 'pass').length}/${advisories.length} passing',
                style: const TextStyle(fontSize: 12, color: SocColors.textMuted),
              ),
            ],
          ),
          const SizedBox(height: 8),
          ...advisories.map((adv) {
            final status = (adv['status'] ?? 'warn').toString();
            final sev = (adv['severity'] ?? 'medium').toString();
            final borderColor = status == 'fail'
                ? SocColors.rose
                : status == 'warn'
                    ? SocColors.amber
                    : SocColors.cardBorder;
            return Container(
              margin: const EdgeInsets.only(bottom: 10),
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: SocColors.surface,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: borderColor.withValues(alpha: 0.65)),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          '${adv['check_code']} · ${adv['category']}',
                          style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: SocColors.textMuted),
                        ),
                      ),
                      SocBadge(label: sev, color: SocColors.severityColor(sev)),
                      const SizedBox(width: 6),
                      SocBadge(label: status, color: SocColors.statusColor(status)),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Text(adv['title']?.toString() ?? '', style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700)),
                  const SizedBox(height: 4),
                  Text(adv['current_value']?.toString() ?? '', style: const TextStyle(fontSize: 12, color: SocColors.cyan)),
                  const SizedBox(height: 5),
                  Text(adv['recommendation']?.toString() ?? '', style: const TextStyle(fontSize: 12, color: SocColors.textMuted)),
                  if (status == 'fail' || status == 'warn') ...[
                    const SizedBox(height: 8),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            adv['auto_fix_hint']?.toString() ?? '',
                            style: const TextStyle(fontSize: 11, color: SocColors.textMuted),
                          ),
                        ),
                        TextButton(
                          onPressed: () => _acknowledge(adv['check_code'].toString()),
                          child: const Text('Mark Mitigated', style: TextStyle(color: SocColors.emerald, fontSize: 12, fontWeight: FontWeight.w700)),
                        ),
                      ],
                    ),
                  ],
                ],
              ),
            );
          }),
        ],
      ),
    );
  }

  Widget _statTile(String title, String value, String sub, Color accent) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: SocColors.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: SocColors.cardBorder),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Text(title, style: const TextStyle(fontSize: 11, color: SocColors.textMuted, fontWeight: FontWeight.w600)),
          const SizedBox(height: 2),
          Text(value, style: TextStyle(fontSize: 18, fontWeight: FontWeight.w800, color: accent)),
          Text(sub, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 10, color: SocColors.textMuted)),
        ],
      ),
    );
  }
}
