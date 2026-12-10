import 'package:material_ui/material_ui.dart';
import '../services/api_client.dart';
import '../widgets/soc_badges.dart';

class AlertsIncidentsScreen extends StatefulWidget {
  final AegisApiClient api;
  final void Function(String msg, {bool isError}) onNotify;
  final VoidCallback onAlertsViewed;

  const AlertsIncidentsScreen({
    super.key,
    required this.api,
    required this.onNotify,
    required this.onAlertsViewed,
  });

  @override
  State<AlertsIncidentsScreen> createState() => _AlertsIncidentsScreenState();
}

class _AlertsIncidentsScreenState extends State<AlertsIncidentsScreen> {
  bool _showIncidents = true;
  bool _loading = true;
  String _statusFilter = '';
  String _search = '';
  List<dynamic> _incidents = [];
  List<dynamic> _alerts = [];

  @override
  void initState() {
    super.initState();
    _loadData();
  }

  Future<void> _loadData() async {
    setState(() => _loading = true);
    try {
      final incFuture = widget.api.fetchIncidents(
        status: _statusFilter.isEmpty ? null : _statusFilter,
        q: _search.isEmpty ? null : _search,
      );
      final alFuture = widget.api.fetchAlerts(
        status: _statusFilter.isEmpty ? null : _statusFilter,
        q: _search.isEmpty ? null : _search,
      );
      final results = await Future.wait([incFuture, alFuture]);
      if (!mounted) return;
      setState(() {
        _incidents = (results[0]['items'] as List<dynamic>?) ?? [];
        _alerts = (results[1]['items'] as List<dynamic>?) ?? [];
      });
      widget.onAlertsViewed();
    } catch (e) {
      if (mounted) widget.onNotify(e.toString(), isError: true);
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  void _openIncidentModal(Map<String, dynamic> inc) {
    final notesCtrl = TextEditingController(text: inc['resolution_notes']?.toString() ?? '');
    final timeline = (inc['timeline'] as List<dynamic>?) ?? [];
    bool saving = false;

    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      backgroundColor: SocColors.surface,
      shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(20))),
      builder: (ctx) {
        return StatefulBuilder(builder: (ctx, setModalState) {
          Future<void> setStatus(String nextStatus) async {
            setModalState(() => saving = true);
            try {
              await widget.api.updateIncident(inc['id'] as int, nextStatus, notesCtrl.text);
              if (ctx.mounted) Navigator.pop(ctx);
              await _loadData();
              widget.onNotify("${inc['incident_code']} updated to '$nextStatus'.");
            } catch (e) {
              setModalState(() => saving = false);
              widget.onNotify(e.toString(), isError: true);
            }
          }

          return DraggableScrollableSheet(
            expand: false,
            initialChildSize: 0.78,
            maxChildSize: 0.94,
            minChildSize: 0.45,
            builder: (ctx, scrollCtrl) {
              return ListView(
                controller: scrollCtrl,
                padding: EdgeInsets.fromLTRB(18, 18, 18, MediaQuery.of(ctx).viewInsets.bottom + 24),
                children: [
                  Row(
                    children: [
                      Text(inc['incident_code']?.toString() ?? '', style: const TextStyle(fontFamily: 'monospace', color: SocColors.cyan, fontWeight: FontWeight.w700)),
                      const Spacer(),
                      SocBadge(label: '${inc['severity']} · ${inc['risk_score']}/100', color: SocColors.severityColor(inc['severity']?.toString() ?? 'medium')),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Text(inc['title']?.toString() ?? '', style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w800)),
                  const SizedBox(height: 6),
                  Text(inc['short_reason']?.toString() ?? '', style: const TextStyle(fontSize: 13, color: SocColors.textMuted)),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: [
                      if ((inc['affected_user'] ?? '').toString().isNotEmpty)
                        SocBadge(label: 'User: ${inc['affected_user']}', color: SocColors.cyan),
                      if ((inc['affected_device'] ?? '').toString().isNotEmpty)
                        SocBadge(label: 'Host: ${inc['affected_device']}', color: SocColors.textMuted),
                      if ((inc['source_ip'] ?? '').toString().isNotEmpty)
                        SocBadge(label: 'IP: ${inc['source_ip']}', color: SocColors.amber),
                    ],
                  ),
                  const SizedBox(height: 16),
                  const Text('Correlated Attack Timeline', style: TextStyle(fontSize: 13, fontWeight: FontWeight.w800)),
                  const SizedBox(height: 8),
                  ...timeline.map((step) {
                    return Container(
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(11),
                      decoration: BoxDecoration(
                        color: SocColors.bg,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: SocColors.cardBorder),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              SocBadge(label: step['module']?.toString() ?? 'ai', color: SocColors.cyan),
                              const SizedBox(width: 8),
                              Expanded(child: Text(step['attack_type']?.toString() ?? '', style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w700))),
                              Text(formatIsoShort(step['timestamp']), style: const TextStyle(fontSize: 10, color: SocColors.textMuted)),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(step['title']?.toString() ?? '', style: const TextStyle(fontSize: 12)),
                          if ((step['reason'] ?? '').toString().isNotEmpty)
                            Text(step['reason'].toString(), style: const TextStyle(fontSize: 11, color: SocColors.textMuted)),
                        ],
                      ),
                    );
                  }),
                  const SizedBox(height: 12),
                  TextField(
                    controller: notesCtrl,
                    maxLines: 2,
                    decoration: InputDecoration(
                      labelText: 'Investigation / Resolution Notes',
                      filled: true,
                      fillColor: SocColors.bg,
                      border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                    ),
                  ),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton(
                          onPressed: saving ? null : () => setStatus('investigating'),
                          child: const Text('Mark Investigating'),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: FilledButton(
                          onPressed: saving ? null : () => setStatus('resolved'),
                          style: FilledButton.styleFrom(backgroundColor: SocColors.emerald, foregroundColor: SocColors.bg),
                          child: const Text('Resolve Incident', style: TextStyle(fontWeight: FontWeight.w700)),
                        ),
                      ),
                    ],
                  ),
                ],
              );
            },
          );
        });
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(14, 12, 14, 6),
          child: Column(
            children: [
              SegmentedButton<bool>(
                segments: [
                  ButtonSegment(value: true, label: Text('Incidents (${_incidents.length})')),
                  ButtonSegment(value: false, label: Text('Live Alerts (${_alerts.length})')),
                ],
                selected: {_showIncidents},
                onSelectionChanged: (s) => setState(() => _showIncidents = s.first),
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      decoration: InputDecoration(
                        isDense: true,
                        hintText: 'Search attack, user, IP...',
                        prefixIcon: const Icon(Icons.search, size: 18),
                        filled: true,
                        fillColor: SocColors.surface,
                        border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                      ),
                      onSubmitted: (v) {
                        _search = v;
                        _loadData();
                      },
                    ),
                  ),
                  const SizedBox(width: 8),
                  PopupMenuButton<String>(
                    initialValue: _statusFilter,
                    onSelected: (v) {
                      _statusFilter = v;
                      _loadData();
                    },
                    itemBuilder: (_) => const [
                      PopupMenuItem(value: '', child: Text('All Statuses')),
                      PopupMenuItem(value: 'open', child: Text('Open')),
                      PopupMenuItem(value: 'investigating', child: Text('Investigating')),
                      PopupMenuItem(value: 'resolved', child: Text('Resolved')),
                    ],
                    child: Container(
                      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                      decoration: BoxDecoration(
                        color: SocColors.surface,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: SocColors.cardBorder),
                      ),
                      child: Row(
                        children: [
                          const Icon(Icons.filter_list, size: 16),
                          const SizedBox(width: 4),
                          Text(_statusFilter.isEmpty ? 'All' : _statusFilter, style: const TextStyle(fontSize: 12)),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
        Expanded(
          child: RefreshIndicator(
            onRefresh: _loadData,
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : (_showIncidents ? _incidents : _alerts).isEmpty
                    ? ListView(children: const [Padding(padding: EdgeInsets.all(24), child: Center(child: Text('No items match current filter.')))])
                    : ListView.builder(
                        padding: const EdgeInsets.all(14),
                        itemCount: (_showIncidents ? _incidents : _alerts).length,
                        itemBuilder: (ctx, i) {
                          if (_showIncidents) {
                            final inc = _incidents[i] as Map<String, dynamic>;
                            final sev = (inc['severity'] ?? 'medium').toString();
                            final st = (inc['status'] ?? 'open').toString();
                            return Card(
                              color: SocColors.surface,
                              margin: const EdgeInsets.only(bottom: 10),
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(14),
                                side: BorderSide(color: SocColors.cardBorder),
                              ),
                              child: InkWell(
                                borderRadius: BorderRadius.circular(14),
                                onTap: () => _openIncidentModal(inc),
                                child: Padding(
                                  padding: const EdgeInsets.all(14),
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Row(
                                        children: [
                                          Text(inc['incident_code']?.toString() ?? '', style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: SocColors.cyan, fontWeight: FontWeight.w700)),
                                          const Spacer(),
                                          SocBadge(label: '$sev ${inc['risk_score']}', color: SocColors.severityColor(sev)),
                                          const SizedBox(width: 6),
                                          SocBadge(label: st, color: SocColors.statusColor(st)),
                                        ],
                                      ),
                                      const SizedBox(height: 6),
                                      Text(inc['title']?.toString() ?? '', style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700)),
                                      const SizedBox(height: 4),
                                      Text(inc['short_reason']?.toString() ?? '', maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 12, color: SocColors.textMuted)),
                                      const SizedBox(height: 6),
                                      Text(
                                        'User: ${inc['affected_user'] ?? '—'} · ${inc['alert_count']} alerts · Tap to investigate',
                                        style: const TextStyle(fontSize: 11, color: SocColors.emerald),
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            );
                          }

                          final al = _alerts[i] as Map<String, dynamic>;
                          final sev = (al['severity'] ?? 'medium').toString();
                          final st = (al['status'] ?? 'open').toString();
                          return Container(
                            margin: const EdgeInsets.only(bottom: 9),
                            padding: const EdgeInsets.all(13),
                            decoration: BoxDecoration(
                              color: SocColors.surface,
                              borderRadius: BorderRadius.circular(14),
                              border: Border.all(color: SocColors.cardBorder),
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Row(
                                  children: [
                                    SocBadge(label: al['module_name']?.toString() ?? 'ai', color: SocColors.cyan),
                                    const Spacer(),
                                    SocBadge(label: '$sev ${al['risk_score']}', color: SocColors.severityColor(sev)),
                                    const SizedBox(width: 6),
                                    SocBadge(label: st, color: SocColors.statusColor(st)),
                                  ],
                                ),
                                const SizedBox(height: 6),
                                Text(al['title']?.toString() ?? '', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700)),
                                const SizedBox(height: 3),
                                Text(al['short_reason']?.toString() ?? '', style: const TextStyle(fontSize: 12, color: SocColors.textMuted)),
                                const SizedBox(height: 4),
                                Text(
                                  '${al['attack_type']} · ${al['source_ip'] ?? '127.0.0.1'} · ${formatIsoShort(al['detected_at'])}',
                                  style: const TextStyle(fontSize: 10, fontFamily: 'monospace', color: SocColors.textMuted),
                                ),
                              ],
                            ),
                          );
                        },
                      ),
          ),
        ),
      ],
    );
  }
}
