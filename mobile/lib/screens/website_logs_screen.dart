import 'package:material_ui/material_ui.dart';
import '../services/api_client.dart';
import '../widgets/soc_badges.dart';

class WebsiteLogsScreen extends StatefulWidget {
  final AegisApiClient api;
  final void Function(String msg, {bool isError}) onNotify;

  const WebsiteLogsScreen({super.key, required this.api, required this.onNotify});

  @override
  State<WebsiteLogsScreen> createState() => _WebsiteLogsScreenState();
}

class _WebsiteLogsScreenState extends State<WebsiteLogsScreen> {
  bool _loading = true;
  String _deviceFilter = '';
  String _levelFilter = '';
  List<dynamic> _logs = [];

  @override
  void initState() {
    super.initState();
    _loadLogs();
  }

  Future<void> _loadLogs() async {
    setState(() => _loading = true);
    try {
      final res = await widget.api.fetchLogs(
        deviceName: _deviceFilter.isEmpty ? null : _deviceFilter,
        logLevel: _levelFilter.isEmpty ? null : _levelFilter,
      );
      if (mounted) {
        setState(() => _logs = (res['items'] as List<dynamic>?) ?? []);
      }
    } catch (e) {
      if (mounted) widget.onNotify(e.toString(), isError: true);
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      children: [
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.fromLTRB(14, 12, 14, 8),
          child: Row(
            children: [
              _chip('All Logs', '', ''),
              const SizedBox(width: 6),
              _chip('MPTC Portal', 'mptc-web-portal', ''),
              const SizedBox(width: 6),
              _chip('Apache Web', 'mptc-apache-httpd', ''),
              const SizedBox(width: 6),
              _chip('Critical Only', '', 'CRITICAL'),
              const SizedBox(width: 6),
              _chip('Warnings', '', 'WARN'),
            ],
          ),
        ),
        Expanded(
          child: RefreshIndicator(
            onRefresh: _loadLogs,
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : _logs.isEmpty
                    ? ListView(children: const [Padding(padding: EdgeInsets.all(24), child: Center(child: Text('No website log entries match this filter.')))])
                    : ListView.builder(
                        padding: const EdgeInsets.all(14),
                        itemCount: _logs.length,
                        itemBuilder: (ctx, i) {
                          final item = _logs[i] as Map<String, dynamic>;
                          final lvl = (item['log_level'] ?? 'INFO').toString();
                          final color = lvl == 'CRITICAL'
                              ? SocColors.rose
                              : lvl == 'WARN' || lvl == 'ERROR'
                                  ? SocColors.amber
                                  : SocColors.cyan;
                          return Container(
                            margin: const EdgeInsets.only(bottom: 8),
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: SocColors.surface,
                              borderRadius: BorderRadius.circular(12),
                              border: Border.all(color: SocColors.cardBorder),
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Row(
                                  children: [
                                    SocBadge(label: lvl, color: color),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        item['event_type']?.toString() ?? '',
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: SocColors.cyan, fontWeight: FontWeight.w700),
                                      ),
                                    ),
                                    Text(formatIsoShort(item['timestamp']), style: const TextStyle(fontSize: 10, color: SocColors.textMuted)),
                                  ],
                                ),
                                const SizedBox(height: 6),
                                Text(item['message']?.toString() ?? '', style: const TextStyle(fontSize: 12)),
                                const SizedBox(height: 4),
                                Text(
                                  'Actor: ${item['actor_user'] ?? '—'} · Source: ${item['device_name'] ?? '—'} · IP: ${item['source_ip'] ?? '—'}',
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

  Widget _chip(String label, String dev, String lvl) {
    final selected = _deviceFilter == dev && _levelFilter == lvl;
    return FilterChip(
      label: Text(label, style: const TextStyle(fontSize: 12)),
      selected: selected,
      onSelected: (_) {
        _deviceFilter = dev;
        _levelFilter = lvl;
        _loadLogs();
      },
    );
  }
}
