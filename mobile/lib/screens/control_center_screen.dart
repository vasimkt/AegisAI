import 'package:material_ui/material_ui.dart';
import '../services/api_client.dart';
import '../widgets/soc_badges.dart';

class ControlCenterScreen extends StatefulWidget {
  final AegisApiClient api;
  final VoidCallback onSignedOut;
  final void Function(String msg, {bool isError}) onNotify;

  const ControlCenterScreen({
    super.key,
    required this.api,
    required this.onSignedOut,
    required this.onNotify,
  });

  @override
  State<ControlCenterScreen> createState() => _ControlCenterScreenState();
}

class _ControlCenterScreenState extends State<ControlCenterScreen> {
  String _section = 'audit';
  bool _loading = true;
  List<dynamic> _rules = [];
  List<dynamic> _sources = [];
  List<dynamic> _users = [];
  List<dynamic> _reports = [];
  List<dynamic> _auditLogs = [];

  @override
  void initState() {
    super.initState();
    _section = widget.api.isAdmin ? 'rules' : 'audit';
    _loadData();
  }

  Future<void> _loadData() async {
    setState(() => _loading = true);
    try {
      if (widget.api.isAdmin) {
        final results = await Future.wait([
          widget.api.fetchRules(),
          widget.api.fetchSources(),
          widget.api.fetchUsers(),
          widget.api.fetchReports(),
          widget.api.fetchAuditLogs(),
        ]);
        if (!mounted) return;
        setState(() {
          _rules = results[0];
          _sources = results[1];
          _users = results[2];
          _reports = results[3];
          _auditLogs = results[4];
        });
      } else {
        final aud = await widget.api.fetchAuditLogs();
        if (!mounted) return;
        setState(() => _auditLogs = aud);
      }
    } catch (e) {
      if (mounted) widget.onNotify(e.toString(), isError: true);
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _editRule(Map<String, dynamic> rule) async {
    double threshold = double.tryParse('${rule['risk_threshold'] ?? 50}') ?? 50;
    bool enabled = rule['enabled'] == true;

    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlg) => AlertDialog(
          backgroundColor: SocColors.surface,
          title: Text(rule['rule_code']?.toString() ?? 'Rule', style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(rule['name']?.toString() ?? '', style: const TextStyle(fontSize: 12, color: SocColors.textMuted)),
              const SizedBox(height: 12),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Rule Enabled', style: TextStyle(fontSize: 13)),
                value: enabled,
                onChanged: (v) => setDlg(() => enabled = v),
              ),
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  const Text('Risk Threshold', style: TextStyle(fontSize: 13)),
                  Text('${threshold.round()}/100', style: const TextStyle(fontWeight: FontWeight.w700, color: SocColors.emerald)),
                ],
              ),
              Slider(
                min: 20,
                max: 95,
                divisions: 15,
                value: threshold.clamp(20, 95),
                onChanged: (v) => setDlg(() => threshold = v),
              ),
            ],
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
            FilledButton(
              onPressed: () async {
                try {
                  await widget.api.updateRule(rule['id'] as int, {
                    'risk_threshold': threshold.round(),
                    'enabled': enabled,
                  });
                  if (ctx.mounted) Navigator.pop(ctx, true);
                } catch (e) {
                  widget.onNotify(e.toString(), isError: true);
                }
              },
              child: const Text('Save'),
            ),
          ],
        ),
      ),
    );
    if (saved == true) {
      widget.onNotify('Detection rule updated & recorded in Audit Log.');
      await _loadData();
    }
  }

  Future<void> _showCreateUserDialog() async {
    final uname = TextEditingController();
    final email = TextEditingController();
    final full = TextEditingController();
    final pass = TextEditingController();
    String role = 'analyst';

    final created = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlg) => AlertDialog(
          backgroundColor: SocColors.surface,
          title: const Text('Add Security Account', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextField(controller: uname, decoration: const InputDecoration(labelText: 'Username')),
                TextField(controller: email, decoration: const InputDecoration(labelText: 'Email')),
                TextField(controller: full, decoration: const InputDecoration(labelText: 'Full Name')),
                TextField(controller: pass, obscureText: true, decoration: const InputDecoration(labelText: 'Password (min 6 chars)')),
                const SizedBox(height: 10),
                DropdownButtonFormField<String>(
                  initialValue: role,
                  decoration: const InputDecoration(labelText: 'Role'),
                  items: const [
                    DropdownMenuItem(value: 'analyst', child: Text('Security Analyst')),
                    DropdownMenuItem(value: 'admin', child: Text('Administrator')),
                    DropdownMenuItem(value: 'user', child: Text('Standard Web User')),
                  ],
                  onChanged: (v) => setDlg(() => role = v ?? 'analyst'),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
            FilledButton(
              onPressed: () async {
                try {
                  await widget.api.createUser(
                    username: uname.text,
                    email: email.text,
                    fullName: full.text,
                    password: pass.text,
                    role: role,
                  );
                  if (ctx.mounted) Navigator.pop(ctx, true);
                } catch (e) {
                  widget.onNotify(e.toString(), isError: true);
                }
              },
              child: const Text('Create'),
            ),
          ],
        ),
      ),
    );
    if (created == true) {
      widget.onNotify('Account created with bcrypt password hash.');
      await _loadData();
    }
  }

  @override
  Widget build(BuildContext context) {
    final user = widget.api.currentUser ?? {};
    return Column(
      children: [
        // Signed-in User + Server Settings Strip
        Padding(
          padding: const EdgeInsets.fromLTRB(14, 12, 14, 6),
          child: Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: SocColors.surface,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: SocColors.cardBorder),
            ),
            child: Row(
              children: [
                CircleAvatar(
                  backgroundColor: SocColors.emerald.withValues(alpha: 0.2),
                  child: Text(
                    (user['username']?.toString() ?? 'A').substring(0, 1).toUpperCase(),
                    style: const TextStyle(color: SocColors.emerald, fontWeight: FontWeight.w800),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(user['full_name']?.toString() ?? '', style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700)),
                      Text(
                        '${user['username']} (${widget.api.role.toUpperCase()}) · ${widget.api.baseUrl}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 11, color: SocColors.textMuted),
                      ),
                    ],
                  ),
                ),
                IconButton(
                  tooltip: 'Server Settings',
                  icon: const Icon(Icons.dns_outlined, color: SocColors.cyan),
                  onPressed: () async {
                    if (await showServerConfigSheet(context, widget.api) && mounted) {
                      _loadData();
                    }
                  },
                ),
                IconButton(
                  tooltip: 'Sign Out',
                  icon: const Icon(Icons.logout, color: SocColors.rose),
                  onPressed: () async {
                    await widget.api.logout();
                    widget.onSignedOut();
                  },
                ),
              ],
            ),
          ),
        ),

        if (widget.api.isAdmin)
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
            child: Row(
              children: [
                _tabChip('rules', 'AI Rules (${_rules.length})'),
                const SizedBox(width: 6),
                _tabChip('sources', 'Sources (${_sources.length})'),
                const SizedBox(width: 6),
                _tabChip('users', 'Users (${_users.length})'),
                const SizedBox(width: 6),
                _tabChip('reports', 'Reports (${_reports.length})'),
                const SizedBox(width: 6),
                _tabChip('audit', 'Audit Log'),
              ],
            ),
          ),

        Expanded(
          child: RefreshIndicator(
            onRefresh: _loadData,
            child: _loading ? const Center(child: CircularProgressIndicator()) : _buildSectionList(),
          ),
        ),
      ],
    );
  }

  Widget _tabChip(String key, String label) {
    return ChoiceChip(
      label: Text(label, style: const TextStyle(fontSize: 12)),
      selected: _section == key,
      onSelected: (_) => setState(() => _section = key),
    );
  }

  Widget _buildSectionList() {
    if (_section == 'rules' && widget.api.isAdmin) {
      return ListView.builder(
        padding: const EdgeInsets.all(14),
        itemCount: _rules.length,
        itemBuilder: (ctx, i) {
          final r = _rules[i] as Map<String, dynamic>;
          return Card(
            color: SocColors.surface,
            margin: const EdgeInsets.only(bottom: 10),
            child: ListTile(
              title: Text('${r['rule_code']} · ${r['name']}', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700)),
              subtitle: Text(
                'Threshold: ${r['risk_threshold']}/100 · Window: ${r['time_window_minutes']}m · ${r['enabled'] == true ? 'ENABLED' : 'PAUSED'}',
                style: const TextStyle(fontSize: 11, color: SocColors.cyan),
              ),
              trailing: IconButton(
                icon: const Icon(Icons.tune, color: SocColors.emerald),
                onPressed: () => _editRule(r),
              ),
            ),
          );
        },
      );
    }

    if (_section == 'sources' && widget.api.isAdmin) {
      return ListView.builder(
        padding: const EdgeInsets.all(14),
        itemCount: _sources.length,
        itemBuilder: (ctx, i) {
          final s = _sources[i] as Map<String, dynamic>;
          final active = s['status'] == 'active';
          return Card(
            color: SocColors.surface,
            margin: const EdgeInsets.only(bottom: 10),
            child: SwitchListTile(
              title: Text(s['name']?.toString() ?? '', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700)),
              subtitle: Text(
                '${s['source_type']} · ${s['host_or_ip']} · ${s['events_ingested']} events',
                style: const TextStyle(fontSize: 11, color: SocColors.textMuted),
              ),
              value: active,
              onChanged: (v) async {
                await widget.api.toggleSource(s['id'] as int, v ? 'active' : 'paused');
                widget.onNotify('Log source updated.');
                await _loadData();
              },
            ),
          );
        },
      );
    }

    if (_section == 'users' && widget.api.isAdmin) {
      return ListView(
        padding: const EdgeInsets.all(14),
        children: [
          FilledButton.icon(
            onPressed: _showCreateUserDialog,
            style: FilledButton.styleFrom(backgroundColor: SocColors.emerald, foregroundColor: SocColors.bg),
            icon: const Icon(Icons.person_add_outlined),
            label: const Text('Create New Account', style: TextStyle(fontWeight: FontWeight.w700)),
          ),
          const SizedBox(height: 10),
          ..._users.map((u) {
            final active = u['is_active'] == true;
            return Card(
              color: SocColors.surface,
              margin: const EdgeInsets.only(bottom: 8),
              child: SwitchListTile(
                title: Text('${u['full_name']} (@${u['username']})', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700)),
                subtitle: Text('Role: ${u['role'].toString().toUpperCase()} · ${u['email']}', style: const TextStyle(fontSize: 11, color: SocColors.textMuted)),
                value: active,
                onChanged: u['id'] == widget.api.currentUser?['id']
                    ? null
                    : (v) async {
                        await widget.api.toggleUserStatus(u['id'] as int, v);
                        widget.onNotify('User account status updated.');
                        await _loadData();
                      },
              ),
            );
          }),
        ],
      );
    }

    if (_section == 'reports' && widget.api.isAdmin) {
      return ListView(
        padding: const EdgeInsets.all(14),
        children: [
          FilledButton.icon(
            onPressed: () async {
              await widget.api.generateReport();
              widget.onNotify('Generated fresh MPTC security report.');
              await _loadData();
            },
            style: FilledButton.styleFrom(backgroundColor: SocColors.emerald, foregroundColor: SocColors.bg),
            icon: const Icon(Icons.summarize_outlined),
            label: const Text('Generate 7-Day Security Report', style: TextStyle(fontWeight: FontWeight.w700)),
          ),
          const SizedBox(height: 10),
          ..._reports.map((rep) {
            final sum = (rep['summary'] as Map<String, dynamic>?) ?? {};
            return Container(
              margin: const EdgeInsets.only(bottom: 10),
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: SocColors.surface,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: SocColors.cardBorder),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(rep['report_title']?.toString() ?? '', style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700)),
                  const SizedBox(height: 4),
                  Text('Generated ${formatIsoShort(rep['created_at'])} · Window ${rep['period_days']}d', style: const TextStyle(fontSize: 11, color: SocColors.textMuted)),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: [
                      SocBadge(label: 'Alerts ${sum['total_alerts'] ?? 0}', color: SocColors.cyan),
                      SocBadge(label: 'Incidents ${sum['correlated_incidents'] ?? 0}', color: SocColors.amber),
                      SocBadge(label: 'Resolved ${sum['resolved_incidents'] ?? 0}', color: SocColors.emerald),
                    ],
                  ),
                ],
              ),
            );
          }),
        ],
      );
    }

    // Default: Immutable Audit Log (available to both Admin and Analyst)
    return ListView.builder(
      padding: const EdgeInsets.all(14),
      itemCount: _auditLogs.length,
      itemBuilder: (ctx, i) {
        final a = _auditLogs[i] as Map<String, dynamic>;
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
                  Text(a['action']?.toString() ?? '', style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: SocColors.cyan, fontWeight: FontWeight.w700)),
                  const Spacer(),
                  Text(formatIsoShort(a['created_at']), style: const TextStyle(fontSize: 10, color: SocColors.textMuted)),
                ],
              ),
              const SizedBox(height: 4),
              Text(a['details']?.toString() ?? '', style: const TextStyle(fontSize: 12)),
              const SizedBox(height: 4),
              Text(
                '${a['actor_username']} (${a['actor_role']}) · IP ${a['ip_address'] ?? '127.0.0.1'}',
                style: const TextStyle(fontSize: 10, fontFamily: 'monospace', color: SocColors.textMuted),
              ),
            ],
          ),
        );
      },
    );
  }
}
