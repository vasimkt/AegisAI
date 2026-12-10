import 'package:material_ui/material_ui.dart';
import '../services/api_client.dart';
import '../widgets/soc_badges.dart';

class LoginScreen extends StatefulWidget {
  final AegisApiClient api;
  final VoidCallback onSignedIn;
  const LoginScreen({super.key, required this.api, required this.onSignedIn});

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _userCtrl = TextEditingController();
  final _passCtrl = TextEditingController();
  bool _busy = false;
  bool _obscure = true;
  String? _error;

  @override
  void dispose() {
    _userCtrl.dispose();
    _passCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.api.login(_userCtrl.text, _passCtrl.text);
      widget.onSignedIn();
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _fillDemo(String user, String pass) {
    _userCtrl.text = user;
    _passCtrl.text = pass;
    setState(() => _error = null);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(20),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 440),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Container(
                        width: 48,
                        height: 48,
                        decoration: BoxDecoration(
                          color: SocColors.emerald.withValues(alpha: 0.14),
                          borderRadius: BorderRadius.circular(14),
                          border: Border.all(color: SocColors.emerald.withValues(alpha: 0.45)),
                        ),
                        child: const Icon(Icons.shield_outlined, color: SocColors.emerald, size: 28),
                      ),
                      const SizedBox(width: 12),
                      const Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'AegisAI Mobile SOC',
                              style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800, color: SocColors.textPrimary),
                            ),
                            Text(
                              'MPTC Continuous Security Watchdog',
                              style: TextStyle(fontSize: 12, color: SocColors.cyan, fontWeight: FontWeight.w600),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 18),

                  // Portable Lab Server Banner
                  InkWell(
                    onTap: () async {
                      final changed = await showServerConfigSheet(context, widget.api);
                      if (changed && mounted) setState(() {});
                    },
                    borderRadius: BorderRadius.circular(14),
                    child: Container(
                      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
                      decoration: BoxDecoration(
                        color: SocColors.surface,
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(color: SocColors.cardBorder),
                      ),
                      child: Row(
                        children: [
                          const Icon(Icons.dns_outlined, color: SocColors.cyan, size: 18),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                const Text('Server Address (Lab / LAN)', style: TextStyle(fontSize: 11, color: SocColors.textMuted)),
                                Text(
                                  widget.api.baseUrl,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(fontSize: 12, fontFamily: 'monospace', color: SocColors.textPrimary),
                                ),
                              ],
                            ),
                          ),
                          const Text('Change', style: TextStyle(fontSize: 12, color: SocColors.emerald, fontWeight: FontWeight.w700)),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 18),

                  Container(
                    padding: const EdgeInsets.all(18),
                    decoration: BoxDecoration(
                      color: SocColors.surface,
                      borderRadius: BorderRadius.circular(18),
                      border: Border.all(color: SocColors.cardBorder),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        const Text('Security Sign In', style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700)),
                        const SizedBox(height: 4),
                        const Text(
                          'Restricted to College Administrator & Security Analyst accounts.',
                          style: TextStyle(fontSize: 12, color: SocColors.textMuted),
                        ),
                        const SizedBox(height: 16),
                        if (_error != null) ...[
                          Container(
                            padding: const EdgeInsets.all(12),
                            margin: const EdgeInsets.only(bottom: 12),
                            decoration: BoxDecoration(
                              color: SocColors.rose.withValues(alpha: 0.14),
                              borderRadius: BorderRadius.circular(10),
                              border: Border.all(color: SocColors.rose.withValues(alpha: 0.45)),
                            ),
                            child: Text(_error!, style: const TextStyle(fontSize: 12, color: SocColors.rose)),
                          ),
                        ],
                        TextField(
                          controller: _userCtrl,
                          textInputAction: TextInputAction.next,
                          decoration: InputDecoration(
                            labelText: 'Username',
                            prefixIcon: const Icon(Icons.person_outline),
                            filled: true,
                            fillColor: SocColors.bg,
                            border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                          ),
                        ),
                        const SizedBox(height: 12),
                        TextField(
                          controller: _passCtrl,
                          obscureText: _obscure,
                          onSubmitted: (_) => _busy ? null : _submit(),
                          decoration: InputDecoration(
                            labelText: 'Password',
                            prefixIcon: const Icon(Icons.lock_outline),
                            suffixIcon: IconButton(
                              icon: Icon(_obscure ? Icons.visibility_outlined : Icons.visibility_off_outlined),
                              onPressed: () => setState(() => _obscure = !_obscure),
                            ),
                            filled: true,
                            fillColor: SocColors.bg,
                            border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                          ),
                        ),
                        const SizedBox(height: 16),
                        FilledButton.icon(
                          onPressed: _busy ? null : _submit,
                          style: FilledButton.styleFrom(
                            backgroundColor: SocColors.emerald,
                            foregroundColor: SocColors.bg,
                            minimumSize: const Size.fromHeight(48),
                            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                          ),
                          icon: _busy
                              ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                              : const Icon(Icons.login),
                          label: Text(_busy ? 'Authenticating...' : 'Sign In to Mobile SOC', style: const TextStyle(fontWeight: FontWeight.w700)),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),

                  const Text('Quick Demo Credentials', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: SocColors.textMuted)),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton(
                          onPressed: () => _fillDemo('admin', 'Admin@123'),
                          child: const Text('Administrator\n(admin)', textAlign: TextAlign.center, style: TextStyle(fontSize: 12)),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: OutlinedButton(
                          onPressed: () => _fillDemo('analyst', 'Analyst@123'),
                          child: const Text('Security Analyst\n(analyst)', textAlign: TextAlign.center, style: TextStyle(fontSize: 12)),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
