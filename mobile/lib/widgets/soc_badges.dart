import 'dart:math' as math;
import 'package:material_ui/material_ui.dart';
import '../services/api_client.dart';

class SocColors {
  static const bg = Color(0xFF020617);
  static const surface = Color(0xFF0F172A);
  static const cardBorder = Color(0xFF1E293B);
  static const emerald = Color(0xFF10B981);
  static const cyan = Color(0xFF22D3EE);
  static const amber = Color(0xFFF59E0B);
  static const rose = Color(0xFFF43F5E);
  static const textPrimary = Color(0xFFF8FAFC);
  static const textMuted = Color(0xFF94A3B8);

  static Color severityColor(String severity) {
    switch (severity.toLowerCase()) {
      case 'critical':
        return rose;
      case 'high':
        return amber;
      case 'medium':
        return const Color(0xFFEAB308);
      default:
        return emerald;
    }
  }

  static Color statusColor(String status) {
    switch (status.toLowerCase()) {
      case 'open':
      case 'fail':
      case 'dangerous':
      case 'modified':
      case 'missing':
      case 'untracked_script':
        return rose;
      case 'investigating':
      case 'warn':
      case 'suspicious':
        return amber;
      case 'correlated':
        return cyan;
      case 'resolved':
      case 'pass':
      case 'safe':
      case 'active':
      case 'baseline':
      case 'acknowledged':
        return emerald;
      default:
        return textMuted;
    }
  }
}

class SocBadge extends StatelessWidget {
  final String label;
  final Color color;
  const SocBadge({super.key, required this.label, required this.color});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Text(
        label.toUpperCase(),
        style: TextStyle(color: color, fontSize: 10, fontWeight: FontWeight.w700, letterSpacing: 0.4),
      ),
    );
  }
}

class SecurityScoreRing extends StatelessWidget {
  final int score;
  final double size;
  const SecurityScoreRing({super.key, required this.score, this.size = 92});

  @override
  Widget build(BuildContext context) {
    final color = score >= 85
        ? SocColors.emerald
        : score >= 65
            ? SocColors.amber
            : SocColors.rose;
    return SizedBox(
      width: size,
      height: size,
      child: CustomPaint(
        painter: _ScoreRingPainter(score: score.clamp(0, 100), color: color),
        child: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                '$score',
                style: TextStyle(fontSize: size * 0.27, fontWeight: FontWeight.w800, color: SocColors.textPrimary),
              ),
              Text(
                'SCORE',
                style: TextStyle(fontSize: 9, fontWeight: FontWeight.w700, color: SocColors.textMuted),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ScoreRingPainter extends CustomPainter {
  final int score;
  final Color color;
  const _ScoreRingPainter({required this.score, required this.color});

  @override
  void paint(Canvas canvas, Size size) {
    const stroke = 9.0;
    final rect = Offset(stroke / 2, stroke / 2) & Size(size.width - stroke, size.height - stroke);
    final trackPaint = Paint()
      ..color = SocColors.cardBorder
      ..style = PaintingStyle.stroke
      ..strokeWidth = stroke;
    final fillPaint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeWidth = stroke;

    canvas.drawArc(rect, 0, math.pi * 2, false, trackPaint);
    canvas.drawArc(rect, -math.pi / 2, (math.pi * 2) * (score / 100.0), false, fillPaint);
  }

  @override
  bool shouldRepaint(covariant _ScoreRingPainter old) => old.score != score || old.color != color;
}

String formatIsoShort(dynamic ts) {
  if (ts == null) return '—';
  final s = ts.toString();
  try {
    final dt = DateTime.parse(s).toLocal();
    final hh = dt.hour.toString().padLeft(2, '0');
    final mm = dt.minute.toString().padLeft(2, '0');
    return '${dt.month}/${dt.day} $hh:$mm';
  } catch (_) {
    return s.length > 16 ? s.substring(0, 16) : s;
  }
}

Future<bool> showServerConfigSheet(BuildContext context, AegisApiClient api) async {
  final controller = TextEditingController(text: api.baseUrl);
  String? statusMsg;
  bool statusOk = false;
  bool testing = false;

  final updated = await showModalBottomSheet<bool>(
    context: context,
    isScrollControlled: true,
    backgroundColor: SocColors.surface,
    shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(20))),
    builder: (ctx) {
      return StatefulBuilder(builder: (ctx, setSheetState) {
        return Padding(
          padding: EdgeInsets.fromLTRB(20, 20, 20, MediaQuery.of(ctx).viewInsets.bottom + 24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Text(
                'College Lab Server Connection',
                style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700, color: SocColors.textPrimary),
              ),
              const SizedBox(height: 6),
              const Text(
                'Enter your laptop or college lab AegisAI server address so Android & iPhone connect seamlessly over LAN or USB.',
                style: TextStyle(fontSize: 12, color: SocColors.textMuted),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: controller,
                keyboardType: TextInputType.url,
                style: const TextStyle(color: SocColors.textPrimary, fontFamily: 'monospace', fontSize: 13),
                decoration: InputDecoration(
                  labelText: 'AegisAI Server URL',
                  hintText: 'http://192.168.1.50:8000',
                  filled: true,
                  fillColor: SocColors.bg,
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                ),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  ActionChip(
                    label: const Text('Android Emu (10.0.2.2)'),
                    onPressed: () => controller.text = 'http://10.0.2.2:8000',
                  ),
                  ActionChip(
                    label: const Text('iOS Sim / USB (127.0.0.1)'),
                    onPressed: () => controller.text = 'http://127.0.0.1:8000',
                  ),
                ],
              ),
              if (statusMsg != null) ...[
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: (statusOk ? SocColors.emerald : SocColors.rose).withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: statusOk ? SocColors.emerald : SocColors.rose),
                  ),
                  child: Text(
                    statusMsg!,
                    style: TextStyle(fontSize: 12, color: statusOk ? SocColors.emerald : SocColors.rose),
                  ),
                ),
              ],
              const SizedBox(height: 14),
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton(
                      onPressed: testing
                          ? null
                          : () async {
                              setSheetState(() {
                                testing = true;
                                statusMsg = null;
                              });
                              try {
                                final health = await api.testHealth(controller.text);
                                setSheetState(() {
                                  statusOk = health['database_connected'] == true;
                                  statusMsg = statusOk
                                      ? 'Connected! AegisAI ${health['version'] ?? ''} + MySQL healthy.'
                                      : 'Server reached, but MySQL offline.';
                                });
                              } catch (e) {
                                setSheetState(() {
                                  statusOk = false;
                                  statusMsg = 'Cannot reach server: $e';
                                });
                              } finally {
                                setSheetState(() => testing = false);
                              }
                            },
                      child: Text(testing ? 'Testing...' : 'Test Ping'),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: FilledButton(
                      style: FilledButton.styleFrom(backgroundColor: SocColors.emerald, foregroundColor: SocColors.bg),
                      onPressed: () async {
                        await api.setBaseUrl(controller.text);
                        if (ctx.mounted) Navigator.pop(ctx, true);
                      },
                      child: const Text('Save Server'),
                    ),
                  ),
                ],
              ),
            ],
          ),
        );
      });
    },
  );
  return updated == true;
}
