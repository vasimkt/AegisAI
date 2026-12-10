import 'package:material_ui/material_ui.dart';
import 'screens/home_shell.dart';
import 'screens/login_screen.dart';
import 'services/api_client.dart';
import 'widgets/soc_badges.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const AegisAiApp());
}

class AegisAiApp extends StatefulWidget {
  final AegisApiClient? testClient;
  const AegisAiApp({super.key, this.testClient});

  @override
  State<AegisAiApp> createState() => _AegisAiAppState();
}

class _AegisAiAppState extends State<AegisAiApp> {
  late final AegisApiClient _api = widget.testClient ?? AegisApiClient();
  bool _ready = false;

  @override
  void initState() {
    super.initState();
    _boot();
  }

  Future<void> _boot() async {
    await _api.init();
    if (mounted) setState(() => _ready = true);
  }

  @override
  Widget build(BuildContext context) {
    final baseTheme = ThemeData.dark(useMaterial3: true);
    return MaterialApp(
      title: 'AegisAI Mobile SOC',
      debugShowCheckedModeBanner: false,
      theme: baseTheme.copyWith(
        scaffoldBackgroundColor: SocColors.bg,
        colorScheme: baseTheme.colorScheme.copyWith(
          primary: SocColors.emerald,
          secondary: SocColors.cyan,
          surface: SocColors.surface,
          error: SocColors.rose,
        ),
        appBarTheme: const AppBarTheme(
          backgroundColor: SocColors.surface,
          foregroundColor: SocColors.textPrimary,
          elevation: 0,
        ),
      ),
      home: !_ready
          ? const Scaffold(body: Center(child: CircularProgressIndicator()))
          : _api.isAuthenticated
              ? HomeShell(api: _api, onSignedOut: () => setState(() {}))
              : LoginScreen(api: _api, onSignedIn: () => setState(() {})),
    );
  }
}
