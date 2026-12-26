import 'package:material_ui/material_ui.dart';

class ReaColors {
  static const Color bgDark = Color(0xFF0B0F17);
  static const Color surfaceDark = Color(0xFF121826);
  static const Color surfaceElevatedDark = Color(0xFF1A2233);
  static const Color borderDark = Color(0xFF232F46);

  static const Color accentBlue = Color(0xFF4493F8);
  static const Color accentAmber = Color(0xFFF4C430);
  static const Color emerald = Color(0xFF22C55E);
  static const Color rose = Color(0xFFEF4444);
  static const Color orange = Color(0xFFF97316);
  static const Color purple = Color(0xFFA78BFA);
  static const Color cyan = Color(0xFF06B6D4);

  static const Color textPrimaryDark = Color(0xFFF1F5F9);
  static const Color textMutedDark = Color(0xFF94A3B8);

  static const Color bgLight = Color(0xFFF5F7FB);
  static const Color surfaceLight = Color(0xFFFFFFFF);
  static const Color borderLight = Color(0xFFE2E8F0);
}

class ReaTheme {
  static ThemeData dark() {
    final scheme = ColorScheme.dark(
      primary: ReaColors.accentBlue,
      onPrimary: Colors.white,
      secondary: ReaColors.accentAmber,
      onSecondary: Colors.black,
      surface: ReaColors.surfaceDark,
      onSurface: ReaColors.textPrimaryDark,
      error: ReaColors.rose,
      outline: ReaColors.borderDark,
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: scheme,
      scaffoldBackgroundColor: ReaColors.bgDark,
      cardTheme: CardThemeData(
        color: ReaColors.surfaceDark,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: ReaColors.borderDark, width: 1),
        ),
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: ReaColors.bgDark,
        foregroundColor: ReaColors.textPrimaryDark,
        elevation: 0,
        centerTitle: false,
        surfaceTintColor: Colors.transparent,
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: ReaColors.surfaceDark,
        indicatorColor: ReaColors.accentBlue.withValues(alpha: 0.2),
        elevation: 0,
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return TextStyle(
            fontSize: 11,
            fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
            color: selected ? ReaColors.accentBlue : ReaColors.textMutedDark,
          );
        }),
        iconTheme: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return IconThemeData(
            color: selected ? ReaColors.accentBlue : ReaColors.textMutedDark,
            size: 22,
          );
        }),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: ReaColors.surfaceElevatedDark,
        contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ReaColors.borderDark),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ReaColors.borderDark),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ReaColors.accentBlue, width: 1.5),
        ),
      ),
      dividerTheme: const DividerThemeData(color: ReaColors.borderDark, thickness: 1),
      snackBarTheme: SnackBarThemeData(
        backgroundColor: ReaColors.surfaceElevatedDark,
        contentTextStyle: const TextStyle(color: ReaColors.textPrimaryDark),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        behavior: SnackBarBehavior.floating,
      ),
    );
  }

  static ThemeData light() {
    final scheme = ColorScheme.light(
      primary: const Color(0xFF1D6CE0),
      onPrimary: Colors.white,
      secondary: const Color(0xFFC99700),
      surface: ReaColors.surfaceLight,
      onSurface: const Color(0xFF0F172A),
      error: ReaColors.rose,
      outline: ReaColors.borderLight,
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: scheme,
      scaffoldBackgroundColor: ReaColors.bgLight,
      cardTheme: CardThemeData(
        color: ReaColors.surfaceLight,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: ReaColors.borderLight, width: 1),
        ),
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: ReaColors.bgLight,
        foregroundColor: Color(0xFF0F172A),
        elevation: 0,
        surfaceTintColor: Colors.transparent,
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: ReaColors.surfaceLight,
        indicatorColor: const Color(0xFF1D6CE0).withValues(alpha: 0.14),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: Colors.white,
        contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ReaColors.borderLight),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ReaColors.borderLight),
        ),
      ),
      dividerTheme: const DividerThemeData(color: ReaColors.borderLight, thickness: 1),
    );
  }
}
