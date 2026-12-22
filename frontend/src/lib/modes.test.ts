import { describe, expect, it } from 'vitest';
import {
  PERSONA_MODES,
  UNIFIED_MODES,
  WORK_MODES,
  findUnifiedMode,
  normalizeWorkModeId,
  resolveLocalModeProfile,
} from './modes';

describe('FENRIR dual-layer modes', () => {
  it('defines 5 persona modes and 10 work modes without Mortex branding', () => {
    expect(PERSONA_MODES).toHaveLength(5);
    expect(WORK_MODES).toHaveLength(10);
    for (const p of PERSONA_MODES) {
      expect(p.label.toLowerCase()).not.toContain('mortex');
      expect(p.description.toLowerCase()).not.toContain('mortex');
    }
    for (const w of WORK_MODES) {
      expect(w.label.toLowerCase()).not.toContain('mortex');
      expect(w.description.toLowerCase()).not.toContain('mortex');
    }
  });

  it('offers 15 distinct combined presets and preserves the named character modes', () => {
    expect(UNIFIED_MODES).toHaveLength(15);
    expect(new Set(UNIFIED_MODES.map(({ persona, work }) => `${persona}:${work}`)).size).toBe(15);
    expect(UNIFIED_MODES.every(({ category }) => category === 'Karakter + Çalışma biçimi')).toBe(true);
    for (const mode of UNIFIED_MODES) {
      const profile = resolveLocalModeProfile(mode.persona, mode.work);
      expect(profile.persona_label).toBe(PERSONA_MODES.find(({ id }) => id === mode.persona)?.label);
      expect(profile.work_label).toBe(WORK_MODES.find(({ id }) => id === mode.work)?.label);
    }
    expect(findUnifiedMode('ultron', 'yazilimci')?.label).toBe('Ultron Mode');
    expect(findUnifiedMode('dark_fenrir', 'hizli')?.label).toBe('Dark Fenrir');
    expect(findUnifiedMode('dark_fenrir', 'gizlilik')?.work).toBe('gizlilik');
  });

  it('normalizes legacy Rust work-mode IDs saved by earlier builds', () => {
    expect(normalizeWorkModeId('fast')).toBe('hizli');
    expect(normalizeWorkModeId('cyber_security')).toBe('siber_guvenlik');
    expect(normalizeWorkModeId('developer')).toBe('yazilimci');
    expect(normalizeWorkModeId('hizli')).toBe('hizli');
  });

  it('keeps FENRIR as the identity and gives Ultron Mode balanced coding behavior', () => {
    const profile = resolveLocalModeProfile('ultron', 'yazilimci');
    expect(profile.system_prompt_overlay).toContain('You are FENRIR');
    expect(profile.system_prompt_overlay).toContain('Ultron is only a selectable mode');
    expect(profile.persona_description).toContain('Analitik');
    expect(profile.work_description).toContain('Kod');
    expect(profile.system_prompt_overlay).toContain('Do not mistake every sentence');
    expect(profile.system_prompt_overlay).toContain('humor must not obscure warnings');
    expect(profile.system_prompt_overlay).toContain('Persona controls speaking tone only');
    expect(profile.system_prompt_overlay).toContain('Work mode controls task approach');
    expect(profile.verbosity).toBe('balanced');
    expect(profile.recommended_max_tokens).toBe(2048);
  });

  it('keeps the shared cheerful voice while preserving each persona distinction', () => {
    const profiles = PERSONA_MODES.map((persona) =>
      resolveLocalModeProfile(persona.id, 'hizli'),
    );

    for (const profile of profiles) {
      expect(profile.system_prompt_overlay).toContain('cheerful, energetic, warm');
      expect(profile.system_prompt_overlay).toContain('Do not greet or introduce yourself');
      expect(profile.system_prompt_overlay).toContain('Persona controls speaking tone only');
      expect(profile.system_prompt_overlay).toContain('preserving FENRIR’s shared voice');
    }

    expect(resolveLocalModeProfile('jarvis', 'hizli').persona_description).toContain('profesyonel');
    expect(resolveLocalModeProfile('ultron', 'hizli').persona_description).toContain('Analitik');
    expect(resolveLocalModeProfile('dark_fenrir', 'hizli').persona_description).toContain('Muzip');
    expect(resolveLocalModeProfile('tactical', 'hizli').persona_description).toContain('Disiplinli');
  });

  it('enforces fail-closed cloud/telemetry disablement in Gizlilik mode', () => {
    const profile = resolveLocalModeProfile('normal', 'gizlilik');
    expect(profile.allow_cloud).toBe(false);
    expect(profile.telemetry_enabled).toBe(false);
    expect(profile.strict_quarantine).toBe(true);
  });

  it('preserves the user theme while enforcing Dark Fenrir and cybersecurity posture', () => {
    const df = resolveLocalModeProfile('dark_fenrir', 'hizli');
    expect(df.theme_hint).toBe('system');
    expect(df.strict_quarantine).toBe(true);
    expect(df.high_alert_banner).toBe(true);
    expect(df.recommended_max_tokens).toBeLessThanOrEqual(768);

    const cs = resolveLocalModeProfile('ultron', 'siber_guvenlik');
    expect(cs.strict_quarantine).toBe(true);
    expect(cs.high_alert_banner).toBe(true);
  });

  it('does not force dark mode when switching persona presets', () => {
    for (const persona of PERSONA_MODES) {
      expect(resolveLocalModeProfile(persona.id, 'hizli').theme_hint).toBe('system');
    }
  });

  it('flags Ekran Kontrol as requiring desktop control gates', () => {
    const screen = resolveLocalModeProfile('tactical', 'ekran_kontrol');
    expect(screen.requires_screen_control_gates).toBe(true);
  });
});
