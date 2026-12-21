export const VOICE_LANGUAGES = ['tr-TR', 'en-IN', 'en-GB', 'en-US', 'hi-IN'] as const;

export type VoiceLanguage = (typeof VOICE_LANGUAGES)[number];

export function normalizeVoiceLanguage(value: unknown): VoiceLanguage {
  return VOICE_LANGUAGES.find((language) => language === value) ?? 'tr-TR';
}
