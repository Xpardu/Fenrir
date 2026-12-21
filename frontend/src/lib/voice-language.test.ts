import { describe, expect, it } from 'vitest';
import { normalizeVoiceLanguage } from './voice-language';

describe('voice language settings', () => {
  it('uses Turkish for unsupported saved languages', () => {
    expect(normalizeVoiceLanguage('ar-SA')).toBe('tr-TR');
    expect(normalizeVoiceLanguage(undefined)).toBe('tr-TR');
  });

  it('preserves supported language settings', () => {
    expect(normalizeVoiceLanguage('en-GB')).toBe('en-GB');
    expect(normalizeVoiceLanguage('hi-IN')).toBe('hi-IN');
  });
});
