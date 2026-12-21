import { describe, expect, it } from 'vitest';
import {
  isModelTermsRequiredError,
  resolveVoiceFallbackModels,
} from './voice-model';

describe('voice fallback model', () => {
  it('tries the selected model first, then other advertised models', () => {
    expect(
      resolveVoiceFallbackModels(
        'ultron-free',
        'qwen3.5:2b',
        'openai/gpt-oss-20b',
        ['canopylabs/orpheus-arabic-saudi', 'openai/gpt-oss-20b'],
        true,
      ),
    ).toEqual([
      'openai/gpt-oss-20b',
      'canopylabs/orpheus-arabic-saudi',
    ]);
  });

  it('uses the local model only when the configured engine lists it', () => {
    expect(
      resolveVoiceFallbackModels(
        'qwen3.5:2b',
        'qwen3.5:2b',
        'openai/gpt-oss-20b',
        ['qwen3.5:2b', 'openai/gpt-oss-20b'],
        true,
      ),
    ).toEqual(['qwen3.5:2b']);
    expect(
      resolveVoiceFallbackModels(
        'qwen3.5:2b',
        'qwen3.5:2b',
        'openai/gpt-oss-20b',
        ['openai/gpt-oss-20b'],
        true,
      ),
    ).toEqual([]);
  });

  it('does not send an unavailable selected model as a fallback', () => {
    expect(
      resolveVoiceFallbackModels(
        'ultron-free',
        'qwen3.5:2b',
        'openai/gpt-oss-20b',
        [],
        true,
      ),
    ).toEqual([]);
  });

  it('uses only an available local model when cloud is disabled', () => {
    expect(
      resolveVoiceFallbackModels(
        'ultron-free',
        'qwen3.5:2b',
        'openai/gpt-oss-20b',
        ['qwen3.5:2b', 'openai/gpt-oss-20b'],
        false,
      ),
    ).toEqual(['qwen3.5:2b']);
  });

  it('recognizes provider terms-acceptance errors', () => {
    expect(
      isModelTermsRequiredError(
        new Error('model_terms_required: accept terms in provider console'),
      ),
    ).toBe(true);
    expect(isModelTermsRequiredError(new Error('HTTP 503'))).toBe(false);
  });
});
