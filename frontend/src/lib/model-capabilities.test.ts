import { describe, expect, it } from 'vitest';

import {
  isChatModel,
  isEmbedOnlyModel,
  isTranscriptionOnlyModel,
} from './model-capabilities';

describe('isEmbedOnlyModel', () => {
  it.each([
    'nomic-embed-text',
    'mxbai-embed-large',
    'text-embedding-3-small',
    'all-minilm:latest',
    'hf.co/BAAI/bge-m3:latest',
  ])('classifies %s as embedding-only', (modelId) => {
    expect(isEmbedOnlyModel(modelId)).toBe(true);
  });

  describe('isTranscriptionOnlyModel', () => {
    it.each([
      'whisper-large-v3',
      'whisper-large-v3-turbo',
      'groq/whisper-large-v3',
    ])('classifies %s as transcription-only', (modelId) => {
      expect(isTranscriptionOnlyModel(modelId)).toBe(true);
      expect(isChatModel(modelId)).toBe(false);
    });

    it('keeps chat models available', () => {
      expect(isTranscriptionOnlyModel('llama-3.3-70b-versatile')).toBe(false);
      expect(isChatModel('llama-3.3-70b-versatile')).toBe(true);
    });
  });

  it.each(['qwen3.5:4b', 'codegemma:7b'])('keeps %s available for chat', (modelId) => {
    expect(isEmbedOnlyModel(modelId)).toBe(false);
  });
});
