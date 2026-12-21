import { afterEach, describe, expect, it, vi } from 'vitest';
import { streamChat, streamResearch } from './sse';

describe('privacy mode request guards', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('blocks non-native chat requests before network access', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const request = {
      model: 'remote-model',
      messages: [{ role: 'user', content: 'hello' }],
      stream: true as const,
      allowCloud: false,
    };

    await expect(streamChat(request).next()).rejects.toThrow('yerel-only olarak doğrulanamadı');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('blocks research requests before network access', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    await expect(streamResearch('query', 'remote-model', undefined, false).next())
      .rejects.toThrow('araştırma bağlantısı yerel-only olarak doğrulanamadı');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
