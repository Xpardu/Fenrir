import type { ResearchEvent, SSEEvent } from '../types';
import { getBase, authHeaders, isFenrirNativeReady, isTauri } from './api';
import { timeZoneHeaders } from './timezone';

export interface ChatRequest {
  model: string;
  messages: Array<{ role: string; content: string }>;
  stream: true;
  temperature?: number;
  max_tokens?: number;
  conversation_id?: string;
  allowCloud?: boolean;
}

export async function* streamChat(
  request: ChatRequest,
  signal?: AbortSignal,
): AsyncGenerator<SSEEvent> {
  const nativeReady = isTauri() && await isFenrirNativeReady();
  if (nativeReady) {
    const nativeRequest = {
      ...request,
      messages: request.messages.filter((message) => message.role !== 'system'),
    };
    delete nativeRequest.allowCloud;
    yield* streamNativeFenrirChat(nativeRequest, signal);
    return;
  }

  if (request.allowCloud === false) {
    throw new Error('Gizlilik modu etkin: bu bağlantı yerel-only olarak doğrulanamadı; bulut/uzak sunucu isteği engellendi.');
  }

  const apiRequest = { ...request };
  delete apiRequest.allowCloud;
  const base = getBase();
  const response = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json', ...timeZoneHeaders() }),
    body: JSON.stringify(apiRequest),
    signal,
  });

  if (!response.ok) {
    throw new Error(`Chat request failed: ${response.status}`);
  }

  const reader = response.body!.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';

      let currentEvent: string | undefined;

      for (const line of lines) {
        if (line.startsWith('event: ')) {
          currentEvent = line.slice(7).trim();
        } else if (line.startsWith('data: ')) {
          const data = line.slice(6);
          if (data === '[DONE]') return;
          yield { event: currentEvent, data };
          currentEvent = undefined;
        } else if (line.trim() === '') {
          currentEvent = undefined;
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
}

async function* streamNativeFenrirChat(
  request: ChatRequest,
  signal?: AbortSignal,
): AsyncGenerator<SSEEvent> {
  if (signal?.aborted) throw new DOMException('Generation stopped', 'AbortError');
  const [{ invoke }, { listen }] = await Promise.all([
    import('@tauri-apps/api/core'),
    import('@tauri-apps/api/event'),
  ]);
  const requestId = crypto.randomUUID();
  const queue: SSEEvent[] = [];
  let commandDone = false;
  let commandError: unknown;
  let wake: (() => void) | undefined;
  const wakeWaiter = () => {
    const current = wake;
    wake = undefined;
    current?.();
  };
  const unlisten = await listen<{ request_id: string; delta: string }>(
    'fenrir:chat-delta',
    (event) => {
      if (event.payload.request_id !== requestId) return;
      queue.push({
        event: 'message',
        data: JSON.stringify({ choices: [{ delta: { content: event.payload.delta }, finish_reason: null }] }),
      });
      wakeWaiter();
    },
  );
  const cancelNative = () => {
    void invoke<boolean>('fenrir_cancel_chat', { requestId }).catch(() => false);
    wakeWaiter();
  };
  const onAbort = () => cancelNative();
  signal?.addEventListener('abort', onAbort, { once: true });

  // Keep the native inference payload bounded for long-running conversations.
  // The UI retains the full transcript; only the recent context window is sent.
  const nativeRequest = { ...request, messages: request.messages.slice(-100) };
  const command = invoke<{ prompt_tokens: number; completion_tokens: number; total_tokens: number }>(
    'fenrir_chat',
    { requestId, request: nativeRequest },
  )
    .then((usage) => {
      queue.push({
        event: 'message',
        data: JSON.stringify({
          choices: [{ delta: {}, finish_reason: 'stop' }],
          usage,
        }),
      });
    })
    .catch((error: unknown) => {
      commandError = error;
    })
    .finally(() => {
      commandDone = true;
      wakeWaiter();
    });

  try {
    while (true) {
      if (signal?.aborted) throw new DOMException('Generation stopped', 'AbortError');
      const next = queue.shift();
      if (next) {
        yield next;
        continue;
      }
      if (commandDone) {
        if (commandError) {
          const message = commandError instanceof Error ? commandError.message : String(commandError);
          throw new Error(message);
        }
        break;
      }
      await new Promise<void>((resolve) => { wake = resolve; });
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    if (!commandDone) cancelNative();
    unlisten();
    await command;
  }
}

export async function* streamResearch(
  query: string,
  model?: string,
  signal?: AbortSignal,
  allowCloud = true,
): AsyncGenerator<ResearchEvent> {
  if (!allowCloud) {
    throw new Error('Gizlilik modu etkin: araştırma bağlantısı yerel-only olarak doğrulanamadı; istek engellendi.');
  }
  // /api/research is mounted at the server root — strip any trailing /v1
  // from the base so configurations like "http://host:8000/v1" still resolve.
  const base = getBase().replace(/\/v1\/?$/, '');
  const response = await fetch(`${base}/api/research`, {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ query, ...(model ? { model } : {}) }),
    signal,
  });

  if (!response.ok) {
    throw new Error(`Research request failed: ${response.status}`);
  }

  const reader = response.body!.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';

      for (const line of lines) {
        if (!line.startsWith('data: ')) continue;
        const data = line.slice(6);
        if (data === '[DONE]') return;
        try {
          const parsed = JSON.parse(data) as ResearchEvent;
          yield parsed;
          if (parsed.type === 'done') return;
        } catch {
          // skip malformed chunks
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
}
