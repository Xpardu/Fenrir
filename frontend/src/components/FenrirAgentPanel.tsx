import { useCallback, useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { isTauri } from '../lib/api';

type Mode = 'dry_run' | 'background' | 'drive' | 'guide';
type Snapshot = { mode: Mode; drive_enabled: boolean; running: boolean; paused: boolean; task_goal: string | null; stop_requested: boolean; active_task_id: string | null };
type FreefallStatus = { configured: boolean; connected: boolean; version: string };
const modes: Array<{ id: Mode; label: string; detail: string }> = [
  { id: 'dry_run', label: 'Dry-run', detail: 'Planla ve önizle; Windows girdisi gönderme.' },
  { id: 'background', label: 'Background', detail: 'Yalnızca seçilen uygulama kapsamı; fare odağını çalma.' },
  { id: 'drive', label: 'Drive', detail: 'Gerçek fare/klavye sürüşü. Ayrı izin gerektirir.' },
  { id: 'guide', label: 'Guide', detail: 'Anlat ve yönlendir; tıklama/yazma kesin olarak kapalı.' },
];

export function FenrirAgentPanel() {
  const [state, setState] = useState<Snapshot | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [goal, setGoal] = useState('');
  const [progress, setProgress] = useState<Array<{ kind: string; text: string; iteration: number }>>([]);
  const [freefallStatus, setFreefallStatus] = useState<FreefallStatus | null>(null);
  const [observation, setObservation] = useState('');
  const desktop = isTauri();
  const refresh = useCallback(async () => {
    if (!desktop) return;
    try {
      setState(await invoke<Snapshot>('fenrir_agent_get_state'));
      setFreefallStatus(await invoke<FreefallStatus>('fenrir_freefall_status'));
      setError('');
    }
    catch (e) { setError(String(e)); }
  }, [desktop]);
  useEffect(() => { void refresh(); }, [refresh]);
  useEffect(() => {
    if (!desktop) return;
    let unlisten: (() => void) | undefined;
    void listen<{ kind: string; text: string; iteration: number }>('fenrir:agent-progress', event => {
      const item = event.payload;
      if (item.kind !== 'delta') {
        setProgress(current => [...current, item].slice(-24));
      } else {
        setProgress(current => {
          const copy = [...current];
          const last = copy[copy.length - 1];
          if (last?.kind === 'stream') copy[copy.length - 1] = { ...last, text: last.text + item.text };
          else copy.push({ ...item, kind: 'stream' });
          return copy.slice(-24);
        });
      }
      if (['completed', 'blocked', 'stopped'].includes(item.kind)) void refresh();
    }).then(fn => { unlisten = fn; });
    return () => { unlisten?.(); };
  }, [desktop, refresh]);
  const run = async (fn: () => Promise<Snapshot>) => {
    setBusy(true); setError('');
    try { setState(await fn()); } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  };
  const chooseMode = (mode: Mode) => run(() => invoke<Snapshot>('fenrir_agent_set_mode', { mode }));
  const setDrive = (enabled: boolean) => run(() => invoke<Snapshot>('fenrir_agent_set_drive_enabled', { enabled }));
  const start = () => { setProgress([]); return run(() => invoke<Snapshot>('fenrir_agent_begin_task', { goal: goal.trim() })); };
  const pause = () => run(() => invoke<Snapshot>('fenrir_agent_pause'));
  const resume = () => run(() => invoke<Snapshot>('fenrir_agent_resume'));
  const stop = () => run(() => invoke<Snapshot>('fenrir_agent_stop'));
  const observe = async () => {
    setBusy(true);
    setError('');
    try {
      const envelope = await invoke<unknown>('fenrir_freefall_observe');
      setObservation(JSON.stringify(envelope, null, 2));
      setFreefallStatus(await invoke<FreefallStatus>('fenrir_freefall_status'));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="rounded-xl border p-4 mb-5" style={{ background: 'var(--color-surface)', borderColor: 'var(--color-border)' }}>
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
        <div>
          <div className="text-sm font-semibold" style={{ color: 'var(--color-text)' }}>FENRIR Agent Runtime</div>
          <p className="text-xs mt-1" style={{ color: 'var(--color-text-secondary)' }}>Freefall esintili masaüstü ajan modları · güvenlik denetimi etkin</p>
        </div>
        <span className="text-[10px] uppercase tracking-wider px-2 py-1 rounded" style={{ color: state?.running ? 'var(--color-warning)' : 'var(--color-success)', background: 'var(--color-bg-tertiary)' }}>
          {state?.running ? (state.paused ? 'Paused' : 'Running') : 'Idle'}
        </span>
      </div>
      {!desktop && <p className="text-xs" style={{ color: 'var(--color-text-secondary)' }}>Bu kontrol paneli masaüstü Tauri uygulamasında kullanılabilir.</p>}
      {desktop && state && <>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          {modes.map(mode => {
            const selected = state.mode === mode.id;
            const disabled = busy || state.running || (mode.id === 'drive' && !state.drive_enabled);
            return <button key={mode.id} disabled={disabled} onClick={() => void chooseMode(mode.id)} className="text-left rounded-lg border p-3 disabled:opacity-50"
              style={{ borderColor: selected ? 'var(--color-accent)' : 'var(--color-border)', background: selected ? 'var(--color-accent-subtle)' : 'var(--color-bg-secondary)' }}>
              <span className="text-xs font-semibold block" style={{ color: 'var(--color-text)' }}>{mode.label}{selected ? ' · ACTIVE' : ''}</span>
              <span className="text-[11px] mt-1 block" style={{ color: 'var(--color-text-secondary)' }}>{mode.detail}</span>
            </button>;
          })}
        </div>
        <div className="mt-4 rounded-lg p-3" style={{ background: 'var(--color-bg-secondary)' }}>
          <div className="text-xs font-semibold mb-2" style={{ color: 'var(--color-text)' }}>Sürekli görev oturumu</div>
          <p className="text-[11px] mb-2" style={{ color: 'var(--color-text-secondary)' }}>Yerel Ollama modeliyle sürekli çalışma döngüsü. FENRIR her turda ilerleme üretir; sen duraklatana, durdurana veya model görevin tamamladığını/bir engel olduğunu bildirene kadar sürer. Aktif görevde Freefall v0.3.0 MCP ile salt-okunur ekran gözlemi kullanılabilir; fare/klavye işlemleri ayrı onay ve pencere bağlamı bekler.</p>
          <input value={goal} onChange={e => setGoal(e.target.value)} disabled={busy || state.running} maxLength={4000} placeholder="Örn. Projeyi incele ve test sonuçlarını takip et" className="w-full rounded-md px-3 py-2 text-xs outline-none border" style={{ background: 'var(--color-bg)', borderColor: 'var(--color-border)', color: 'var(--color-text)' }} />
          <div className="flex flex-wrap gap-2 mt-2">
            {!state.running ? <button disabled={busy || !goal.trim()} onClick={() => void start()} className="rounded-md px-3 py-2 text-xs font-semibold disabled:opacity-40" style={{ background: 'var(--color-accent)', color: '#fff' }}>Görevi başlat</button> : <>
              {state.paused ? <button disabled={busy} onClick={() => void resume()} className="rounded-md px-3 py-2 text-xs font-semibold" style={{ background: 'var(--color-accent)', color: '#fff' }}>Devam et</button> : <button disabled={busy} onClick={() => void pause()} className="rounded-md px-3 py-2 text-xs font-semibold" style={{ background: 'var(--color-bg-tertiary)', color: 'var(--color-text)' }}>Duraklat</button>}
              <button disabled={busy} onClick={() => void stop()} className="rounded-md px-3 py-2 text-xs font-semibold" style={{ background: 'var(--color-error)', color: '#fff' }}>Görevi durdur</button>
            </>}
          </div>
          {state.running && <p className="text-[11px] mt-2" style={{ color: 'var(--color-text-secondary)' }}>Aktif hedef: {state.task_goal || state.active_task_id}</p>}
          {state.running && (
            <div className="mt-3 rounded-md border p-3" style={{ borderColor: 'var(--color-border)' }}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold" style={{ color: 'var(--color-text)' }}>Freefall ekran gözlemi</div>
                  <div className="text-[10px]" style={{ color: 'var(--color-text-secondary)' }}>
                    {freefallStatus?.configured
                      ? `v${freefallStatus.version} yapılandırıldı${freefallStatus.connected ? ' · bağlı' : ''}`
                      : 'FENRIR içine gömülü freefall-v0.3.0 kopyası bulunamadı'}
                  </div>
                </div>
                <button
                  disabled={busy || state.paused}
                  onClick={() => void observe}
                  className="rounded-md px-3 py-2 text-xs font-semibold disabled:opacity-40"
                  style={{ background: 'var(--color-bg-tertiary)', color: 'var(--color-text)' }}
                >
                  Ekranı gözle
                </button>
              </div>
              {observation && (
                <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-words text-[10px]" style={{ color: 'var(--color-text-secondary)' }}>
                  {observation}
                </pre>
              )}
            </div>
          )}
          {progress.length > 0 && <div className="mt-3 max-h-52 overflow-y-auto rounded-md border p-2 space-y-2" style={{ borderColor: 'var(--color-border)' }}>
            {progress.map((item, index) => <div key={`${item.iteration}-${index}`} className="text-[11px] whitespace-pre-wrap break-words" style={{ color: item.kind === 'blocked' ? 'var(--color-warning)' : 'var(--color-text-secondary)' }}>
              <span className="font-semibold" style={{ color: 'var(--color-text)' }}>{item.kind === 'stream' ? `FENRIR · tur ${item.iteration}` : item.kind.toUpperCase()}</span>
              <div>{item.text}</div>
            </div>)}
          </div>}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 mt-3 pt-3 border-t" style={{ borderColor: 'var(--color-border)' }}>
          <label className="flex items-center gap-2 text-xs" style={{ color: 'var(--color-text)' }}>
            <input type="checkbox" checked={state.drive_enabled} disabled={busy || state.running} onChange={e => void setDrive(e.target.checked)} />
            Drive moduna açıkça izin ver (adaptör hazır olduğunda)
          </label>
          <button disabled={busy} onClick={() => void stop()} className="rounded-md px-3 py-2 text-xs font-semibold" style={{ background: 'var(--color-error)', color: '#fff' }}>
            Acil durdur
          </button>
        </div>
      </>}
      {error && <p className="text-xs mt-3" style={{ color: 'var(--color-error)' }}>{error}</p>}
      <p className="text-[10px] mt-3" style={{ color: 'var(--color-text-tertiary)' }}>Çalışan bağlantı: yerel Ollama · çok turlu görev döngüsü · canlı ilerleme · duraklat/devam/durdur · Freefall v0.3.0 okuma köprüsü. Yazma, fare, görev çalıştırma ve mod değiştirme araçları ayrı onay ve pencere bağlı yürütme gereklerini korur.</p>
    </section>
  );
}
