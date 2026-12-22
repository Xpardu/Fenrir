import { useCallback, useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { isTauri } from '../lib/api';

type Mode = 'dry_run' | 'background' | 'drive' | 'guide';
type Snapshot = { mode: Mode; drive_enabled: boolean; running: boolean; paused: boolean; task_goal: string | null; stop_requested: boolean; active_task_id: string | null };
type FreefallStatus = { configured: boolean; connected: boolean; version: string };
type WindowIdentity = { hwnd: number | null; pid: number | null; app_id: string | null; title: string | null; [key: string]: unknown };
type WindowChoice = { identity: WindowIdentity; title: string };
type ScreenApproval = { approval_id: string; target_label: string; summary: string; requires_master: boolean };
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
  const [windowChoices, setWindowChoices] = useState<WindowChoice[]>([]);
  const [selectedWindow, setSelectedWindow] = useState<WindowIdentity | null>(null);
  const [screenApproval, setScreenApproval] = useState<ScreenApproval | null>(null);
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
      if (['completed', 'blocked', 'stopped'].includes(item.kind)) {
        setScreenApproval(null);
        void refresh();
      }
    }).then(fn => { unlisten = fn; });
    return () => { unlisten?.(); };
  }, [desktop, refresh]);
  useEffect(() => {
    if (!desktop) return;
    let unlisten: (() => void) | undefined;
    void listen<ScreenApproval>('fenrir:screen-approval-required', event => {
      setScreenApproval(event.payload);
    }).then(fn => { unlisten = fn; });
    return () => { unlisten?.(); };
  }, [desktop]);
  useEffect(() => {
    if (!screenApproval) return;
    const approvalId = screenApproval.approval_id;
    const timeout = window.setTimeout(() => {
      setScreenApproval(current => current?.approval_id === approvalId ? null : current);
    }, 95_000);
    return () => window.clearTimeout(timeout);
  }, [screenApproval]);
  const run = async (fn: () => Promise<Snapshot>) => {
    setBusy(true); setError('');
    try { setState(await fn()); } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  };
  const chooseMode = (mode: Mode) => run(() => invoke<Snapshot>('fenrir_agent_set_mode', { mode }));
  const setDrive = (enabled: boolean) => run(() => invoke<Snapshot>('fenrir_agent_set_drive_enabled', { enabled }));
  const start = () => { setProgress([]); return run(() => invoke<Snapshot>('fenrir_agent_begin_task', { goal: goal.trim() })); };
  const pause = () => { setScreenApproval(null); return run(() => invoke<Snapshot>('fenrir_agent_pause')); };
  const resume = () => run(() => invoke<Snapshot>('fenrir_agent_resume'));
  const stop = () => { setScreenApproval(null); return run(() => invoke<Snapshot>('fenrir_agent_stop')); };
  const refreshWindows = async () => {
    setError('');
    try { setWindowChoices(await invoke<WindowChoice[]>('fenrir_agent_list_windows')); }
    catch (e) { setError(String(e)); }
  };
  const chooseWindow = async (hwnd: string) => {
    const choice = windowChoices.find(item => String(item.identity.hwnd) === hwnd);
    if (!choice) { setSelectedWindow(null); return; }
    setBusy(true);
    setError('');
    try {
      setSelectedWindow(await invoke<WindowIdentity>('fenrir_agent_select_window', { identity: choice.identity }));
    } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  };
  const resolveScreenApproval = async (approved: boolean) => {
    if (!screenApproval) return;
    setBusy(true);
    setError('');
    try {
      await invoke('fenrir_agent_resolve_screen_approval', {
        approvalId: screenApproval.approval_id,
        approved,
      });
      setScreenApproval(null);
    } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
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
          <p className="text-[11px] mb-2" style={{ color: 'var(--color-text-secondary)' }}>Seçili Ollama veya OpenAI-uyumlu API modeliyle çalışan ajan: hesap makinesi, proje içi dosya okuma/yazma, Git inceleme ve Freefall ekran/görev durumu araçları. API kullanımı seçili sağlayıcıya istem ve araç sonuçlarını gönderir; Gizlilik modu bulut sağlayıcılarını engeller. Dosya okuma/Git proje klasörüyle sınırlıdır; dosya yazma her işlemde MASTER onayı ister. Ekran okuması ve gerçek tıklama/yazma/tuş girdisi mevcut onay kapılarından geçer. Genel shell ve HTTP araçları güvenlik nedeniyle ajan modeline açılmaz. Ekran araçlarını kullanmayacaksan pencere seçmen gerekmez.</p>
          <div className="flex flex-wrap items-center gap-2 mb-2">
            <button disabled={busy || state.running} onClick={() => void refreshWindows()} className="rounded-md px-3 py-2 text-xs font-semibold disabled:opacity-40" style={{ background: 'var(--color-bg-tertiary)', color: 'var(--color-text)' }}>Pencereleri listele</button>
            <select
              value={selectedWindow?.hwnd == null ? '' : String(selectedWindow.hwnd)}
              disabled={busy || state.running}
              onChange={event => void chooseWindow(event.target.value)}
              className="min-w-[220px] flex-1 rounded-md px-3 py-2 text-xs border"
              style={{ background: 'var(--color-bg)', borderColor: 'var(--color-border)', color: 'var(--color-text)' }}
            >
              <option value="">Ekran kontrolü için hedef pencere seç</option>
              {windowChoices.map(choice => <option key={String(choice.identity.hwnd)} value={String(choice.identity.hwnd)}>{choice.title} · {choice.identity.app_id}</option>)}
            </select>
          </div>
          {selectedWindow && <p className="text-[10px] mb-2" style={{ color: 'var(--color-text-secondary)' }}>Sabit hedef: {selectedWindow.title || selectedWindow.app_id} · PID {selectedWindow.pid}</p>}
          <input value={goal} onChange={e => setGoal(e.target.value)} disabled={busy || state.running} maxLength={4000} placeholder="Örn. Projeyi incele ve test sonuçlarını takip et" className="w-full rounded-md px-3 py-2 text-xs outline-none border" style={{ background: 'var(--color-bg)', borderColor: 'var(--color-border)', color: 'var(--color-text)' }} />
          <div className="flex flex-wrap gap-2 mt-2">
            {!state.running ? <button disabled={busy || !goal.trim()} onClick={() => void start()} className="rounded-md px-3 py-2 text-xs font-semibold disabled:opacity-40" style={{ background: 'var(--color-accent)', color: '#fff' }}>Görevi başlat</button> : <>
              {state.paused ? <button disabled={busy} onClick={() => void resume()} className="rounded-md px-3 py-2 text-xs font-semibold" style={{ background: 'var(--color-accent)', color: '#fff' }}>Devam et</button> : <button disabled={busy} onClick={() => void pause()} className="rounded-md px-3 py-2 text-xs font-semibold" style={{ background: 'var(--color-bg-tertiary)', color: 'var(--color-text)' }}>Duraklat</button>}
              <button disabled={busy} onClick={() => void stop()} className="rounded-md px-3 py-2 text-xs font-semibold" style={{ background: 'var(--color-error)', color: '#fff' }}>Görevi durdur</button>
            </>}
            {screenApproval && (
              <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 p-4" role="alertdialog" aria-modal="true" aria-labelledby="fenrir-screen-approval-title">
                <div className="w-full max-w-lg rounded-xl border p-4 shadow-xl" style={{ background: 'var(--color-surface)', borderColor: 'var(--color-warning)' }}>
                  <h2 id="fenrir-screen-approval-title" className="text-sm font-bold" style={{ color: 'var(--color-text)' }}>FENRIR onay bekliyor</h2>
                  <p className="text-xs mt-2" style={{ color: 'var(--color-text-secondary)' }}>İşlem hedefi: {screenApproval.target_label}</p>
                  <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-md p-3 text-xs" style={{ background: 'var(--color-bg-secondary)', color: 'var(--color-text)' }}>{screenApproval.summary}</pre>
                  <p className="text-[10px] mt-2" style={{ color: 'var(--color-warning)' }}>
                    {screenApproval.requires_master
                      ? 'Dosya yazma veya gerçek fare/klavye girdisi: yalnızca MASTER onaylayabilir. Onay yalnızca aşağıda gösterilen bu tek işlem için geçerlidir.'
                      : 'Ekran içeriği seçili çıkarım sağlayıcısına gönderilecek; Freefall sonucu güvenilmeyen veri olarak işlenir.'}
                  </p>
                  <div className="flex justify-end gap-2 mt-4">
                    <button disabled={busy} onClick={() => void resolveScreenApproval(false)} className="rounded-md px-3 py-2 text-xs font-semibold disabled:opacity-40" style={{ background: 'var(--color-bg-tertiary)', color: 'var(--color-text)' }}>Reddet</button>
                    <button disabled={busy} onClick={() => void resolveScreenApproval(true)} className="rounded-md px-3 py-2 text-xs font-semibold disabled:opacity-40" style={{ background: 'var(--color-warning)', color: '#111' }}>Onayla</button>
                  </div>
                </div>
              </div>
            )}
          </div>
          {state.running && <p className="text-[11px] mt-2" style={{ color: 'var(--color-text-secondary)' }}>Aktif hedef: {state.task_goal || state.active_task_id}</p>}
          {state.running && (
            <div className="mt-3 rounded-md border p-3" style={{ borderColor: 'var(--color-border)' }}>
              <div className="text-xs font-semibold" style={{ color: 'var(--color-text)' }}>Freefall ekran gözlemi</div>
              <div className="text-[10px]" style={{ color: 'var(--color-text-secondary)' }}>
                {freefallStatus?.configured
                  ? `v${freefallStatus.version} yapılandırıldı${freefallStatus.connected ? ' · bağlı' : ''}`
                  : 'FENRIR içine gömülü freefall-v0.3.0 kopyası bulunamadı'}
              </div>
              <p className="text-[10px] mt-1" style={{ color: 'var(--color-text-secondary)' }}>Görev sırasında ekran görüntüleri yalnızca ajan aracı üzerinden ve her seferinde açık onayla alınır.</p>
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
            Drive moduna açıkça izin ver
          </label>
          <button disabled={busy} onClick={() => void stop()} className="rounded-md px-3 py-2 text-xs font-semibold" style={{ background: 'var(--color-error)', color: '#fff' }}>
            Acil durdur
          </button>
        </div>
      </>}
      {error && <p className="text-xs mt-3" style={{ color: 'var(--color-error)' }}>{error}</p>}
      <p className="text-[10px] mt-3" style={{ color: 'var(--color-text-tertiary)' }}>Çalışan bağlantı: Ollama / OpenAI-uyumlu API tool calling · Freefall ekran gözlemi · Windows pencere kimliği · imzalı, tek kullanımlık onay · tek işlem/tek onay · duraklat/devam/durdur ve acil durdur. Açık araç kapsamı tıklama, yazma ve izinli tuş işlemleriyle sınırlıdır.</p>
    </section>
  );
}
