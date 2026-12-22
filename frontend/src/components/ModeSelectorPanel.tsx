import { useState } from 'react';
import { ChevronDown, ShieldAlert, Lock, Cpu, Eye } from 'lucide-react';
import { toast } from 'sonner';
import {
  PERSONA_MODES,
  WORK_MODES,
  findUnifiedMode,
  UNIFIED_MODES,
  type PersonaModeId,
  type WorkModeId,
  setModeSelectionApi,
} from '../lib/modes';
import { useAppStore } from '../lib/store';
import { isTauri } from '../lib/api';

export function ModeSelectorPanel() {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const personaMode = useAppStore((s) => s.personaMode);
  const workMode = useAppStore((s) => s.workMode);
  const modeProfile = useAppStore((s) => s.modeProfile);
  const applyModeSnapshot = useAppStore((s) => s.applyModeSnapshot);
  const setLocalModes = useAppStore((s) => s.setLocalModes);

  const activePersona = PERSONA_MODES.find((p) => p.id === personaMode) ?? PERSONA_MODES[0];
  const activeWork = WORK_MODES.find((w) => w.id === workMode) ?? WORK_MODES[0];
  const activeMode = findUnifiedMode(personaMode, workMode);

  const handleSelectMode = async (persona: PersonaModeId, work: WorkModeId) => {
    if (busy || (persona === personaMode && work === workMode)) return;
    if (!isTauri()) {
      setLocalModes(persona, work);
      return;
    }
    setBusy(true);
    try {
      const snapshot = await setModeSelectionApi(persona, work);
      applyModeSnapshot(snapshot);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative px-3 py-2 border-b" style={{ borderColor: 'var(--color-border)' }}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-xs cursor-pointer transition-colors"
        style={{
          background: 'var(--color-bg-tertiary)',
          color: 'var(--color-text)',
          border: `1px solid ${(activeMode?.accent ?? activePersona.accent)}55`,
        }}
        title="FENRIR modunu seç"
      >
        <span className="flex items-center gap-2 min-w-0">
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{ background: activeMode?.accent ?? activePersona.accent }}
          />
          <span className="font-semibold truncate">
            {activeMode?.label ?? `${activePersona.label} · ${activeWork.label}`}
          </span>
        </span>
        <ChevronDown
          className={`w-3.5 h-3.5 shrink-0 transition-transform ${open ? 'rotate-180' : ''}`}
          style={{ color: 'var(--color-text-secondary)' }}
        />
      </button>

      {/* Active posture pills */}
      <div className="flex flex-wrap gap-1 mt-1.5">
        {!modeProfile.allow_cloud && (
          <span
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium"
            style={{ background: 'rgba(16,185,129,0.14)', color: '#34d399' }}
          >
            <Lock className="w-2.5 h-2.5" /> Bulut Kapalı
          </span>
        )}
        {modeProfile.strict_quarantine && (
          <span
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium"
            style={{ background: 'rgba(217,4,41,0.16)', color: '#ff4d5e' }}
          >
            <ShieldAlert className="w-2.5 h-2.5" /> Sıkı Karantina
          </span>
        )}
        {modeProfile.requires_screen_control_gates && (
          <span
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium"
            style={{ background: 'rgba(59,130,246,0.16)', color: '#60a5fa' }}
          >
            <Eye className="w-2.5 h-2.5" /> Ekran Kapısı
          </span>
        )}
        {modeProfile.reduce_unnecessary_tools && (
          <span
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium"
            style={{ background: 'rgba(245,158,11,0.15)', color: '#fbbf24' }}
          >
            <Cpu className="w-2.5 h-2.5" /> ≤{modeProfile.recommended_max_tokens} tok
          </span>
        )}
      </div>

      {open && (
        <div
          className="mt-2 p-2.5 rounded-xl space-y-3 max-h-[65vh] overflow-y-auto shadow-xl"
          style={{
            background: 'var(--color-bg-secondary)',
            border: '1px solid var(--color-border)',
          }}
        >
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wider mb-1.5" style={{ color: 'var(--color-text-secondary)' }}>
              Modlar (15)
            </div>
            <p className="text-[10px] mb-1.5" style={{ color: 'var(--color-text-secondary)' }}>
              Her seçim karakteri ve çalışma biçimini birlikte ayarlar.
            </p>
            <div className="space-y-1">
              {UNIFIED_MODES.map((mode) => {
                const selected = mode.persona === personaMode && mode.work === workMode;
                const personaLabel = PERSONA_MODES.find(({ id }) => id === mode.persona)?.label ?? mode.persona;
                const workLabel = WORK_MODES.find(({ id }) => id === mode.work)?.label ?? mode.work;
                return (
                  <button
                    key={mode.id}
                    type="button"
                    disabled={busy}
                    onClick={() => void handleSelectMode(mode.persona, mode.work)}
                    className="w-full text-left px-2 py-1.5 rounded-lg text-xs cursor-pointer transition-colors"
                    style={{
                      background: selected ? `${mode.accent}22` : 'transparent',
                      border: selected ? `1px solid ${mode.accent}` : '1px solid transparent',
                      color: 'var(--color-text)',
                    }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold flex items-center gap-1.5">
                        <span className="w-2 h-2 rounded-full" style={{ background: mode.accent }} />
                        {mode.label}
                      </span>
                      <span className="flex items-center gap-2">
                        <span className="text-[10px]" style={{ color: 'var(--color-text-secondary)' }}>
                          {mode.category}
                        </span>
                        {selected && (
                          <span className="text-[10px] font-medium" style={{ color: mode.accent }}>
                            Aktif
                          </span>
                        )}
                      </span>
                    </div>
                    <p className="text-[10px] mt-0.5" style={{ color: 'var(--color-text-secondary)' }}>
                      Karakter: {personaLabel} · Çalışma: {workLabel}
                    </p>
                    <p className="text-[11px] mt-0.5 leading-snug" style={{ color: 'var(--color-text-secondary)' }}>
                      {mode.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
