import { useEffect, useState, useCallback, useRef } from 'react';
import { Routes, Route } from 'react-router';
import { Layout } from './components/Layout';
import { ChatPage } from './pages/ChatPage';
import { DashboardPage } from './pages/DashboardPage';
import { SettingsPage } from './pages/SettingsPage';
import { GetStartedPage } from './pages/GetStartedPage';
import { AgentsPage } from './pages/AgentsPage';
import { DataSourcesPage } from './pages/DataSourcesPage';
import { LogsPage } from './pages/LogsPage';
import { UltronPage } from './pages/UltronPage';
import { CommandPalette } from './components/CommandPalette';
import { SetupScreen } from './components/SetupScreen';
import { Toaster, toast } from 'sonner';
import { useAppStore } from './lib/store';
import {
  fetchModels,
  fetchServerInfo,
  fetchSavings,
  submitSavings,
  getMasterAuthStatus,
  isFenrirNativeReady,
  isTauri,
  type MasterAuthStatus,
} from './lib/api';
import { fetchModesSnapshot } from './lib/modes';
import { OptInModal } from './components/OptInModal';
import { UpdateChecker } from './components/Desktop/UpdateChecker';
import { track, hashId } from './lib/analytics';
import { offerAnalyticsChoice } from './lib/analytics-invitation';
import { MasterAuthGate } from './components/MasterAuthGate';
import { hasMasterStartupAccess } from './lib/master-auth';

export default function App() {
  const isDesktop = isTauri();
  const [masterAuthStatus, setMasterAuthStatus] = useState<MasterAuthStatus | null>(null);
  const [masterAuthChecked, setMasterAuthChecked] = useState(!isDesktop);
  const [masterAuthError, setMasterAuthError] = useState('');
  const masterAuthorized = hasMasterStartupAccess(isDesktop, masterAuthStatus);
  const [setupDone, setSetupDone] = useState(!isTauri());
  const handleSetupReady = useCallback(() => {
    setSetupDone(true);
    // Only fire once per install — guard against setup screen re-appearing
    // on reinstalls or dev reloads.
    if (!localStorage.getItem('oj-setup-completed')) {
      localStorage.setItem('oj-setup-completed', '1');
      track('setup_completed', { preset: 'default' });
    }
  }, []);
  const prevModelRef = useRef<string>('');
  const setModels = useAppStore((s) => s.setModels);
  const setModelsLoading = useAppStore((s) => s.setModelsLoading);
  const selectedModel = useAppStore((s) => s.selectedModel);
  const setServerInfo = useAppStore((s) => s.setServerInfo);
  const setSavings = useAppStore((s) => s.setSavings);
  const settings = useAppStore((s) => s.settings);
  const modeProfile = useAppStore((s) => s.modeProfile);
  const applyModeSnapshot = useAppStore((s) => s.applyModeSnapshot);
  const setSecurityAlertBanner = useAppStore((s) => s.setSecurityAlertBanner);
  const commandPaletteOpen = useAppStore((s) => s.commandPaletteOpen);
  const setCommandPaletteOpen = useAppStore((s) => s.setCommandPaletteOpen);
  const optInEnabled = useAppStore((s) => s.optInEnabled);
  const optInDisplayName = useAppStore((s) => s.optInDisplayName);
  const optInEmail = useAppStore((s) => s.optInEmail);
  const optInAnonId = useAppStore((s) => s.optInAnonId);
  const optInModalSeen = useAppStore((s) => s.optInModalSeen);
  const optInModalOpen = useAppStore((s) => s.optInModalOpen);
  const setOptInModalOpen = useAppStore((s) => s.setOptInModalOpen);
  const markOptInModalSeen = useAppStore((s) => s.markOptInModalSeen);
  const savings = useAppStore((s) => s.savings);

  const checkMasterAuth = useCallback(async () => {
    if (!isTauri()) {
      setMasterAuthChecked(true);
      return;
    }
    setMasterAuthChecked(false);
    setMasterAuthError('');
    try {
      setMasterAuthStatus(await getMasterAuthStatus());
    } catch (error) {
      setMasterAuthStatus(null);
      setMasterAuthError(
        error instanceof Error ? error.message : 'Yerel Master doğrulaması okunamadı.',
      );
    } finally {
      setMasterAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    if (isTauri()) void checkMasterAuth();
  }, [checkMasterAuth]);

  // Existing Ollama installs can route normal chat directly through the
  // Rust-native FENRIR runtime. The legacy API remains available for features
  // that have not yet been migrated; custom endpoints keep their existing path.
  useEffect(() => {
    if (!isTauri() || !masterAuthorized || setupDone) return;
    let cancelled = false;
    void (async () => {
      if (!(await isFenrirNativeReady())) return;
      const models = await fetchModels().catch(() => []);
      if (cancelled || models.length === 0) return;
      setModels(models);
      setModelsLoading(false);
      const current = useAppStore.getState().selectedModel;
      if (!current || !models.some((model) => model.id === current)) {
        useAppStore.getState().setSelectedModel(models[0].id);
      }
      setSetupDone(true);
    })();
    return () => { cancelled = true; };
  }, [masterAuthorized, setupDone, setModels, setModelsLoading]);

  // Apply theme class & active persona accent to <html>
  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove('dark', 'light', 'dark-fenrir');
    if (modeProfile.theme_hint === 'dark-fenrir') {
      root.classList.add('dark', 'dark-fenrir');
    } else if (modeProfile.theme_hint === 'dark') {
      root.classList.add('dark');
    } else if (settings.theme === 'dark') {
      root.classList.add('dark');
    } else if (settings.theme === 'light') {
      root.classList.add('light');
    }
    root.dataset.persona = modeProfile.persona;
    root.dataset.workMode = modeProfile.work;
    if (modeProfile.persona !== 'normal') {
      root.style.setProperty('--color-accent', modeProfile.accent_hint);
    } else {
      root.style.removeProperty('--color-accent');
    }
  }, [settings.theme, modeProfile]);

  // Sync dual-layer FENRIR modes from Tauri backend
  useEffect(() => {
    if (!setupDone || !isTauri() || !masterAuthorized) return;
    void fetchModesSnapshot()
      .then((snap) => {
        if (snap) applyModeSnapshot(snap);
      })
      .catch(() => {});
  }, [setupDone, applyModeSnapshot, masterAuthorized]);

  // Sync overlay conversations into the main app
  const importOverlay = useAppStore((s) => s.importOverlayConversation);
  useEffect(() => {
    if (!isTauri() || !masterAuthorized) return;
    importOverlay();
    const interval = setInterval(importOverlay, 5000);
    return () => clearInterval(interval);
  }, [importOverlay, masterAuthorized]);

  // Wait for desktop setup so a startup request cannot clear the models
  // SetupScreen loaded before handing off to chat.
  useEffect(() => {
    if (!setupDone || !masterAuthorized) return;
    let cancelled = false;
    setModelsLoading(true);
    fetchModels()
      .then((m) => {
        if (!cancelled) setModels(m);
      })
      // Preserve models already loaded by setup if this refresh fails.
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setModelsLoading(false);
      });
    return () => { cancelled = true; };
  }, [setupDone, setModels, setModelsLoading, masterAuthorized]);

  // Fetch server info
  useEffect(() => {
    if (!setupDone || !masterAuthorized) return;
    fetchServerInfo().then(setServerInfo).catch(() => {});
  }, [setupDone, setServerInfo, masterAuthorized]);

  // Poll savings and optionally share to Supabase
  useEffect(() => {
    if (!setupDone || !masterAuthorized) return;
    const refresh = () =>
      fetchSavings()
        .then((data) => {
          setSavings(data);
          if (optInEnabled && optInDisplayName && data) {
            const claudeEntry = data.per_provider.find(
              (p) => p.provider === 'claude-fable-5',
            );
            const dollarSavings = claudeEntry ? claudeEntry.total_cost : 0;
            const energySaved = data.per_provider.reduce(
              (sum, p) => sum + (p.energy_wh || 0),
              0,
            );
            const flopsSaved = data.per_provider.reduce(
              (sum, p) => sum + (p.flops || 0),
              0,
            );
            submitSavings({
              anon_id: optInAnonId,
              display_name: optInDisplayName,
              email: optInEmail,
              total_calls: data.total_calls,
              total_tokens: data.total_tokens,
              dollar_savings: dollarSavings,
              energy_wh_saved: energySaved,
              flops_saved: flopsSaved,
              token_counting_version: data.token_counting_version ?? 1,
            });
          }
        })
        .catch(() => {});
    refresh();
    const interval = setInterval(refresh, 30000);
    return () => clearInterval(interval);
  }, [setupDone, masterAuthorized, optInEnabled, optInDisplayName, optInEmail, optInAnonId]); // eslint-disable-line react-hooks/exhaustive-deps

  // Wait for desktop setup before fetching identity or marking the dialog seen.
  useEffect(() => offerAnalyticsChoice({
    ready: setupDone && masterAuthorized,
    sharingModalSeen: optInModalSeen,
    open: () => setOptInModalOpen(true),
    markSharingModalSeen: markOptInModalSeen,
  }), [setupDone, masterAuthorized, optInModalSeen, setOptInModalOpen, markOptInModalSeen]);

  // Fire model_changed when the user switches models. First mount is
  // not a "change" — only emit when both prev and current are real and
  // differ.
  useEffect(() => {
    const prev = prevModelRef.current;
    const curr = selectedModel || '';
    prevModelRef.current = curr;
    if (!prev || !curr || prev === curr) return;
    void (async () => {
      const [fromHash, toHash] = await Promise.all([
        hashId(prev),
        hashId(curr),
      ]);
      track('model_changed', {
        from_model_hash: fromHash,
        to_model_hash: toHash,
      });
    })();
  }, [selectedModel]);

  // app_opened — one-shot per app launch, fires after analytics has had
  // a chance to initialize. platform + version are super-properties
  // registered in analytics.ts initAnalytics, so no per-call props needed.
  useEffect(() => {
    if (!masterAuthorized) return;
    const t = setTimeout(() => {
      track('app_opened', {});
    }, 500);
    return () => clearTimeout(t);
  }, [masterAuthorized]);

  const toggleSystemPanel = useAppStore((s) => s.toggleSystemPanel);

  // Global keyboard shortcuts
  useEffect(() => {
    if (!masterAuthorized) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setCommandPaletteOpen(!commandPaletteOpen);
      }
      if ((e.metaKey || e.ctrlKey) && e.key === 'i') {
        e.preventDefault();
        toggleSystemPanel();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [commandPaletteOpen, masterAuthorized, setCommandPaletteOpen, toggleSystemPanel]);


  // Listen for active warning / quarantine security alerts from Tauri backend
  useEffect(() => {
    if (!isTauri()) return;
    let unlisten: (() => void) | undefined;
    void (async () => {
      try {
        const { listen } = await import('@tauri-apps/api/event');
        unlisten = await listen<{
          severity: 'warning' | 'critical';
          quarantine: boolean;
          reason: string;
          signals: string[];
          requires_master_unlock: boolean;
        }>('fenrir:security-alert', (event) => {
          const payload = event.payload;
          setSecurityAlertBanner({
            severity: payload.severity,
            quarantine: payload.quarantine,
            reason: payload.reason,
            signals: payload.signals,
            requiresMasterUnlock: payload.requires_master_unlock,
          });
          if (payload.quarantine || payload.severity === 'critical') {
            toast.error(`Security Quarantine: ${payload.reason}`, {
              description: payload.requires_master_unlock
                ? 'Autonomous actions halted. Verified MASTER unlock required.'
                : undefined,
              duration: 10000,
            });
          } else {
            toast.warning(`Security Notice: ${payload.reason}`, {
              duration: 6000,
            });
          }
        });
      } catch {
        // Ignore when event listener is unavailable in tests
      }
    })();
    return () => {
      unlisten?.();
    };
  }, []);

  if (isDesktop && !masterAuthChecked) {
    return (
      <div className="fixed inset-0 flex items-center justify-center" style={{ background: 'var(--color-bg)' }}>
        <p style={{ color: 'var(--color-text-secondary)' }}>Yerel Master oturumu doğrulanıyor…</p>
      </div>
    );
  }

  if (isDesktop && !masterAuthStatus) {
    return (
      <div className="fixed inset-0 flex items-center justify-center" style={{ background: 'var(--color-bg)' }}>
        <div className="w-full max-w-md px-6 text-center">
          <h1 className="text-xl font-semibold mb-3" style={{ color: 'var(--color-text)' }}>
            FENRIR kilidi açılamadı
          </h1>
          <p role="alert" className="text-sm mb-5" style={{ color: 'var(--color-text-secondary)' }}>
            {masterAuthError || 'Master oturum durumu doğrulanamadı. Güvenlik için uygulama kilitli kaldı.'}
          </p>
          <button
            type="button"
            onClick={() => void checkMasterAuth()}
            className="px-4 py-2 rounded-lg"
            style={{ background: 'var(--color-accent)', color: 'white' }}
          >
            Tekrar dene
          </button>
        </div>
      </div>
    );
  }

  if (!masterAuthorized && masterAuthStatus) {
    return (
      <MasterAuthGate
        status={masterAuthStatus}
        onAuthenticated={setMasterAuthStatus}
      />
    );
  }

  if (!setupDone) {
    return <SetupScreen onReady={handleSetupReady} />;
  }

  return (
    <>
      <UpdateChecker />
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<ChatPage />} />
          <Route path="dashboard" element={<DashboardPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="get-started" element={<GetStartedPage />} />
          <Route path="data-sources" element={<DataSourcesPage />} />
          <Route path="agents" element={<AgentsPage />} />
          <Route path="logs" element={<LogsPage />} />
        </Route>
        {/* Full-screen, outside the sidebar layout. */}
        <Route path="ultron" element={<UltronPage />} />
      </Routes>
      <Toaster position="bottom-right" />
      {commandPaletteOpen && <CommandPalette />}
      {optInModalOpen && (
        <OptInModal onClose={() => setOptInModalOpen(false)} />
      )}
    </>
  );
}
