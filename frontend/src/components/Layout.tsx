import { useEffect, useState } from 'react';
import { Outlet, useNavigate } from 'react-router';
import { ApprovalBell } from './ApprovalBell';
import { Sidebar } from './Sidebar/Sidebar';
import { SystemPulse } from './SystemPulse';
import { useAppStore } from '../lib/store';
import { checkHealth } from '../lib/api';

export function Layout() {
  const sidebarOpen = useAppStore((s) => s.sidebarOpen);
  const securityAlertBanner = useAppStore((s) => s.securityAlertBanner);
  const setSecurityAlertBanner = useAppStore((s) => s.setSecurityAlertBanner);
  const modeProfile = useAppStore((s) => s.modeProfile);
  const [apiReachable, setApiReachable] = useState<boolean | null>(null);

  useEffect(() => {
    const check = () => checkHealth().then(setApiReachable);
    check();
    const interval = setInterval(check, 30000);
    const onFocus = () => check();
    window.addEventListener('focus', onFocus);
    return () => {
      clearInterval(interval);
      window.removeEventListener('focus', onFocus);
    };
  }, []);

  const navigate = useNavigate();

  return (
    <div className="flex flex-col h-full w-full overflow-hidden relative" style={{ paddingTop: '3px' }}>
      <div className="hud-backdrop" aria-hidden="true" />
      <SystemPulse apiReachable={apiReachable} />
      <ApprovalBell />

      {/* High-priority security / foreign AI alert banner */}
      {securityAlertBanner && (
        <div
          className="flex items-center gap-3 px-4 py-2 text-xs font-medium shrink-0"
          style={{
            background:
              securityAlertBanner.quarantine || securityAlertBanner.severity === 'critical'
                ? 'rgba(217, 4, 41, 0.18)'
                : 'rgba(245, 158, 11, 0.16)',
            borderBottom:
              securityAlertBanner.quarantine || securityAlertBanner.severity === 'critical'
                ? '1px solid rgba(255, 77, 94, 0.55)'
                : '1px solid rgba(245, 158, 11, 0.45)',
            color: 'var(--color-text)',
          }}
          role="alert"
        >
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{
              background:
                securityAlertBanner.quarantine || securityAlertBanner.severity === 'critical'
                  ? '#ff2a1f'
                  : '#f59e0b',
            }}
          />
          <span className="truncate">
            [{modeProfile.persona_label} · {modeProfile.work_label}] {securityAlertBanner.reason}
            {securityAlertBanner.requiresMasterUnlock ? ' — MASTER kilidi açılmalı.' : ''}
          </span>
          {!securityAlertBanner.quarantine && (
            <button
              type="button"
              onClick={() => setSecurityAlertBanner(null)}
              className="ml-auto text-xs underline cursor-pointer shrink-0"
              style={{ color: 'var(--color-text-secondary)' }}
            >
              Kapat
            </button>
          )}
        </div>
      )}

      {/* Health check banner */}
      {apiReachable === false && (
        <div
          className="flex items-center gap-3 px-4 py-2 text-sm shrink-0"
          style={{
            background: 'color-mix(in srgb, var(--color-error) 8%, transparent)',
            borderBottom: '1px solid color-mix(in srgb, var(--color-error) 15%, transparent)',
            color: 'var(--color-text)',
          }}
        >
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{ background: 'var(--color-error)' }}
          />
          <span>Cannot reach FENRIR backend</span>
          <button
            onClick={() => navigate('/settings')}
            className="text-sm underline cursor-pointer ml-auto shrink-0"
            style={{ color: 'var(--color-accent)' }}
          >
            Change URL
          </button>
        </div>
      )}

      <div className="flex flex-1 min-h-0 relative z-10">
        <Sidebar />
        {sidebarOpen && (
          <div
            className="fixed inset-0 z-20 bg-black/40 md:hidden"
            onClick={() => useAppStore.getState().setSidebarOpen(false)}
          />
        )}
        <main className="flex-1 flex flex-col min-w-0 h-full relative overflow-hidden" style={{ background: 'transparent' }}>
          <div className="flex-1 flex flex-col min-w-0 min-h-0 relative z-[2]">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
