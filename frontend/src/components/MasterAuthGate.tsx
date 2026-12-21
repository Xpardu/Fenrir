import { useState, type FormEvent } from 'react';
import { KeyRound, Loader2, Shield } from 'lucide-react';
import {
  loginMasterPassphrase,
  setupMasterPassphrase,
  type MasterAuthStatus,
} from '../lib/api';

export function MasterAuthGate({
  status,
  onAuthenticated,
}: {
  status: MasterAuthStatus;
  onAuthenticated: (next: MasterAuthStatus) => void;
}) {
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const isSetup = !status.configured;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError('');
    if (isSetup && passphrase !== confirmPassphrase) {
      setError('Passphrases do not match.');
      return;
    }
    if (passphrase.length < 6) {
      setError('Master passphrase/PIN must be at least 6 characters.');
      return;
    }
    setBusy(true);
    try {
      const next = isSetup
        ? await setupMasterPassphrase(passphrase)
        : await loginMasterPassphrase(passphrase);
      setPassphrase('');
      setConfirmPassphrase('');
      onAuthenticated(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const fieldStyle = {
    background: 'var(--color-surface)',
    color: 'var(--color-text)',
    border: '1px solid var(--color-border)',
  };

  return (
    <div
      className="fixed inset-0 flex items-center justify-center"
      style={{ background: 'var(--color-bg)' }}
    >
      <div className="w-full max-w-md px-6">
        <div className="text-center mb-8">
          <div
            className="w-16 h-16 rounded-2xl flex items-center justify-center mx-auto mb-4"
            style={{ background: 'var(--color-accent-subtle)', color: 'var(--color-accent)' }}
          >
            {isSetup ? <Shield size={32} /> : <KeyRound size={32} />}
          </div>
          <h1 className="text-2xl font-bold mb-1" style={{ color: 'var(--color-text)' }}>
            {isSetup ? 'Ana Master Parolasını Oluştur' : 'FENRIR Kilidini Aç'}
          </h1>
          <p className="text-sm" style={{ color: 'var(--color-text-secondary)' }}>
            {isSetup
              ? 'İlk kullanım için yerel Master parolası veya PIN belirleyin. Parola yalnızca salt eklenmiş özetiyle saklanır.'
              : 'Master rolüyle devam etmek için yerel parolanızı veya PIN’inizi girin.'}
          </p>
        </div>

        <form
          onSubmit={submit}
          className="p-6 rounded-2xl flex flex-col gap-4"
          style={{ background: 'var(--color-bg-secondary)', border: '1px solid var(--color-border)' }}
        >
          <label className="text-xs font-medium" style={{ color: 'var(--color-text-secondary)' }}>
            {isSetup ? 'Master parolası veya PIN (en az 6 karakter)' : 'Master parolası veya PIN'}
            <input
              aria-label="Master passphrase"
              type="password"
              required
              minLength={6}
              maxLength={256}
              autoFocus
              autoComplete="off"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              className="block w-full mt-1.5 px-3 py-2 rounded-lg text-sm outline-none"
              style={fieldStyle}
            />
          </label>

          {isSetup && (
            <label className="text-xs font-medium" style={{ color: 'var(--color-text-secondary)' }}>
              Parolayı veya PIN’i doğrula
              <input
                aria-label="Confirm passphrase"
                type="password"
                required
                minLength={6}
                maxLength={256}
                autoComplete="off"
                value={confirmPassphrase}
                onChange={(e) => setConfirmPassphrase(e.target.value)}
                className="block w-full mt-1.5 px-3 py-2 rounded-lg text-sm outline-none"
                style={fieldStyle}
              />
            </label>
          )}

          {status.locked_remaining_secs > 0 && !error && (
            <p className="text-xs" style={{ color: '#ef4444' }}>
              Hatalı denemeler nedeniyle {status.locked_remaining_secs} saniye kilitlendi.
            </p>
          )}

          {error && (
            <p className="text-xs" style={{ color: '#ef4444' }}>
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={busy || passphrase.length < 6 || (isSetup && confirmPassphrase.length < 6)}
            className="w-full py-3 px-4 rounded-xl font-semibold text-sm flex items-center justify-center gap-2 cursor-pointer disabled:cursor-not-allowed disabled:opacity-50"
            style={{ background: 'var(--color-accent)', color: 'white' }}
          >
            {busy && <Loader2 size={16} className="animate-spin" />}
            {isSetup ? 'Kaydet ve devam et' : 'Master olarak aç'}
          </button>
        </form>
      </div>
    </div>
  );
}
