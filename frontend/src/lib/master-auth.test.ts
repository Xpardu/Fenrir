import { describe, expect, it } from 'vitest';
import { hasMasterStartupAccess } from './master-auth';
import type { MasterAuthStatus } from './api';

const status = (role: MasterAuthStatus['principal']['role']): MasterAuthStatus => ({
  configured: true,
  principal: { user_id: 'test', role },
  locked_remaining_secs: 0,
  windows_hello_enabled: false,
});

describe('desktop startup authorization', () => {
  it('requires a verified Master session in the desktop app', () => {
    expect(hasMasterStartupAccess(true, null)).toBe(false);
    expect(hasMasterStartupAccess(true, status('unknown'))).toBe(false);
    expect(hasMasterStartupAccess(true, status('trusted_user'))).toBe(false);
    expect(hasMasterStartupAccess(true, status('master'))).toBe(true);
  });

  it('does not impose desktop Master auth on the web preview', () => {
    expect(hasMasterStartupAccess(false, null)).toBe(true);
  });
});
