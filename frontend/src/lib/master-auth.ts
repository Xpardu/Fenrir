import type { MasterAuthStatus } from './api';

export function hasMasterStartupAccess(
  isDesktop: boolean,
  status: MasterAuthStatus | null,
): boolean {
  return !isDesktop || status?.principal.role === 'master';
}
