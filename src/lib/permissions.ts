import type { Role, Team } from '../types/api';

export const ROLES = ['admin', 'soc_lead', 'pac', 'charlie', 'l1', 'l2'] as const;

export type TabId =
  | 'dashboard'
  | 'formatter'
  | 'json'
  | 'merger'
  | 'ioc-scan'
  | 'history'
  | 'pac-filter'
  | 'daily-eod'
  | 'admin-users'
  | 'admin-logs'
  | 'ir-manager'
  | 'cve'
  | 'attack'
  | 'redact'
  | 'settings'
  | 'admin-usage'
  | 'pairs';

// Admin-equivalent roles. L2 is treated as a second admin tier.
export const ADMIN_ROLES: Role[] = ['admin', 'l2'];
export const LEAD_ROLES: Role[] = ['admin', 'soc_lead', 'l2'];
const ANALYST_ROLES: Role[] = ['admin', 'soc_lead', 'pac', 'charlie', 'l1', 'l2'];

// Reporting (Bank INA traffic) — L1 and PAC analysts only while they hold PAC
// membership, plus L2/admin. canViewReporting is the real gate; the TAB_ACCESS
// entry above is kept aligned so the two cannot drift.
export const REPORT_ROLES: Role[] = ['admin', 'pac', 'l1', 'l2'];
export function canViewReporting(role: Role, allowedTeams: Team[] = []): boolean {
  if (role === 'l1' || role === 'pac') return allowedTeams.includes('PAC');
  return role === 'l2' || role === 'admin';
}


// null = any authenticated role; Role[] = specific allowlist
// 'daily-eod' (Reporting) is narrowed further: L1 only with PAC membership, plus L2.
// That team condition lives in canViewTab/isTabVisible, not in the role array.
export const TAB_ACCESS: Record<TabId, Role[] | null> = {
  'dashboard':   ADMIN_ROLES,
  'formatter':   null,
  'json':        null,
  'redact':      null,
  'merger':      null,
  'ioc-scan':    ANALYST_ROLES,
  'history':     ANALYST_ROLES,
  'pac-filter':  [],
  'daily-eod':   REPORT_ROLES,
  'admin-users': ADMIN_ROLES,
  'admin-logs':  LEAD_ROLES,
  'ir-manager':  ANALYST_ROLES,
  'cve':         null,
  'attack':      null,
  'settings':    ANALYST_ROLES,
  'admin-usage': ADMIN_ROLES,
  'pairs':       LEAD_ROLES, // L2 and above
};

export function canViewTab(role: Role, tab: TabId, allowedTeams: Team[] = []): boolean {
  if (tab === 'pac-filter') return allowedTeams.length > 0;
  if (tab === 'daily-eod') return canViewReporting(role, allowedTeams);
  const allowed = TAB_ACCESS[tab];
  if (allowed === null) return true;
  return (allowed as Role[]).includes(role);
}

export type Action =
  | 'manage:users'
  | 'write:pac-filter'
  | 'read:pac-filter'
  | 'export:pdf'
  | 'export:csv';

export const ACTION_ACCESS: Record<Action, Role[] | null> = {
  'manage:users':     ADMIN_ROLES,
  'write:pac-filter': [],
  'read:pac-filter':  [],
  'export:pdf':       null,
  'export:csv':       null,
};

export function canPerform(role: Role, action: Action, allowedTeams: Team[] = []): boolean {
  if (action === 'read:pac-filter' || action === 'write:pac-filter') return allowedTeams.length > 0;
  const allowed = ACTION_ACCESS[action];
  if (allowed === null) return true;
  return (allowed as Role[]).includes(role);
}
