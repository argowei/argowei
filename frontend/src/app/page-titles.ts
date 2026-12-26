// Keep browser titles stable and free of device names, addresses and query values.
export const pageNames: ReadonlyMap<string, string> = new Map([
  ['overview', 'Network overview'],
  ['devices', 'Devices'],
  ['devices/:id', 'Device details'],
  ['alerts', 'Alerts'],
  ['events', 'Timeline'],
  ['schedules', 'Schedules'],
  ['discovery', 'Discovery'],
  ['topology', 'Network topology'],
  ['login', 'Sign in'],
  ['setup', 'Set up Argowei'],
]);

export function pageTitle(path: string): string {
  const name = pageNames.get(path);
  if (!name) throw new Error(`Missing page name for ${path}`);
  return `${name} · Argowei`;
}
