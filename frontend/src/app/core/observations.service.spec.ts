import { evidenceLabel, observationUpdate, ObservationSnapshot } from './observations.service';

const sources = {
  neighborCache: true,
  ipv4DefaultRoutes: true,
  ipv6DefaultRoutes: true,
  tcpSessions: true,
};
const row = { gateway: false, mappingChanged: false, states: [], tcpSessions: 0 };
const snapshot: ObservationSnapshot = {
  checkedAt: '2026-01-01T10:00:00Z',
  interfaces: [{ name: 'lan0', devices: { 1: row } }],
};

describe('observation availability', () => {
  it('distinguishes an empty observation from missing sources even without device rows', () => {
    const empty = { ...snapshot, interfaces: [{ name: 'lan0', devices: {} }] };
    expect(observationUpdate({ ...empty, sources }).notice).toBeUndefined();
    const partial = observationUpdate({
      ...empty,
      sources: {
        ...sources,
        ipv4DefaultRoutes: false,
        ipv6DefaultRoutes: false,
        tcpSessions: false,
      },
    });
    expect(partial.state).toBe('live');
    expect(partial.notice).toBe(
      'IPv4 default routes, IPv6 default routes, and TCP session counts unavailable',
    );
  });

  it('requires a checked neighbor cache before reporting partial results', () => {
    const unavailable = { ...sources, neighborCache: false, ipv4DefaultRoutes: false };
    expect(observationUpdate({ ...snapshot, sources: unavailable }).state).toBe('offline');
    expect(observationUpdate({ ...snapshot, checkedAt: null, sources }).state).toBe('offline');
    expect(observationUpdate({ checkedAt: null, interfaces: [], sources: unavailable }).state).toBe(
      'unconfigured',
    );
  });

  it('uses only explicit TCP evidence on older snapshots without source flags', () => {
    expect(observationUpdate(snapshot).notice).toBeUndefined();
    const unknown = { ...row, tcpSessions: null };
    const legacy = { ...snapshot, interfaces: [{ name: 'lan0', devices: { 1: unknown } }] };
    expect(observationUpdate(legacy).notice).toBe('TCP session counts unavailable');
    expect(evidenceLabel(unknown)).toBe('No neighbor state');
    expect(evidenceLabel({ ...unknown, states: ['REACHABLE'] })).toBe('Reachable in cache');
    expect(evidenceLabel({ ...unknown, mappingChanged: true })).toBe('MAC conflict');
  });
});
