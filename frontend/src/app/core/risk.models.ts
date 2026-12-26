import type { TrustLevel } from './device.models';

/** One server evaluation. Signed contributions precede the 0–100 limit. */
export interface DeviceRisk {
  device_id: number;
  evaluated_at: string;
  trust_level: TrustLevel;
  score: number;
  contributions: {
    signal: 'unknown_device' | 'unknown_vendor' | 'new_open_port' | 'manually_trusted';
    points: number;
  }[];
  gaps: (
    | 'no_vendor_lookup'
    | 'local_address'
    | 'no_scan_comparison'
    | 'target_changed'
    | 'uncompared_ports'
  )[];
  /** Newest completed scan first. */
  scans: { id: number; started_at: string | null; finished_at: string }[];
  ports:
    | { state: 'unavailable' | 'target_changed' }
    | { state: 'compared'; opened: number; uncompared: number };
  unavailable_reason:
    'insufficient_history' | 'invalid_time' | 'expired' | 'unverified_address' | null;
  ports_expire_at: string | null;
}
