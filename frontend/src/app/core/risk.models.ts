import type { TrustLevel } from './device.models';

/** Configured magnitudes. Only the trusted discount is subtracted. */
export interface RiskWeights {
  unknown_device: number;
  unknown_vendor: number;
  new_open_port: number;
  trusted_discount: number;
}

/** One server evaluation. Signed contributions precede the 0–100 limit. */
export interface DeviceRisk {
  device_id: number;
  evaluated_at: string;
  trust_level: TrustLevel;
  /** Older API versions omit the policy. Never guess its values. */
  weights?: RiskWeights;
  score: number;
  /** Only the first assessment refers to a discovery scan. */
  discovery?: { scan_id: number; observed_at: string };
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

/** An event-time assessment retains the rule weights that produced it. */
export interface SavedAssessment {
  id: number;
  /** New triggers can use the same assessment schema. */
  reason: string;
  schema_version: number;
  review: DeviceRisk & { weights: RiskWeights };
}

export interface AssessmentHistory {
  limit: number;
  items: SavedAssessment[];
}
