export interface DiscoveryScanSummary {
  hosts_seen: number;
  new_devices: number;
  new_addresses: number;
  reassigned_addresses: number;
  new_alerts: number;
  came_online: number;
  went_offline: number;
}

export interface DiscoveryInterfaceStatus {
  interface: string;
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_summary: DiscoveryScanSummary | null;
  last_error: string | null;
  last_failure_at: string | null;
  consecutive_failures: number;
}
