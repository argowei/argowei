import { Device } from '../../core/device.models';
import { DeviceFilter, SortDirection, SortKey } from './device-filter';

interface InventoryExportContext {
  snapshot_loaded_at: string;
  exported_at: string;
  stale: boolean;
  filter: DeviceFilter;
  sort: { key: SortKey; direction: SortDirection };
}

/** The selected inventory snapshot. Timestamps are the API values, without
 * the relative formatting used in the table. Keep operator notes out. */
export function inventoryExport(devices: Device[], context: InventoryExportContext): string {
  const snapshot = {
    schema_version: 1,
    ...context,
    devices: devices.map((device) => ({
      id: device.id,
      display_name: device.display_name,
      mac_address: device.mac_address,
      vendor: device.vendor,
      is_online: device.is_online,
      device_type: device.device_type,
      trust_level: device.trust_level,
      group: device.group,
      first_seen: device.first_seen,
      last_seen: device.last_seen,
      addresses: device.addresses.map(({ ip_address, protocol, first_seen, last_seen }) => ({
        ip_address,
        protocol,
        first_seen,
        last_seen,
      })),
    })),
  };
  return JSON.stringify(snapshot, null, 2) + '\n';
}
