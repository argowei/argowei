import { Device } from '../../core/device.models';
import { needsReview } from './device-filter';

/** How recently a device must have first appeared to count as new. */
export const NEW_DEVICE_WINDOW_MS = 24 * 60 * 60 * 1000;

/** The counts shown above the device table. */
export interface DeviceCounts {
  total: number;
  online: number;
  offline: number;
  recentlyAdded: number;
  needsReview: number;
}

/**
 * Count devices for the summary tiles. `now` is passed in so the "new in the
 * last 24 hours" count is testable without a clock.
 */
export function countDevices(devices: Device[], now: number): DeviceCounts {
  const counts: DeviceCounts = {
    total: devices.length,
    online: 0,
    offline: 0,
    recentlyAdded: 0,
    needsReview: 0,
  };
  for (const device of devices) {
    if (device.is_online) {
      counts.online += 1;
    } else {
      counts.offline += 1;
    }
    const firstSeen = Date.parse(device.first_seen);
    // An unparsable timestamp is not evidence that a device is new.
    if (firstSeen <= now && now - firstSeen <= NEW_DEVICE_WINDOW_MS) {
      counts.recentlyAdded += 1;
    }
    // Trust the operator set deliberately; "unknown" is the unreviewed default.
    if (needsReview(device)) {
      counts.needsReview += 1;
    }
  }
  return counts;
}
