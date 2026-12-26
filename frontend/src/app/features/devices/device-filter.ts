import type { ParamMap } from '@angular/router';

import {
  DEVICE_TYPE_LABELS,
  Device,
  DeviceType,
  TRUST_LEVELS,
  TrustLevel,
} from '../../core/device.models';
import type { GroupRef } from '../../core/group.models';

export interface DeviceFilter {
  query: string;
  status: 'all' | 'online' | 'offline';
  trust: TrustLevel | 'all' | 'review';
  type: DeviceType | 'all';
  /** A group id, or `'all'`. */
  group: number | 'all';
}

export const NO_FILTER: DeviceFilter = {
  query: '',
  status: 'all',
  trust: 'all',
  type: 'all',
  group: 'all',
};

export type SortKey = 'name' | 'status' | 'type' | 'trust' | 'group' | 'last_seen';
export type SortDirection = 'asc' | 'desc';

export function isFiltering(filter: DeviceFilter): boolean {
  return (
    filter.query.trim() !== '' ||
    filter.status !== 'all' ||
    filter.trust !== 'all' ||
    filter.type !== 'all' ||
    filter.group !== 'all'
  );
}

export function needsReview(device: Device): boolean {
  return device.trust_level === 'unknown' || device.trust_level === 'suspicious';
}

/** These are the only fields shared between inventory and profile URLs. */
export function inventoryFacets(params: ParamMap): DeviceFilter {
  const single = (key: string) => {
    const values = params.getAll(key);
    return values.length === 1 ? values[0] : null;
  };
  const status = single('status');
  const trust = single('trust');
  return {
    ...NO_FILTER,
    status: status === 'online' || status === 'offline' ? status : 'all',
    trust: trust === 'review' ? trust : (TRUST_LEVELS.find((level) => level === trust) ?? 'all'),
  };
}

export function inventoryQuery({ status, trust }: DeviceFilter) {
  return {
    ...(status !== 'all' && { status }),
    ...(trust !== 'all' && { trust }),
  };
}

export type Facet = Exclude<keyof DeviceFilter, 'query'>;

export function appliedFilters(filter: DeviceFilter, groups: readonly GroupRef[]) {
  const items: { key: Facet; label: string; value: string }[] = [];
  if (filter.status !== 'all') {
    items.push({
      key: 'status',
      label: 'Status',
      value: filter.status === 'online' ? 'Online' : 'Offline',
    });
  }
  if (filter.trust !== 'all') {
    const level = filter.trust;
    items.push({
      key: 'trust',
      label: 'Trust',
      value: level === 'review' ? 'Needs review' : level[0].toUpperCase() + level.slice(1),
    });
  }
  if (filter.type !== 'all') {
    items.push({ key: 'type', label: 'Type', value: DEVICE_TYPE_LABELS[filter.type] });
  }
  if (filter.group !== 'all') {
    const group = groups.find((candidate) => candidate.id === filter.group);
    items.push({ key: 'group', label: 'Group', value: group?.name ?? 'Unavailable' });
  }
  return items;
}

/** Words typed into the search box must all match somewhere on the device. */
function searchText(device: Device): string {
  return [
    device.display_name,
    device.name,
    device.mac_address,
    device.vendor ?? '',
    device.group.name,
    DEVICE_TYPE_LABELS[device.device_type],
    ...device.addresses.map((address) => address.ip_address),
  ]
    .join(' ')
    .toLowerCase();
}

export function filterDevices(devices: Device[], filter: DeviceFilter): Device[] {
  const words = filter.query.toLowerCase().split(/\s+/).filter(Boolean);

  return devices.filter((device) => {
    if (filter.status === 'online' && !device.is_online) return false;
    if (filter.status === 'offline' && device.is_online) return false;
    if (filter.trust === 'review') {
      if (!needsReview(device)) return false;
    } else if (filter.trust !== 'all' && device.trust_level !== filter.trust) return false;
    if (filter.type !== 'all' && device.device_type !== filter.type) return false;
    if (typeof filter.group === 'number' && device.group_id !== filter.group) return false;

    const text = searchText(device);
    return words.every((word) => text.includes(word));
  });
}

function compare(a: Device, b: Device, key: SortKey): number {
  switch (key) {
    case 'name':
      return a.display_name.localeCompare(b.display_name, undefined, {
        numeric: true,
        sensitivity: 'base',
      });
    case 'status':
      return Number(b.is_online) - Number(a.is_online);
    case 'type':
      return DEVICE_TYPE_LABELS[a.device_type].localeCompare(DEVICE_TYPE_LABELS[b.device_type]);
    case 'trust':
      return TRUST_LEVELS.indexOf(a.trust_level) - TRUST_LEVELS.indexOf(b.trust_level);
    case 'group':
      return a.group.name.localeCompare(b.group.name, undefined, { sensitivity: 'base' });
    case 'last_seen':
      return new Date(a.last_seen).getTime() - new Date(b.last_seen).getTime();
  }
}

/** Stable sort; ties fall back to the name so the order never jumps around. */
export function sortDevices(devices: Device[], key: SortKey, direction: SortDirection): Device[] {
  const sign = direction === 'asc' ? 1 : -1;
  return [...devices].sort(
    (a, b) => sign * compare(a, b, key) || compare(a, b, 'name') || a.id - b.id,
  );
}
