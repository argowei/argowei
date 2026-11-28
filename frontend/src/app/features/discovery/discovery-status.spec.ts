import { HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { DiscoveryInterfaceStatus } from '../../core/discovery.models';
import { providePageTesting } from '../../testing';
import { DiscoveryStatus } from './discovery-status';

const STATUS_URL = '/api/discovery/status';
const LAST_SUCCESS = '2026-11-27T10:00:00Z';
const LAST_FAILURE = '2026-11-27T10:05:00Z';
const waiting: DiscoveryInterfaceStatus = {
  interface: 'eth0',
  last_attempt_at: null,
  last_success_at: null,
  last_summary: null,
  last_error: null,
  last_failure_at: null,
  consecutive_failures: 0,
};
const completed: DiscoveryInterfaceStatus = {
  ...waiting,
  last_attempt_at: LAST_SUCCESS,
  last_success_at: LAST_SUCCESS,
  last_summary: {
    hosts_seen: 0,
    new_devices: 0,
    new_addresses: 0,
    reassigned_addresses: 0,
    new_alerts: 0,
    came_online: 0,
    went_offline: 0,
  },
};

describe('DiscoveryStatus', () => {
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: providePageTesting() });
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  function render() {
    const fixture = TestBed.createComponent(DiscoveryStatus);
    fixture.detectChanges();
    const el: HTMLElement = fixture.nativeElement;
    return { fixture, el, refresh: el.querySelector('button')! };
  }

  it('distinguishes loading, no interfaces, and a registered interface without a scan', () => {
    const { el, fixture, refresh } = render();
    expect(el.textContent).toContain('Loading discovery status');
    http.expectOne(STATUS_URL).flush([]);
    fixture.detectChanges();
    expect(el.textContent).toContain('No discovery interfaces reported');

    refresh.click();
    http.expectOne(STATUS_URL).flush([waiting]);
    fixture.detectChanges();
    expect(el.textContent).toContain('Waiting for first scan');
    expect(el.querySelector('time')).toBeNull();
  });

  it('keeps zero hosts visible after a success and preserves that success through a failed scan', () => {
    const { el, fixture, refresh } = render();
    http.expectOne(STATUS_URL).flush([completed]);
    fixture.detectChanges();
    expect(el.textContent).toContain('Latest scan completed');
    expect(el.querySelectorAll('dd')[2].textContent?.trim()).toBe('0');

    refresh.click();
    http.expectOne(STATUS_URL).flush([
      {
        ...completed,
        last_attempt_at: LAST_FAILURE,
        last_error: 'Raw-socket permissions unavailable',
        last_failure_at: LAST_FAILURE,
        consecutive_failures: 2,
      },
    ]);
    fixture.detectChanges();
    expect(el.textContent).toContain('Latest scan failed');
    expect(el.textContent).toContain('Raw-socket permissions unavailable');
    expect(el.querySelectorAll('time')[1].getAttribute('datetime')).toBe(LAST_SUCCESS);
    expect(el.querySelectorAll('dd')[2].textContent?.trim()).toBe('0');
    expect(el.querySelectorAll('dd')[3].textContent?.trim()).toBe('2');
  });

  it('shows refresh errors with the last snapshot and recovers on retry', () => {
    const { el, fixture, refresh } = render();
    http.expectOne(STATUS_URL).flush([completed]);
    fixture.detectChanges();

    refresh.click();
    http.expectOne(STATUS_URL).flush({}, { status: 503, statusText: 'Unavailable' });
    fixture.detectChanges();
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('last loaded snapshot');
    expect(el.textContent).toContain('eth0');

    refresh.click();
    http.expectOne(STATUS_URL).flush([]);
    fixture.detectChanges();
    expect(el.querySelector('[role="alert"]')).toBeNull();
    expect(el.textContent).toContain('No discovery interfaces reported');
    expect(el.textContent).not.toContain('eth0');
  });
});
