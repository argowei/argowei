import { HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { ALERT_POLL_MS } from '../../core/alerts.service';
import { providePageTesting } from '../../testing';
import { WebhookDelivery } from './webhook-delivery';

const path = '/api/alerts/webhook';
const status = {
  mode: 'enabled',
  delivered: 8,
  failed: 1,
  dropped: 2,
  test: 'idle',
  last_failure_at: '2026-03-22T09:00:00Z',
  last_failure: { kind: 'http', status: 503 },
};

describe('Webhook delivery', () => {
  function render() {
    TestBed.configureTestingModule({
      providers: [...providePageTesting(), { provide: ALERT_POLL_MS, useValue: 0 }],
    });
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(WebhookDelivery);
    fixture.detectChanges();
    const el: HTMLElement = fixture.nativeElement;
    const panel = el.querySelector('details')!;
    const expand = (open: boolean) => {
      panel.open = open;
      panel.dispatchEvent(new Event('toggle'));
      fixture.detectChanges();
    };
    http.expectNone(path);
    expand(true);
    return { fixture, el, http, expand };
  }

  afterEach(() => TestBed.inject(HttpTestingController).verify());

  it('distinguishes disabled, unavailable and failed reads without offering a test', () => {
    const { fixture, el, http, expand } = render();
    http.expectOne(path).flush({ mode: 'disabled' });
    fixture.detectChanges();
    expect(el.textContent).toContain('Webhooks are off');
    expect(el.querySelector('button')).toBeNull();
    expand(false);
    expand(true);
    http.expectOne(path).flush({ mode: 'unavailable' });
    fixture.detectChanges();
    expect(el.textContent).toContain('Delivery unavailable');
    expect(el.querySelector('button')).toBeNull();
    expand(false);
    expand(true);
    http.expectOne(path).flush(null, { status: 503, statusText: 'Unavailable' });
    fixture.detectChanges();
    expect(el.querySelector('[role=alert]')?.textContent).toContain('Delivery status unavailable');
  });

  it('keeps focus in the panel when a retry replaces the focused control', () => {
    const { fixture, el, http } = render();
    http.expectOne(path).flush(null, { status: 503, statusText: 'Unavailable' });
    fixture.detectChanges();
    const retry = el.querySelector('button')!;
    retry.focus();
    expect(document.activeElement).toBe(retry);
    retry.click();
    http.expectOne(path).flush(status);
    fixture.detectChanges();
    expect(document.activeElement).toBe(el.querySelector('summary'));
  });

  it('sends one empty request and waits for confirmation from the worker', () => {
    const { fixture, el, http } = render();
    http.expectOne(path).flush(status);
    fixture.detectChanges();
    expect(el.textContent).toContain('HTTP 503');
    expect(el.textContent).toContain('2 dropped');
    const button = el.querySelector('button')!;
    button.click();
    button.click();
    const request = http.expectOne({ method: 'POST', url: path + '/test' });
    expect(request.request.body).toBeNull();
    request.flush(null, { status: 202, statusText: 'Accepted' });
    fixture.detectChanges();
    expect(el.textContent).toContain('Test queued');
    expect(button.getAttribute('aria-disabled')).toBe('true');
    button.click();
    http.expectNone(path + '/test');
    http.expectOne(path).flush({ ...status, test: 'delivered' });
    fixture.detectChanges();
    expect(el.textContent).toContain('Last test delivered');
    expect(el.textContent).toContain('HTTP 503');
  });

  it('keeps the shared outcome visible after an unconfirmed request', () => {
    const { fixture, el, http } = render();
    http.expectOne(path).flush(status);
    fixture.detectChanges();
    el.querySelector('button')!.click();
    http.expectOne(path + '/test').error(new ProgressEvent('error'));
    http.expectOne(path).flush({ ...status, test: 'failed' });
    fixture.detectChanges();
    expect(el.textContent).toContain('Could not confirm');
    expect(el.textContent).toContain('Last test failed');
  });

  it('reports throttling safely and cancels reads on collapse', () => {
    const { fixture, el, http, expand } = render();
    http.expectOne(path).flush(status);
    fixture.detectChanges();
    el.querySelector('button')!.click();
    http
      .expectOne(path + '/test')
      .flush({ error: 'private text' }, { status: 429, statusText: 'Throttled' });
    fixture.detectChanges();
    expect(el.textContent).toContain('Test limit reached');
    expect(el.textContent).not.toContain('private text');
    const pending = http.expectOne(path);
    expand(false);
    expect(pending.cancelled).toBe(true);
  });
});
