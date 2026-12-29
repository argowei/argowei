import { HttpTestingController } from '@angular/common/http/testing';
import { EnvironmentInjector, createEnvironmentInjector } from '@angular/core';
import { TestBed } from '@angular/core/testing';

import { AuthService } from '../../core/auth.service';
import { TimelineEvent } from '../../core/event.models';
import { providePageTesting } from '../../testing';
import { ChangeReview } from './change-review';
import { ReviewStore } from './review-store';

function event(id: number, patch: Partial<TimelineEvent> = {}): TimelineEvent {
  return {
    id,
    cursor: 'opaque-' + id,
    occurred_at: '2026-03-10T12:00:00Z',
    type: 'device.offline',
    schema_version: 1,
    severity: 'info',
    device: null,
    payload: {},
    ...patch,
  };
}

describe('Change review', () => {
  const saved = { cursor: 'opaque-1', at: '2026-03-11T12:00:00Z' };
  let review: ChangeReview;
  let store: ReviewStore;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [...providePageTesting(), ChangeReview] });
    TestBed.inject(AuthService).session.set({ kind: 'authenticated', username: 'reviewer' });
    store = TestBed.inject(ReviewStore);
    review = TestBed.inject(ChangeReview);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
    http.verify();
  });

  const request = () => http.expectOne((req) => req.method === 'GET' && req.url === '/api/events');
  const page = (items: TimelineEvent[], truncated = false) => ({
    items,
    truncated,
    next_before: null,
  });

  it('uses the displayed head, includes late commits and undoes the first review', () => {
    review.refresh();
    const first = request();
    expect(first.request.params.keys()).toEqual(['limit']);
    first.flush({
      ...page([event(2, { occurred_at: '2025-01-01T00:00:00Z' }), event(1)]),
      next_before: 'older',
    });
    review.mark();
    const newer = request();
    expect(newer.request.params.get('after')).toBe('opaque-2');
    expect(newer.request.params.has('from')).toBe(false);
    expect(newer.request.params.has('to')).toBe(false);
    newer.flush(page([event(3)]));
    expect(review.events().map((e) => e.id)).toEqual([3]);
    expect(store.read()?.cursor).toBe('opaque-2');
    expect(Object.keys(store.read()!)).toEqual(['cursor', 'at']);
    review.undo();
    expect(store.read()).toBeNull();
    request().flush(page([event(3), event(2), event(1)]));
    expect(review.canUndo()).toBe(false);
  });

  it('restores the saved position but leaves undo behind when reopening the overview', () => {
    review.refresh();
    request().flush(page([event(2)]));
    review.mark();
    request().flush(page([]));
    expect(review.canUndo()).toBe(true);

    const injector = createEnvironmentInjector(
      [ChangeReview, ReviewStore],
      TestBed.inject(EnvironmentInjector),
    );
    try {
      const reopened = injector.get(ChangeReview);
      reopened.refresh();
      const newer = request();
      expect(newer.request.params.get('after')).toBe('opaque-2');
      newer.flush(page([event(3)]));
      expect(reopened.checkpoint()).toEqual(review.checkpoint());
      expect(reopened.events()).toEqual([event(3)]);
      expect(reopened.canUndo()).toBe(false);
    } finally {
      injector.destroy();
    }
  });

  it('only offers a reset for a rejected cursor and waits for an explicit reset', () => {
    store.write(saved);
    review.refresh();
    request().flush({}, { status: 503, statusText: 'Unavailable' });
    expect(review.missing()).toBe(false);
    review.reset();
    expect(store.read()).toEqual(saved);
    http.expectNone((req) => req.url === '/api/events');

    review.refresh();
    request().flush({}, { status: 400, statusText: 'Bad Request' });
    expect(review.missing()).toBe(true);
    expect(store.read()).toEqual(saved);
    http.expectNone((req) => req.url === '/api/events');
    review.reset();
    const fresh = request();
    expect(fresh.request.params.has('after')).toBe(false);
    fresh.flush(page([event(3)]));
    expect(store.read()).toBeNull();
    expect(review.missing()).toBe(false);
    expect(review.error()).toBe('');
    expect(review.events()).toEqual([event(3)]);
  });

  it('holds a truncated review still, retries a failed page and stops at the original cursor', () => {
    store.write(saved);
    review.refresh();
    request().flush(page([event(5), event(4)], true));
    review.mark();
    review.sync();
    http.expectNone((req) => req.url === '/api/events');
    review.load(review.more());
    const older = request();
    expect(older.request.params.get('before')).toBe('opaque-4');
    older.flush({}, { status: 503, statusText: 'Unavailable' });
    review.mark();
    expect(store.read()).toEqual(saved);
    expect(review.events()).toHaveLength(2);
    review.load(review.more());
    request().flush({ ...page([event(3), event(2), event(1), event(0)]), next_before: 'older' });
    expect(review.more()).toBeNull();
    expect(review.events().map((e) => e.id)).toEqual([5, 4, 3, 2]);
    review.sync();
    review.mark();
    const marked = request();
    expect(marked.request.params.get('after')).toBe('opaque-5');
    marked.flush(page([]));
    expect(store.read()?.cursor).toBe('opaque-5');
  });

  it('rejects a stale page request after pausing and resumes from the saved review', () => {
    store.write(saved);
    const first = Array.from({ length: 200 }, (_, index) => event(202 - index));
    review.refresh();
    request().flush(page(first, true));
    const older = review.more();
    expect(older).toBe('opaque-3');
    review.pause();
    expect(review.more()).toBeNull();
    review.load(older);
    http.expectNone((req) => req.url === '/api/events');
    review.sync();
    const resumed = request();
    expect(resumed.request.params.get('after')).toBe(saved.cursor);
    resumed.flush(page(first, true));
    review.load(review.more());
    request().flush(page([event(2), event(1)]));
    expect(review.events()).toEqual([...first, event(2)]);
    expect(store.read()).toEqual(saved);
  });

  it('drops stale reset actions when leaving a failed review', () => {
    store.write(saved);
    review.refresh();
    request().flush({}, { status: 400, statusText: 'Bad Request' });
    expect(review.missing()).toBe(true);
    review.pause();
    review.reset();
    expect(store.read()).toEqual(saved);
    expect(review.missing()).toBe(false);
    expect(review.error()).toBe('');
  });

  it('does not silently accept a missing boundary or a stale tab', () => {
    store.write(saved);
    review.refresh();
    request().flush(page([event(3)], true));
    review.load(review.more());
    request().flush(page([event(2), event(0)]));
    expect(review.missing()).toBe(true);
    review.mark();
    expect(store.read()).toEqual(saved);
    review.reset();
    expect(store.read()).toBeNull();
    request().flush(page([event(3)]));
    store.write(saved);
    review.mark();
    expect(store.read()).toEqual(saved);
    expect(review.error()).toContain('another tab');
  });

  it('keeps stale rows read-only on errors and cancels pending requests when leaving', () => {
    store.write(saved);
    review.refresh();
    request().flush(page([event(2)]));
    review.refresh();
    request().flush({}, { status: 503, statusText: 'Unavailable' });
    expect(review.events()).toHaveLength(1);
    review.mark();
    expect(store.read()).toEqual(saved);
    review.refresh();
    const current = request();
    review.pause();
    expect(current.cancelled).toBe(true);
    expect(review.events()).toEqual([]);
  });

  it('isolates accounts, ignores corrupted entries and reports blocked storage', () => {
    store.write(saved);
    TestBed.inject(AuthService).session.set({ kind: 'authenticated', username: 'someone-else' });
    expect(store.read()).toBeNull();
    store.write(saved);
    localStorage.setItem('argowei.review.v1.someone-else', '{');
    expect(store.read()).toBeNull();
    review.refresh();
    request().flush(page([event(1)]));
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('denied');
    });
    review.mark();
    expect(review.error()).toContain('Could not save');
    expect(store.read()).toBeNull();
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('denied');
    });
    review.refresh();
    expect(review.error()).toContain('storage unavailable');
  });

  it('only folds the matching informational scan, keeping each change and warning', () => {
    const scan = { type: 'scan.completed', payload: { scan_id: 7 } };
    const items = [
      event(5, { ...scan, type: 'service.changed' }),
      event(4, { ...scan, type: 'port.closed' }),
      event(3, { ...scan, severity: 'warning' }),
      event(2, scan),
      event(1, { ...scan, payload: { scan_id: 6 } }),
    ];
    review.refresh();
    request().flush(page(items));
    expect(review.events().map((e) => e.id)).toEqual([5, 4, 3, 1]);
  });
});
