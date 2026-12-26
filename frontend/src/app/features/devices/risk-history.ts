import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, computed, effect, inject, input, signal } from '@angular/core';

import { describeApiError } from '../../core/api-error';
import { DevicesService } from '../../core/devices.service';
import { AssessmentHistory } from '../../core/risk.models';
import { RiskAssessment } from './risk-assessment';

const PAGE_SIZE = 5;

@Component({
  selector: 'app-risk-history',
  imports: [DatePipe, RiskAssessment],
  template: `
    <h2>
      <button
        type="button"
        class="toggle"
        [attr.aria-expanded]="open()"
        aria-controls="risk-history"
        (click)="open.set(!open())"
      >
        Assessment history
      </button>
    </h2>
    <div id="risk-history" [hidden]="!open()">
      @if (open()) {
        @if (error()) {
          <p role="alert">{{ error() }}</p>
        } @else if (history(); as saved) {
          <p class="muted">
            Up to {{ saved.limit }} assessments, newest first. The current score can change between
            entries.
          </p>
          @if (saved.items.length > pageSize) {
            <div class="pager">
              <span role="status"
                >{{ offset() + 1 }}–{{ offset() + page().length }} of {{ saved.items.length }}</span
              >
              <button
                type="button"
                class="secondary"
                [attr.aria-disabled]="offset() === 0"
                (click)="move(-1)"
              >
                Newer
              </button>
              <button
                type="button"
                class="secondary"
                [attr.aria-disabled]="offset() + pageSize >= saved.items.length"
                (click)="move(1)"
              >
                Older
              </button>
            </div>
          }
          @for (entry of page(); track entry.id) {
            @let risk = entry.review;
            <button
              type="button"
              class="entry"
              [attr.aria-expanded]="selected() === entry.id"
              [attr.aria-controls]="selected() === entry.id ? 'saved-assessment' : null"
              (click)="selected.set(selected() === entry.id ? null : entry.id)"
            >
              <span class="reason">{{ reasons.get(entry.reason) ?? 'Other event' }}</span>
              <time [attr.datetime]="risk.evaluated_at"
                >{{ risk.evaluated_at | date: 'd MMM y, HH:mm:ss' : 'UTC' }} UTC</time
              >
              <span class="pill trust-{{ risk.trust_level }}">{{ risk.trust_level }}</span>
              <span class="value"
                ><span class="visually-hidden">Saved score </span>{{ risk.score
                }}<span> / 100</span></span
              >
            </button>
            @if (selected() === entry.id) {
              <app-risk-assessment id="saved-assessment" [review]="risk" [archived]="true" />
            }
          } @empty {
            <p role="status">No assessments saved yet.</p>
          }
        } @else {
          <p role="status">Loading assessment history…</p>
        }
      }
    </div>
  `,
  styles: `
    :host {
      display: block;
      margin-top: 1rem;
      border: 1px solid var(--border);
      border-radius: var(--radius);
      background: var(--bg-card);
      font-variant-numeric: tabular-nums;
    }
    h2 {
      font-size: 1.05rem;
      margin: 0;
    }
    button {
      min-height: 44px;
      scroll-margin-block: 5rem;
    }
    .toggle,
    .entry {
      width: 100%;
      padding: 1rem;
      margin: 0;
      text-align: left;
      color: var(--text);
      background: transparent;
      align-items: center;
      gap: 0.75rem;
    }
    .toggle {
      display: flex;
      justify-content: space-between;
      border-radius: var(--radius);
    }
    .toggle::after,
    .entry::after {
      content: '';
      width: 0.48rem;
      height: 0.48rem;
      border-right: 2px solid var(--accent);
      border-bottom: 2px solid var(--accent);
      transform: rotate(45deg);
      margin: 0 0.25rem 0.25rem;
    }
    [aria-expanded='true']::after {
      transform: rotate(225deg);
      margin-bottom: -0.25rem;
    }
    p {
      margin: 0 1rem 1rem;
      font-size: 0.9rem;
    }
    .pager {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.45rem;
      margin: 0 1rem 0.9rem;
      font-size: 0.85rem;
    }
    .pager span {
      margin-right: auto;
    }
    [aria-disabled='true'] {
      opacity: 0.55;
      cursor: default;
    }
    .entry {
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1.3fr) 7rem 6rem auto;
      border-top: 1px solid var(--border);
      border-radius: 0;
      font-size: 0.93rem;
    }
    .entry:last-child {
      border-radius: 0 0 var(--radius) var(--radius);
    }
    .entry[aria-expanded='true'] {
      background: var(--accent-surface);
    }
    .entry:hover,
    .toggle:hover {
      background: var(--bg-hover);
    }
    button:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: -3px;
    }
    .pill {
      justify-self: start;
    }
    time,
    .pill,
    .value > span {
      font-weight: 400;
    }
    time,
    .value > span {
      font-size: 0.84rem;
      color: var(--muted);
    }
    .value {
      white-space: nowrap;
      text-align: right;
      font-size: 1.05rem;
    }
    app-risk-assessment {
      padding: 0.85rem;
      background: var(--bg);
    }
    @media (max-width: 930px) {
      .entry {
        grid-template-columns: minmax(0, 1fr) auto auto;
        gap: 0.4rem 0.75rem;
      }
      .value {
        grid-column: 2;
        grid-row: 1;
      }
      time {
        grid-column: 1 / -1;
        grid-row: 3;
      }
      .entry::after {
        grid-row: 1;
        grid-column: 3;
      }
      app-risk-assessment {
        padding: 0.45rem;
      }
    }
  `,
})
export class RiskHistory {
  readonly deviceId = input.required<number>();
  readonly revision = input.required<number>();
  private readonly api = inject(DevicesService);
  protected readonly open = signal(false);
  protected readonly history = signal<AssessmentHistory | null>(null);
  protected readonly error = signal('');
  protected readonly selected = signal<number | null>(null);
  protected readonly offset = signal(0);
  protected readonly pageSize = PAGE_SIZE;
  protected readonly page = computed(
    () => this.history()?.items.slice(this.offset(), this.offset() + PAGE_SIZE) ?? [],
  );
  protected readonly reasons = new Map([
    ['device_discovered', 'First discovery'],
    ['trust_changed', 'Trust changed'],
    ['scan_completed', 'Scan completed'],
  ]);

  constructor() {
    effect((onCleanup) => {
      this.history.set(null);
      this.error.set('');
      this.selected.set(null);
      this.offset.set(0);
      if (!this.open()) return;

      const id = this.deviceId();
      this.revision();
      const request = this.api.riskHistory(id).subscribe({
        next: (history) => {
          if (
            !Array.isArray(history?.items) ||
            history.items.some(
              (item) =>
                item?.schema_version !== 1 ||
                !item.review?.weights ||
                typeof item.reason !== 'string' ||
                !item.reason.trim(),
            )
          ) {
            this.error.set('This dashboard cannot display the saved assessment format.');
          } else if (history.items.some((item) => item.review.device_id !== id)) {
            this.error.set('The history contains an assessment for a different device.');
          } else {
            this.history.set(history);
          }
        },
        error: (error: unknown) =>
          this.error.set(
            error instanceof HttpErrorResponse && error.status === 404
              ? 'Assessment history is unavailable for this device or API version.'
              : 'Could not load assessment history. ' + describeApiError(error),
          ),
      });
      onCleanup(() => request.unsubscribe());
    });
  }

  protected move(direction: 1 | -1): void {
    const next = this.offset() + direction * PAGE_SIZE;
    if (next < 0 || next >= (this.history()?.items.length ?? 0)) return;
    this.selected.set(null);
    this.offset.set(next);
  }
}
