import { DatePipe } from '@angular/common';
import { Component, DestroyRef, ElementRef, inject, signal, viewChild } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Subscription, timeout } from 'rxjs';

import { WebhookStatus } from '../../core/alerts.models';
import { ALERT_POLL_MS, AlertsService } from '../../core/alerts.service';
import { poll } from '../../core/poll';

@Component({
  selector: 'app-webhook-delivery',
  imports: [DatePipe],
  template: `
    <details #panel (toggle)="toggle(panel.open)">
      <summary>Webhook delivery</summary>
      @if (readError()) {
        <p role="alert">
          Delivery status unavailable.
          <button class="secondary" type="button" (click)="load()">Try again</button>
        </p>
      } @else if (status(); as s) {
        @switch (s.mode) {
          @case ('disabled') {
            <p>Webhooks are off. Alerts stay in the dashboard.</p>
          }
          @case ('unavailable') {
            <p class="warning">
              Delivery unavailable. Check the service credential and server logs.
            </p>
          }
          @case ('enabled') {
            <div class="row">
              <div>
                <strong>New-device summaries</strong>
                <p>
                  Since startup · {{ s.delivered }} delivered ·
                  <span [class.warning]="s.failed">{{ s.failed }} failed</span> ·
                  <span [class.warning]="s.dropped">{{ s.dropped }} dropped</span>
                </p>
                @if (s.last_success_at) {
                  <p>Last delivery · {{ s.last_success_at | date: 'medium' }}</p>
                }
                @if (s.last_failure; as failure) {
                  <p class="warning">
                    Last failure ·
                    {{
                      failure.kind === 'http'
                        ? 'HTTP ' + failure.status
                        : failure.kind === 'timeout'
                          ? 'Timed out'
                          : 'Connection error'
                    }}
                    · {{ s.last_failure_at | date: 'medium' }}
                  </p>
                }
              </div>
              <button
                type="button"
                class="secondary"
                [attr.aria-disabled]="sending() || s.test === 'pending'"
                (click)="test()"
              >
                Send test
              </button>
            </div>
            <p>Tests send a fixed message without device data. Limit of one per minute.</p>
            @if (notice()) {
              <p class="warning" role="alert">{{ notice() }}</p>
            }
            <p role="status" [class.warning]="s.test === 'failed'">
              @if (sending()) {
                Requesting test…
              } @else if (s.test === 'pending') {
                Test queued. Waiting for delivery.
              } @else if (s.test === 'delivered') {
                Last test delivered.
              } @else if (s.test === 'failed') {
                Last test failed. Check the server logs.
              }
            </p>
          }
        }
      } @else {
        <p role="status">Checking delivery…</p>
      }
    </details>
  `,
  styles: `
    details {
      margin-top: 0.75rem;
      font-size: 0.875rem;
      line-height: 1.5;
      color: var(--muted);
    }
    summary {
      width: fit-content;
      padding: 0.5rem 0;
      cursor: pointer;
      color: var(--accent-text);
      font-weight: 600;
    }
    summary:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    details[open] {
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 0.35rem 1rem 0.9rem;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
    }
    p {
      margin: 0.25rem 0 0;
    }
    strong,
    button.secondary {
      color: var(--text);
    }
    button.secondary {
      min-height: 44px;
    }
    [aria-disabled='true'] {
      opacity: 0.7;
      cursor: progress;
    }
    .warning {
      color: var(--warn);
    }
  `,
})
export class WebhookDelivery {
  private readonly alerts = inject(AlertsService);
  private readonly panel = viewChild.required<ElementRef<HTMLDetailsElement>>('panel');
  private readonly destroy = inject(DestroyRef);
  private readonly interval = inject(ALERT_POLL_MS);
  private ticks?: Subscription;
  private expanded = false;
  private read?: Subscription;
  protected readonly status = signal<WebhookStatus | null>(null);
  protected readonly readError = signal(false);
  protected readonly sending = signal(false);
  protected readonly notice = signal('');

  protected toggle(open: boolean): void {
    this.expanded = open;
    this.ticks?.unsubscribe();
    this.read?.unsubscribe();
    if (open) {
      this.load();
      this.ticks = poll(this.interval, { immediate: false })
        .pipe(takeUntilDestroyed(this.destroy))
        .subscribe(() => this.load());
    } else {
      this.status.set(null);
      this.notice.set('');
      this.readError.set(false);
    }
  }

  protected load(): void {
    if (this.sending()) return;
    this.read?.unsubscribe();
    this.read = this.alerts
      .webhookStatus()
      .pipe(timeout(10_000), takeUntilDestroyed(this.destroy))
      .subscribe({
        next: (status) => {
          if (this.readError() || status.mode !== 'enabled') this.focusBeforeRemoval();
          this.status.set(status);
          this.readError.set(false);
        },
        error: () => {
          if (!this.readError()) this.focusBeforeRemoval();
          this.readError.set(true);
        },
      });
  }

  private focusBeforeRemoval(): void {
    const panel = this.panel().nativeElement;
    if (panel.querySelector('button:focus')) panel.querySelector('summary')?.focus();
  }

  protected test(): void {
    const current = this.status();
    if (current?.mode !== 'enabled' || current.test === 'pending' || this.sending()) return;
    this.read?.unsubscribe();
    this.sending.set(true);
    this.notice.set('');
    this.alerts
      .testWebhook()
      .pipe(timeout(10_000), takeUntilDestroyed(this.destroy))
      .subscribe({
        next: () => {
          this.sending.set(false);
          if (this.status()) this.status.set({ ...current, test: 'pending' });
          if (this.expanded) this.load();
        },
        error: (error) => {
          this.sending.set(false);
          this.notice.set(
            error.status === 429
              ? 'Test limit reached. Try again in a minute.'
              : 'Could not confirm the test request. Check delivery status.',
          );
          if (this.expanded) this.load();
        },
      });
  }
}
