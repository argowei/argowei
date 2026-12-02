import { HttpClient } from '@angular/common/http';
import { Component, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { EMPTY, Subject, catchError, exhaustMap, finalize, merge, of } from 'rxjs';

import { API_BASE } from '../../core/api';
import { describeApiError } from '../../core/api-error';
import { DiscoveryInterfaceStatus } from '../../core/discovery.models';
import { poll } from '../../core/poll';
import { TimeAgoPipe } from '../../shared/time-ago.pipe';

const REFRESH_MS = 30_000;
const REQUEST_TIMEOUT_MS = 10_000;

@Component({
  selector: 'app-discovery-status',
  imports: [TimeAgoPipe],
  template: `
    <header class="page-head">
      <div>
        <h1>Discovery</h1>
        <p class="page-description">Latest LAN discovery results by interface.</p>
      </div>
      <button type="button" class="secondary" [disabled]="busy()" (click)="refresh.next()">
        {{ busy() ? 'Refreshing…' : 'Refresh status' }}
      </button>
    </header>

    @if (error(); as message) {
      <p class="problem" role="alert">
        Could not load discovery status. {{ message }}
        @if (snapshot() !== null) {
          Showing the last loaded snapshot.
        }
      </p>
    }

    @if (snapshot(); as interfaces) {
      @if (interfaces.length === 0) {
        <div class="state">
          <p><strong>No discovery interfaces reported.</strong></p>
          <p class="muted">
            For scheduled discovery, set <code>ARGOWEI_DISCOVERY_INTERFACES</code> on the server.
          </p>
        </div>
      } @else {
        <ul class="interfaces">
          @for (entry of interfaces; track entry.interface) {
            <li class="interface">
              <header>
                <h2>{{ entry.interface }}</h2>
                @if (entry.consecutive_failures) {
                  <span class="problem">Latest scan failed</span>
                } @else if (entry.last_attempt_at) {
                  <span class="completed">Latest scan completed</span>
                } @else {
                  <span>Waiting for first scan</span>
                }
              </header>
              <dl>
                <div>
                  <dt>Last attempt</dt>
                  <dd>
                    @if (entry.last_attempt_at; as at) {
                      <time [attr.datetime]="at" [title]="at">{{ at | timeAgo }}</time>
                    } @else {
                      —
                    }
                  </dd>
                </div>
                <div>
                  <dt>Last success</dt>
                  <dd>
                    @if (entry.last_success_at; as at) {
                      <time [attr.datetime]="at" [title]="at">{{ at | timeAgo }}</time>
                    } @else {
                      —
                    }
                  </dd>
                </div>
                <div>
                  <dt>Hosts in last success</dt>
                  <dd>{{ entry.last_summary?.hosts_seen ?? '—' }}</dd>
                </div>
                <div>
                  <dt>Consecutive failures</dt>
                  <dd>{{ entry.consecutive_failures }}</dd>
                </div>
              </dl>
              @if (entry.last_error; as message) {
                <p class="problem">{{ message }}</p>
              }
            </li>
          }
        </ul>
      }
    } @else if (!error()) {
      <p role="status">Loading discovery status…</p>
    }
  `,
  styles: `
    .page-head,
    .interface header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.5rem 1rem;
    }
    .page-head {
      margin-bottom: 1rem;
    }
    .page-head h1 {
      margin: 0;
      font-size: 1.6rem;
    }
    .page-head p {
      margin: 0.25rem 0 0;
      color: var(--muted);
    }
    .interfaces {
      list-style: none;
      padding: 0;
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 24rem), 1fr));
      gap: 0.8rem;
    }
    .interface {
      border: 1px solid var(--border);
      border-radius: 0.8rem;
      background: var(--bg-card);
      padding: 1rem;
      overflow-wrap: anywhere;
    }
    .interface h2 {
      margin: 0;
      font-size: 1rem;
    }
    .interface dl {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 0.8rem;
      margin-bottom: 0;
    }
    .interface dt {
      color: var(--muted);
      font-size: 0.85rem;
    }
    .interface dd {
      margin: 0.25rem 0 0;
    }
    .problem {
      color: var(--danger);
    }
    .completed {
      color: var(--accent);
    }
  `,
})
export class DiscoveryStatus {
  private readonly http = inject(HttpClient);
  protected readonly snapshot = signal<DiscoveryInterfaceStatus[] | null>(null);
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly refresh = new Subject<void>();

  constructor() {
    merge(of(null), poll(REFRESH_MS, { immediate: false }), this.refresh)
      .pipe(
        exhaustMap(() => {
          this.busy.set(true);
          return this.http
            .get<DiscoveryInterfaceStatus[]>(`${API_BASE}/discovery/status`, {
              timeout: REQUEST_TIMEOUT_MS,
            })
            .pipe(
              catchError((error: unknown) => {
                this.error.set(describeApiError(error));
                return EMPTY;
              }),
              finalize(() => this.busy.set(false)),
            );
        }),
        takeUntilDestroyed(),
      )
      .subscribe((snapshot) => {
        this.snapshot.set(snapshot);
        this.error.set(null);
      });
  }
}
