import { Component, computed, input } from '@angular/core';

import { ScanPort } from '../../core/scan.models';

/** The ports one scan found: open ones first, each with what runs there. */
@Component({
  selector: 'app-scan-ports',
  template: `
    @if (sorted().length) {
      <table class="compact ports">
        <caption>
          <strong>{{ openCount() }} open</strong>
          of
          {{
            sorted().length
          }}
          · ports reported individually by Nmap
        </caption>
        <thead>
          <tr>
            <th scope="col">Port</th>
            <th scope="col">State</th>
            <th scope="col">Service</th>
          </tr>
        </thead>
        <tbody>
          @for (port of sorted(); track port.protocol + port.port) {
            <tr
              [class.open]="port.state === 'open'"
              [class.uncertain]="port.state.includes('filtered')"
            >
              <td>
                <code>{{ port.port }}/{{ port.protocol }}</code>
              </td>
              <td>
                <span class="state">{{ port.state }}</span>
              </td>
              <td>{{ describe(port) }}</td>
            </tr>
          }
        </tbody>
      </table>
    } @else {
      <p class="muted">Nmap reported no individual port entries for this scan.</p>
    }
  `,
  styles: `
    caption {
      text-align: left;
      color: var(--muted);
      font-size: 0.79rem;
      padding-bottom: 0.6rem;
    }
    caption strong {
      color: var(--text);
    }
    .ports th,
    .ports td {
      padding: 0.42rem 0.6rem;
    }
    .ports thead th {
      font-size: 0.72rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }
    .ports tbody tr:hover {
      background: var(--bg-raised);
    }
    .ports th:first-child,
    .ports td:first-child {
      width: 7.5rem;
    }
    .ports th:nth-child(2),
    .ports td:nth-child(2) {
      width: 7rem;
    }
    @media (max-width: 480px) {
      .ports th:first-child,
      .ports td:first-child {
        width: 5.5rem;
      }
      .ports th:nth-child(2),
      .ports td:nth-child(2) {
        width: 4.5rem;
      }
    }
    .state {
      display: inline-block;
      padding: 0.05rem 0.5rem;
      border-radius: 1rem;
      background: var(--bg-raised);
      font-size: 0.74rem;
    }
    tr.open td:nth-child(2) {
      color: var(--live);
      font-weight: 600;
    }
    tr.open .state {
      background: var(--live-surface);
    }
    tr.uncertain td:nth-child(2) {
      color: var(--warn);
    }
    td {
      overflow-wrap: anywhere;
    }
  `,
})
export class ScanPorts {
  readonly ports = input.required<ScanPort[]>();

  protected readonly openCount = computed(
    () => this.ports().filter((p) => p.state === 'open').length,
  );

  protected readonly sorted = computed(() =>
    [...this.ports()].sort(
      (a, b) => Number(b.state === 'open') - Number(a.state === 'open') || a.port - b.port,
    ),
  );

  /** "http: SimpleHTTPServer 0.6 (Python 3.14)", or "—" when nothing is known. */
  protected describe(port: ScanPort): string {
    const software = [port.product, port.version].filter(Boolean).join(' ');
    const extra = port.extra_info ? ` (${port.extra_info})` : '';
    const text = [port.service, software ? software + extra : ''].filter(Boolean).join(': ');
    return text || '—';
  }
}
