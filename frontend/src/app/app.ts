import { NgTemplateOutlet } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import {
  Component,
  DestroyRef,
  ElementRef,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { takeUntilDestroyed, toObservable } from '@angular/core/rxjs-interop';
import { Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { EMPTY, catchError, map, of, switchMap, tap } from 'rxjs';

import { ALERT_POLL_MS, AlertsService } from './core/alerts.service';
import { API_BASE } from './core/api';
import { AuthService } from './core/auth.service';
import { poll } from './core/poll';
import { PageContent } from './page-content';

/** How often the top bar checks that the API is reachable. */
const HEALTH_POLL_MS = 30_000;

const SIDEBAR_PREFERENCE = 'argowei.sidebar.collapsed';
const MOBILE_NAVIGATION = '(max-width: 780px)';

interface HealthResponse {
  status: string;
}

/**
 * The shell: the top bar (navigation, open-alert badge, backend health,
 * sign out) while signed in, and the routed page.
 */
@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, NgTemplateOutlet, PageContent],
  template: `
    <div
      class="workspace"
      [class.signed-in]="username()"
      [class.sidebar-collapsed]="sidebarCollapsed()"
    >
      @if (username()) {
        <button type="button" class="skip-link" (click)="content.focus()">
          Skip to main content
        </button>
        <ng-template #navigation>
          <nav aria-label="Workspace">
            <span class="nav-group" aria-hidden="true">Network</span>
            <a
              routerLink="/overview"
              routerLinkActive="active"
              ariaCurrentWhenActive="page"
              title="Overview"
              (click)="closeMobileNavigation()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <rect x="3" y="3" width="7" height="7" rx="1.5" />
                <rect x="14" y="3" width="7" height="7" rx="1.5" />
                <rect x="3" y="14" width="7" height="7" rx="1.5" />
                <rect x="14" y="14" width="7" height="7" rx="1.5" /></svg
              ><span class="nav-label">Overview</span>
            </a>
            <a
              routerLink="/devices"
              routerLinkActive="active"
              ariaCurrentWhenActive="page"
              title="Devices"
              (click)="closeMobileNavigation()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <rect x="3" y="4" width="18" height="13" rx="2" />
                <path d="M8 21h8m-4-4v4" /></svg
              ><span class="nav-label">Devices</span>
            </a>
            <a
              routerLink="/topology"
              routerLinkActive="active"
              ariaCurrentWhenActive="page"
              title="Topology"
              (click)="closeMobileNavigation()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <circle cx="12" cy="5" r="2" />
                <circle cx="5" cy="18" r="2" />
                <circle cx="19" cy="18" r="2" />
                <path d="M12 7v5m-7 4v-4h14v4" /></svg
              ><span class="nav-label">Topology</span>
            </a>
            <a
              routerLink="/discovery"
              routerLinkActive="active"
              ariaCurrentWhenActive="page"
              title="Discovery"
              (click)="closeMobileNavigation()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <circle cx="12" cy="12" r="8" />
                <circle cx="12" cy="12" r="3" />
                <path d="m12 12 7-7" /></svg
              ><span class="nav-label">Discovery</span>
            </a>
            <span class="nav-group" aria-hidden="true">Monitoring</span>
            <a
              routerLink="/alerts"
              routerLinkActive="active"
              ariaCurrentWhenActive="page"
              title="Alerts"
              (click)="closeMobileNavigation()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path
                  d="M18 8a6 6 0 0 0-12 0c0 7-2 7-3 9h18c-1-2-3-2-3-9m-8 12a2 2 0 0 0 4 0"
                /></svg
              ><span class="nav-label">Alerts</span>
              @if (openAlerts() > 0) {
                <span class="badge" aria-hidden="true">{{ openAlerts() }}</span>
                <span class="visually-hidden">({{ openAlerts() }} open)</span>
              }
            </a>
            <a
              routerLink="/events"
              routerLinkActive="active"
              ariaCurrentWhenActive="page"
              title="Timeline"
              (click)="closeMobileNavigation()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <circle cx="12" cy="12" r="8" />
                <path d="M12 7v5l3 2" /></svg
              ><span class="nav-label">Timeline</span>
            </a>
            <a
              routerLink="/schedules"
              routerLinkActive="active"
              ariaCurrentWhenActive="page"
              title="Schedules"
              (click)="closeMobileNavigation()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <rect x="3" y="5" width="18" height="16" rx="2" />
                <path d="M7 3v4m10-4v4M3 10h18m-13 5h2m4 0h2" /></svg
              ><span class="nav-label">Schedules</span>
            </a>
          </nav>
        </ng-template>
        <ng-template #sessionControls>
          <div class="account">
            <div class="session">
              <span class="user" [title]="username()">{{ username() }}</span>
              <span
                class="health"
                [class.online]="backend() === 'connected'"
                [title]="'Backend: ' + backend()"
              >
                <span class="dot" aria-hidden="true"></span>
                <span class="visually-hidden">Backend </span>{{ backend() }}
              </span>
            </div>
            <button
              type="button"
              class="secondary sign-out"
              aria-label="Sign out"
              title="Sign out"
              (click)="logout()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M11 5H5v14h6m-2-7h11m-4-4 4 4-4 4" />
              </svg>
              <span>Sign out</span>
            </button>
          </div>
        </ng-template>
        <ng-template #brand>
          <a
            class="brand"
            routerLink="/overview"
            aria-label="Argowei"
            (click)="closeMobileNavigation()"
          >
            <img src="/argowei-owl.png" width="36" height="36" alt="" />
            <span>Argowei</span>
          </a>
        </ng-template>
        <aside class="sidebar" id="desktop-sidebar">
          <div class="sidebar-heading">
            <ng-container [ngTemplateOutlet]="brand" />
            <button
              type="button"
              class="icon-control sidebar-toggle"
              [attr.aria-label]="sidebarCollapsed() ? 'Expand sidebar' : 'Collapse sidebar'"
              [attr.title]="sidebarCollapsed() ? 'Expand sidebar' : 'Collapse sidebar'"
              [attr.aria-expanded]="!sidebarCollapsed()"
              aria-controls="desktop-navigation"
              (click)="toggleSidebar()"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <rect x="3" y="5" width="18" height="14" rx="2" />
                <path d="M9 5v14" />
              </svg>
            </button>
          </div>
          <div class="sidebar-content" id="desktop-navigation">
            <ng-container [ngTemplateOutlet]="navigation" />
          </div>
          <ng-container [ngTemplateOutlet]="sessionControls" />
        </aside>
        <header class="mobile-header">
          <button
            type="button"
            class="icon-control"
            aria-label="Open navigation"
            aria-haspopup="dialog"
            aria-controls="mobile-navigation"
            [attr.aria-expanded]="mobileNavigationOpen()"
            (click)="openMobileNavigation()"
          >
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16" /></svg>
          </button>
          <ng-container [ngTemplateOutlet]="brand" />
        </header>
        <dialog
          #mobileNavigation
          id="mobile-navigation"
          class="navigation-drawer"
          aria-label="Workspace navigation"
          (pointerup)="dismissMobileBackdrop($event)"
          (close)="mobileNavigationOpen.set(false)"
        >
          <div class="drawer-layout">
            <div class="sidebar-heading">
              <ng-container [ngTemplateOutlet]="brand" />
              <button
                type="button"
                class="icon-control"
                aria-label="Close navigation"
                autofocus
                (click)="closeMobileNavigation()"
              >
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 6 12 12M18 6 6 18" /></svg>
              </button>
            </div>
            <ng-container [ngTemplateOutlet]="navigation" />
            <ng-container [ngTemplateOutlet]="sessionControls" />
          </div>
        </dialog>
      }
      <main appPageContent #content="appPageContent">
        <router-outlet />
      </main>
    </div>
  `,
  styleUrl: './app.css',
})
export class App {
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  private readonly http = inject(HttpClient);
  private readonly alerts = inject(AlertsService);
  private readonly alertPollMs = inject(ALERT_POLL_MS);

  protected readonly backend = signal('checking…');

  protected readonly sidebarCollapsed = signal(readSidebarPreference());
  protected readonly mobileNavigationOpen = signal(false);
  private readonly mobileNavigation = viewChild<ElementRef<HTMLDialogElement>>('mobileNavigation');

  protected readonly username = computed(() => {
    const session = this.auth.session();
    return session?.kind === 'authenticated' ? session.username : null;
  });

  /** Alerts nobody has looked at yet, shown as a badge in the navigation. */
  protected readonly openAlerts = computed(() => this.alerts.status()?.open ?? 0);

  constructor() {
    const viewport = window.matchMedia(MOBILE_NAVIGATION);
    const onResize = (event: MediaQueryListEvent) => {
      if (!event.matches) this.closeMobileNavigation();
    };
    viewport.addEventListener('change', onResize);
    inject(DestroyRef).onDestroy(() => viewport.removeEventListener('change', onResize));
    poll(HEALTH_POLL_MS)
      .pipe(
        switchMap(() =>
          this.http.get<HealthResponse>(`${API_BASE}/health`).pipe(
            map(({ status }) => (status === 'ok' ? 'connected' : 'unknown')),
            catchError(() => of('unavailable')),
          ),
        ),
        takeUntilDestroyed(inject(DestroyRef)),
      )
      .subscribe((state) => this.backend.set(state));

    // Only ask for alerts while signed in; before that the API answers 401.
    // `username` turns into an observable so that signing in starts the loop
    // and signing out stops it: switchMap drops the old loop on every change.
    toObservable(this.username)
      .pipe(
        tap(() => this.alerts.status.set(null)),
        switchMap((name) =>
          name
            ? poll(this.alertPollMs).pipe(
                switchMap(() =>
                  this.alerts.loadStatus().pipe(
                    catchError(() => {
                      this.alerts.status.set(null);
                      return EMPTY;
                    }),
                  ),
                ),
              )
            : EMPTY,
        ),
        takeUntilDestroyed(inject(DestroyRef)),
      )
      .subscribe();
  }

  protected toggleSidebar(): void {
    this.sidebarCollapsed.update((collapsed) => !collapsed);
    try {
      localStorage.setItem(SIDEBAR_PREFERENCE, String(this.sidebarCollapsed()));
    } catch {
      // The sidebar still works when storage is disabled.
    }
  }

  protected openMobileNavigation(): void {
    const drawer = this.mobileNavigation()?.nativeElement;
    if (drawer && !drawer.open) {
      drawer.showModal();
      this.mobileNavigationOpen.set(true);
    }
  }

  protected closeMobileNavigation(): void {
    const drawer = this.mobileNavigation()?.nativeElement;
    if (drawer?.open) {
      drawer.close();
      this.mobileNavigationOpen.set(false);
    }
  }

  protected dismissMobileBackdrop(event: MouseEvent): void {
    const drawer = this.mobileNavigation()?.nativeElement;
    if (!drawer || event.target !== drawer) return;
    const rect = drawer.getBoundingClientRect();
    if (
      event.clientX > rect.right ||
      event.clientY > rect.bottom ||
      event.clientX < rect.left ||
      event.clientY < rect.top
    ) {
      this.closeMobileNavigation();
    }
  }

  protected logout(): void {
    this.closeMobileNavigation();
    const leave = () => void this.router.navigate(['/login']);
    // The session is gone either way; a failed request must not trap the user.
    this.auth.logout().subscribe({
      next: leave,
      error: () => {
        this.auth.markExpired();
        leave();
      },
    });
  }
}

function readSidebarPreference(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_PREFERENCE) === 'true';
  } catch {
    return false;
  }
}
