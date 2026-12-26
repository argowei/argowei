import { Routes } from '@angular/router';

import { authGuard, loginGuard, setupGuard } from './core/auth.guard';
import type { DeviceDetail } from './features/devices/device-detail';
import { pageTitle } from './page-titles';

const views: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'overview' },
  {
    path: 'overview',
    canActivate: [authGuard],
    loadComponent: () => import('./features/overview/overview').then((m) => m.Overview),
  },
  {
    path: 'devices',
    canActivate: [authGuard],
    loadComponent: () => import('./features/devices/device-list').then((m) => m.DeviceList),
  },
  {
    path: 'devices/:id',
    canActivate: [authGuard],
    canDeactivate: [(profile: DeviceDetail) => profile.canLeave()],
    loadComponent: () => import('./features/devices/device-detail').then((m) => m.DeviceDetail),
  },
  {
    path: 'alerts',
    canActivate: [authGuard],
    loadComponent: () => import('./features/alerts/alert-list').then((m) => m.AlertList),
  },
  {
    path: 'events',
    canActivate: [authGuard],
    loadComponent: () => import('./features/events/event-timeline').then((m) => m.EventTimeline),
  },
  {
    path: 'schedules',
    canActivate: [authGuard],
    loadComponent: () => import('./features/schedules/schedule-list').then((m) => m.ScheduleList),
  },
  {
    path: 'discovery',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/discovery/discovery-status').then((m) => m.DiscoveryStatus),
  },
  {
    path: 'topology',
    canActivate: [authGuard],
    loadComponent: () => import('./features/topology/topology').then((m) => m.Topology),
  },
  {
    path: 'login',
    canActivate: [loginGuard],
    loadComponent: () => import('./features/login/login').then((m) => m.Login),
  },
  {
    path: 'setup',
    canActivate: [setupGuard],
    loadComponent: () => import('./features/setup/setup').then((m) => m.Setup),
  },
  { path: '**', redirectTo: 'overview' },
];

export const routes: Routes = views.map((view) =>
  view.redirectTo === undefined ? { ...view, title: pageTitle(view.path ?? '') } : view,
);
