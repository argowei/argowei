import { InjectionToken } from '@angular/core';

/** A simulator must label aggregate exports as synthetic as well as the UI. */
export const SYNTHETIC_DATA = new InjectionToken<boolean>('SYNTHETIC_DATA', {
  providedIn: 'root',
  factory: () => false,
});
