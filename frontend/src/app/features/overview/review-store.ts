import { Injectable, inject } from '@angular/core';
import { AuthService } from '../../core/auth.service';

export interface Checkpoint {
  cursor: string;
  at: string;
}

/** One position per signed-in user on this origin. Never store event payloads. */
@Injectable({ providedIn: 'root' })
export class ReviewStore {
  private readonly auth = inject(AuthService);

  private key(): string {
    const session = this.auth.session();
    if (session?.kind !== 'authenticated') throw new Error('Review requires a session');
    return 'argowei.review.v1.' + session.username;
  }

  read(): Checkpoint | null {
    const raw = localStorage.getItem(this.key());
    if (!raw) return null;
    try {
      const value = JSON.parse(raw);
      if (
        typeof value?.cursor === 'string' &&
        value.cursor.trim() &&
        typeof value.at === 'string' &&
        Number.isFinite(Date.parse(value.at))
      ) {
        return { cursor: value.cursor, at: value.at };
      }
    } catch {
      // A damaged entry must not hide changes or prevent a fresh start.
    }
    return null;
  }

  write(value: Checkpoint | null): void {
    if (value) localStorage.setItem(this.key(), JSON.stringify(value));
    else localStorage.removeItem(this.key());
  }
}
