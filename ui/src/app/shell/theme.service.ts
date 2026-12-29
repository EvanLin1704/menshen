import { DOCUMENT } from '@angular/common';
import { DestroyRef, Injectable, computed, effect, inject, signal } from '@angular/core';

type Theme = 'system' | 'light' | 'dark';

@Injectable({ providedIn: 'root' })
export class ThemeService {
  private readonly document = inject(DOCUMENT);
  private readonly media = this.document.defaultView?.matchMedia?.('(prefers-color-scheme: dark)');
  private readonly systemDark = signal(this.media?.matches ?? false);
  private readonly preference = signal<Theme>(this.readPreference());
  readonly dark = computed(() => this.preference() === 'dark' || (this.preference() === 'system' && this.systemDark()));

  constructor() {
    const update = (event: MediaQueryListEvent): void => this.systemDark.set(event.matches);
    this.media?.addEventListener('change', update);
    inject(DestroyRef).onDestroy(() => this.media?.removeEventListener('change', update));
    effect(() => {
      if (this.preference() === 'system') this.document.documentElement.removeAttribute('data-theme');
      else this.document.documentElement.setAttribute('data-theme', this.preference());
    });
  }

  private readPreference(): Theme {
    try { const value = this.document.defaultView?.localStorage.getItem('npc.theme'); return value === 'light' || value === 'dark' ? value : 'system'; }
    catch { return 'system'; }
  }
  toggle(): void {
    const next = this.dark() ? 'light' : 'dark';
    this.preference.set(next);
    try { this.document.defaultView?.localStorage.setItem('npc.theme', next); } catch { }
  }
}
