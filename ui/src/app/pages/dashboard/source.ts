import { signal } from '@angular/core';

export class Source<T> {
  readonly value = signal<T | null>(null);
  readonly busy = signal(false);
  readonly error = signal('');
  private request = 0;
  constructor(private readonly fetcher: () => Promise<T>) {}
  async load(): Promise<void> {
    const request = ++this.request;
    this.busy.set(true); this.error.set('');
    try {
      const value = await this.fetcher();
      if (request === this.request) this.value.set(value);
    } catch (error) {
      if (request === this.request) { this.value.set(null); this.error.set(error instanceof Error ? error.message : 'The data could not be loaded.'); }
    } finally {
      if (request === this.request) this.busy.set(false);
    }
  }
}
