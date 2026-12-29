import { DOCUMENT } from '@angular/common';
import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, afterNextRender, computed, effect, inject, signal, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { LiveSnapshotSchema, LiveTickSchema, SecurityStatusSchema } from '@npc/shared';
import type { LiveEvent } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ThemeService } from '../shell/theme.service';
import { IconComponent } from '../ui/icon/icon';
import { Globe, WorldDataSchema, prepareWorld } from './live/globe';
import type { GlobeColors } from './live/globe';
import { applyTick, emptyLiveState, fromSnapshot, intensities, pulseSize, requestRate, sumTotals, topCountries } from './live/live-state';
import type { LiveState } from './live/live-state';

type Connection = 'connecting' | 'live' | 'reconnecting' | 'closed';
const TARGET_KEY = 'npc.live.target';
const STREAM = '/api/v1/security/live';
const RECONNECT_MS = 10_000, RECONNECTING_NOTICE_MS = 5_000, ARCS_PER_TICK = 30, IDLE_SPIN = 4, IDLE_FRAME_MS = 60, BUSY_FRAME_MS = 30;
const connectionLabels: Readonly<Record<Connection, TranslationKey>> = {
  connecting: 'Connecting…', live: 'Live', reconnecting: 'Reconnecting…', closed: 'Disconnected',
};

@Component({
  selector: 'app-security-live-map', standalone: true, imports: [TranslatePipe, RouterLink, IconComponent],
  templateUrl: './live-map.html', styleUrl: './live-map.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecurityLiveMapComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient);
  private readonly theme = inject(ThemeService);
  private readonly document = inject(DOCUMENT);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly canvas = viewChild<ElementRef<HTMLCanvasElement>>('globe');
  readonly connectionLabels = connectionLabels;

  readonly state = signal<LiveState>(emptyLiveState);
  readonly connection = signal<Connection>('connecting');
  readonly received = signal(false);
  readonly worldError = signal(false);
  readonly codes = signal<readonly string[]>([]);
  readonly target = signal(this.readTarget());
  readonly hover = signal<{ x: number; y: number; country: string } | null>(null);
  readonly totals = computed(() => sumTotals(this.state().totals));
  readonly rate = computed(() => requestRate(this.state()));
  readonly top = computed(() => topCountries(this.state().totals, 5));
  readonly topMax = computed(() => Math.max(1, ...this.top().map(row => row.requests)));
  readonly countryOptions = computed(() => {
    this.i18n.language();
    return [...new Set([...this.codes(), this.target()])].map(code => ({ code, name: this.countryName(code) }))
      .sort((a, b) => a.name.localeCompare(b.name, this.i18n.locale()));
  });

  private globe: Globe | null = null;
  private source: EventSource | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  private noticeTimer: ReturnType<typeof setTimeout> | undefined;
  private frame = 0;
  private colors: GlobeColors | null = null;
  private size = { width: 0, height: 0 };
  private drag: { x: number; y: number; id: number } | null = null;
  private idleUntil = 0;
  private lastFrame = 0;
  private destroyed = false;
  private onScreen = true;
  private names: Intl.DisplayNames | null = null;
  private namesLanguage = '';

  constructor() {
    const destroyRef = inject(DestroyRef);
    effect(() => { this.theme.dark(); this.colors = null; this.schedule(); });
    effect(() => { const target = this.target(); if (this.globe) this.globe.target = target; });
    effect(() => { const totals = this.state().totals; if (this.globe) { this.globe.intensity = intensities(totals); this.schedule(); } });
    const visibility = () => { if (this.document.hidden) this.disconnect(); else if (!this.source) this.connect(); };
    this.document.addEventListener('visibilitychange', visibility);
    destroyRef.onDestroy(() => this.document.removeEventListener('visibilitychange', visibility));
    afterNextRender(() => {
      if (!this.document.hidden) this.connect();
      void this.loadWorld();
      const element = this.canvas()?.nativeElement.parentElement;
      const view = this.document.defaultView;
      if (element && view && 'ResizeObserver' in view) {
        const observer = new ResizeObserver(() => this.resize());
        observer.observe(element);
        destroyRef.onDestroy(() => observer.disconnect());
      }
      if (element && view && 'IntersectionObserver' in view) {
        const observer = new IntersectionObserver(entries => { this.onScreen = entries.at(-1)?.isIntersecting ?? true; this.schedule(); });
        observer.observe(element);
        destroyRef.onDestroy(() => observer.disconnect());
      }
      this.resize();
    });
    destroyRef.onDestroy(() => {
      this.destroyed = true;
      this.disconnect();
      if (this.frame) this.document.defaultView?.cancelAnimationFrame(this.frame);
    });
  }

  countryName(code: string): string {
    if (code === 'ZZ') return this.i18n.t('Unknown');
    const language = this.i18n.locale();
    try {
      if (!this.names || this.namesLanguage !== language) { this.names = new Intl.DisplayNames([language], { type: 'region' }); this.namesLanguage = language; }
      return this.names.of(code) ?? code;
    } catch { return code; }
  }
  time(event: LiveEvent): string | null { return this.i18n.date(event.at, { hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
  share(requests: number): number { return Math.max(2, Math.round(requests / this.topMax() * 100)); }

  setTarget(code: string): void {
    if (!/^[A-Z]{2}$/.test(code)) return;
    this.target.set(code);
    try { this.document.defaultView?.localStorage.setItem(TARGET_KEY, code); } catch { }
  }
  private readTarget(): string {
    try { const value = this.document.defaultView?.localStorage.getItem(TARGET_KEY); if (value && /^[A-Z]{2}$/.test(value)) return value; } catch { }
    return 'TW';
  }

  private connect(): void {
    const view = this.document.defaultView;
    if (this.destroyed || !view || typeof view.EventSource !== 'function') { this.connection.set('closed'); return; }
    this.disconnect();
    const source = new view.EventSource(STREAM);
    this.source = source;
    source.addEventListener('open', () => { clearTimeout(this.noticeTimer); this.connection.set('live'); });
    source.addEventListener('snapshot', event => this.onSnapshot(event as MessageEvent<string>));
    source.addEventListener('tick', event => this.onTick(event as MessageEvent<string>));
    source.addEventListener('error', () => {
      if (source !== this.source) return;
      if (source.readyState === view.EventSource.CLOSED) { this.closed(); return; }
      clearTimeout(this.noticeTimer);
      this.noticeTimer = setTimeout(() => { if (this.source === source && source.readyState !== view.EventSource.OPEN) this.connection.set('reconnecting'); }, RECONNECTING_NOTICE_MS);
    });
  }
  private disconnect(): void {
    this.source?.close(); this.source = null;
    clearTimeout(this.reconnectTimer); clearTimeout(this.noticeTimer);
  }
  private closed(): void {
    this.source?.close(); this.source = null; this.connection.set('closed');
    void this.api.get('/security/status', SecurityStatusSchema).catch(() => undefined);
    clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(() => this.connect(), RECONNECT_MS);
  }
  private parse(event: MessageEvent<string>): unknown {
    try { return JSON.parse(event.data) as unknown; } catch { return null; }
  }
  private onSnapshot(event: MessageEvent<string>): void {
    const parsed = LiveSnapshotSchema.safeParse(this.parse(event), { jitless: true });
    if (!parsed.success) return;
    this.connection.set('live'); this.received.set(true);
    this.state.set(fromSnapshot(parsed.data));
    this.schedule();
  }
  private onTick(event: MessageEvent<string>): void {
    const parsed = LiveTickSchema.safeParse(this.parse(event), { jitless: true });
    if (!parsed.success || !this.received()) return;
    this.connection.set('live');
    this.state.update(state => applyTick(state, parsed.data));
    const now = performance.now(), globe = this.globe;
    if (!globe) return;
    for (const delta of parsed.data.countries) if (delta.requests > 0 && delta.country !== 'ZZ') globe.addPulse(delta.country, pulseSize(delta), now);
    for (const event of parsed.data.events.slice(-ARCS_PER_TICK)) globe.addStopped(event.country, now);
    this.schedule();
  }

  private async loadWorld(): Promise<void> {
    try {
      const response = await fetch('/assets/world.json', { credentials: 'same-origin', redirect: 'error' });
      if (!response.ok) { this.worldError.set(true); return; }
      const world = prepareWorld(WorldDataSchema.parse(await response.json()));
      if (this.destroyed) return;
      const globe = new Globe(world);
      globe.target = this.target();
      globe.intensity = intensities(this.state().totals);
      globe.reducedMotion = this.document.defaultView?.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
      this.globe = globe;
      this.codes.set([...world.anchors.keys()]);
      this.resize();
      this.schedule();
    } catch { this.worldError.set(true); }
  }
  private resize(): void {
    const canvas = this.canvas()?.nativeElement, box = canvas?.parentElement;
    if (!canvas || !box) return;
    const ratio = Math.min(2, this.document.defaultView?.devicePixelRatio ?? 1);
    const width = box.clientWidth, height = box.clientHeight;
    if (!width || !height) return;
    this.size = { width, height };
    canvas.width = Math.round(width * ratio); canvas.height = Math.round(height * ratio);
    canvas.style.width = `${width}px`; canvas.style.height = `${height}px`;
    canvas.getContext('2d')?.setTransform(ratio, 0, 0, ratio, 0, 0);
    this.schedule();
  }
  private schedule(): void {
    const view = this.document.defaultView;
    if (!this.frame && view && this.globe && this.onScreen && !this.destroyed) this.frame = view.requestAnimationFrame(now => this.render(now));
  }
  private render(now: number): void {
    this.frame = 0;
    const globe = this.globe, context = this.canvas()?.nativeElement.getContext('2d');
    if (!globe || !context || !this.size.width) return;
    const spinning = !globe.reducedMotion && !this.drag && now > this.idleUntil;
    if (!this.drag && now - this.lastFrame < (globe.busy ? BUSY_FRAME_MS : spinning ? IDLE_FRAME_MS : 0)) { this.schedule(); return; }
    const elapsed = this.lastFrame ? Math.min(100, now - this.lastFrame) : 0;
    this.lastFrame = now;
    if (spinning) globe.turn(IDLE_SPIN * elapsed / 1000, 0);
    this.colors ??= this.readColors();
    globe.draw(context, this.size.width, this.size.height, now, this.colors);
    if (spinning || globe.busy || this.drag) this.schedule();
    else this.lastFrame = 0;
  }
  private readColors(): GlobeColors {
    const style = getComputedStyle(this.host.nativeElement), token = (name: string, fallback: string) => style.getPropertyValue(name).trim() || fallback;
    return {
      ocean: token('--color-primary-subtle', '#eaf1fe'), land: this.theme.dark() ? token('--color-hover', '#212d3b') : token('--color-surface', '#ffffff'), border: token('--color-border-strong', '#c9d3df'),
      graticule: token('--color-border', '#e0e6ee'), lit: token('--color-primary', '#2563eb'), stopped: token('--color-danger', '#c62838'),
      target: token('--color-text', '#0f1b2d'), halo: token('--color-subtle', '#f0f3f7'),
    };
  }

  pointerDown(event: PointerEvent): void {
    if (event.button !== 0) return;
    this.drag = { x: event.clientX, y: event.clientY, id: event.pointerId };
    (event.target as Element).setPointerCapture?.(event.pointerId);
    this.hover.set(null); this.schedule();
  }
  pointerMove(event: PointerEvent): void {
    const globe = this.globe;
    if (!globe) return;
    if (this.drag && this.drag.id === event.pointerId) {
      const r = globe.disc(this.size.width, this.size.height).r, scale = 90 / r;
      globe.turn(-(event.clientX - this.drag.x) * scale, (event.clientY - this.drag.y) * scale);
      this.drag = { ...this.drag, x: event.clientX, y: event.clientY };
      this.schedule(); return;
    }
    const box = (event.currentTarget as HTMLElement).getBoundingClientRect();
    const x = event.clientX - box.left, y = event.clientY - box.top;
    const country = globe.hit(x, y, this.size.width, this.size.height);
    this.hover.set(country ? { x, y, country } : null);
  }
  pointerUp(event: PointerEvent): void {
    if (this.drag?.id !== event.pointerId) return;
    this.drag = null; this.idleUntil = performance.now() + 3000; this.schedule();
  }
  key(event: KeyboardEvent): void {
    const steps: Readonly<Record<string, readonly [number, number]>> = { ArrowLeft: [-10, 0], ArrowRight: [10, 0], ArrowUp: [0, 10], ArrowDown: [0, -10] };
    const step = steps[event.key];
    if (!step || !this.globe) return;
    event.preventDefault();
    this.globe.turn(step[0], step[1]); this.idleUntil = performance.now() + 5000; this.schedule();
  }
  hoverTotals(country: string) { return this.state().totals.get(country) ?? { requests: 0, stopped: 0 }; }
}
