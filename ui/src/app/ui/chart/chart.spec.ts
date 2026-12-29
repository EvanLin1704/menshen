import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ChartComponent, areaPath, formatBytes, niceTicks } from './chart';
import type { ChartSeries } from './chart';

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
async function render() {
  await TestBed.configureTestingModule({ imports: [ChartComponent] }).compileComponents();
  const fixture = TestBed.createComponent(ChartComponent);
  fixture.componentRef.setInput('title', 'Errors and blocked');
  fixture.componentRef.setInput('times', ['2026-11-02T11:00:00Z', '2026-11-02T11:01:00Z', '2026-11-02T11:02:00Z']);
  const series: ChartSeries[] = [{ key: 's4xx', label: '4xx', slot: 1, values: [4, 8, 2] }, { key: 's5xx', label: '5xx', slot: 2, values: [1, 2, 2] }, { key: 'stopped', label: 'Stopped', slot: 3, values: [3, 5, 2] }];
  fixture.componentRef.setInput('series', series); await fixture.whenStable(); fixture.detectChanges(); return fixture;
}
describe('hand-written SVG chart', () => {
  it('has one rounded scale, a stable legend and separated direct labels, and toggles a complete table', async () => {
    const fixture = await render(), root = fixture.nativeElement as HTMLElement;
    expect(root.querySelectorAll('.legend li')).toHaveLength(3); expect(root.querySelectorAll('.end-label')).toHaveLength(3);
    expect(new Set([...root.querySelectorAll('.end-label')].map(label => label.getAttribute('y'))).size).toBe(3);
    expect(fixture.componentInstance.maximum()).toBe(8); expect(root.querySelectorAll('.grid')).toHaveLength(5);
    expect(root.querySelectorAll('.grid.baseline')).toHaveLength(1); expect(root.querySelector('.area')).toBeNull();
    const toggle = root.querySelector<HTMLButtonElement>('header button')!;
    expect(toggle.getAttribute('aria-pressed')).toBe('false'); toggle.click(); fixture.detectChanges();
    expect(toggle.textContent).toContain('Show chart'); expect(toggle.getAttribute('aria-pressed')).toBe('true'); expect(root.querySelectorAll('tbody tr')).toHaveLength(3);
    expect([...root.querySelectorAll('tbody tr')[1]!.querySelectorAll('td')].map(cell => cell.textContent?.trim())).toEqual(['8', '2', '5']);
  });
  it('supports keyboard navigation, a wide hover target, crosshair, point markers and tooltip', async () => {
    const fixture = await render(), root = fixture.nativeElement as HTMLElement;
    const first = root.querySelector<SVGElement>('[data-point="0"]')!;
    first.dispatchEvent(new FocusEvent('focus')); fixture.detectChanges();
    expect(root.querySelector('.tooltip')?.textContent).toContain('4xx: 4'); expect(root.querySelector('.crosshair')).not.toBeNull();
    expect(root.querySelectorAll('.marker')).toHaveLength(3);
    first.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })); fixture.detectChanges();
    expect(root.querySelector('.tooltip')?.textContent).toContain('4xx: 8');
    const hit = root.querySelector<SVGElement>('.hit')!;
    expect(Number(hit.getAttribute('width'))).toBeGreaterThan(2);
    hit.dispatchEvent(new MouseEvent('pointermove', { clientX: fixture.componentInstance.right() })); fixture.detectChanges();
    expect(root.querySelector('.tooltip')?.textContent).toContain('Stopped: 2');
    hit.dispatchEvent(new MouseEvent('pointerleave')); fixture.detectChanges();
    expect(root.querySelector('.crosshair')).toBeNull(); expect(root.querySelectorAll('.marker')).toHaveLength(0);
  });
  it('keeps the previous frame dimmed while loading, handles empty data, gaps and responsive widths', async () => {
    const disconnect = vi.fn(); let resize: (() => void) | undefined;
    vi.stubGlobal('ResizeObserver', class { constructor(callback: () => void) { resize = callback; } observe() {} disconnect = disconnect; });
    const fixture = await render(), root = fixture.nativeElement as HTMLElement;
    vi.spyOn(root, 'getBoundingClientRect').mockReturnValue({ width: 264 } as DOMRect); resize!(); fixture.detectChanges();
    expect(root.querySelector('svg.plot')?.getAttribute('viewBox')).toBe('0 0 264 212');
    expect(root.querySelectorAll('text.axis[text-anchor="start"], text.axis[text-anchor="end"]').length).toBeGreaterThanOrEqual(2);
    fixture.componentRef.setInput('loading', true); fixture.detectChanges();
    expect(root.querySelector('svg.plot')?.classList).toContain('busy'); expect(root.getAttribute('aria-busy')).toBe('true');
    fixture.componentRef.setInput('series', [{ key: 'requests', label: 'Requests', slot: 1, values: [null, null, null] }]); fixture.detectChanges();
    expect(root.textContent).toContain('Loading metrics');
    fixture.componentRef.setInput('loading', false); fixture.detectChanges();
    expect(root.textContent).toContain('No samples'); expect(root.getAttribute('aria-busy')).toBe('false');
    fixture.componentRef.setInput('series', [{ key: 'requests', label: 'Requests', slot: 1, values: [3, null, 4] }]); fixture.detectChanges();
    expect(root.querySelector('.series')?.getAttribute('d')?.match(/M/g)).toHaveLength(2);
    expect(root.querySelector('.area')?.getAttribute('d')?.match(/Z/g)).toHaveLength(2);
    expect(root.querySelector('.legend')).toBeNull(); expect(root.querySelector('.end-label')).toBeNull(); expect(root.querySelector('.endpoint')).not.toBeNull();
    fixture.destroy(); expect(disconnect).toHaveBeenCalled();
  });
  it('rounds axis steps, closes area runs at the baseline and formats bytes in decimal units', () => {
    expect(niceTicks(8, true)).toEqual([0, 2, 4, 6, 8]); expect(niceTicks(62, true)).toEqual([0, 20, 40, 60, 80]);
    expect(niceTicks(1, true)).toEqual([0, 1]); expect(niceTicks(0.8, false)).toEqual([0, 0.2, 0.4, 0.6, 0.8]);
    expect(areaPath([1, null, 2, 3], i => i, value => value, 10)).toBe('M0.00,10 L0.00,1.00 L0.00,10 Z M2.00,10 L2.00,2.00 L3.00,3.00 L3.00,10 Z');
    expect(formatBytes(512, 'en')).toBe('512 B'); expect(formatBytes(51_200, 'en')).toBe('51.2 kB'); expect(formatBytes(1_500_000, 'en')).toBe('1.5 MB'); expect(formatBytes(250_000_000, 'en')).toBe('250 MB');
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
