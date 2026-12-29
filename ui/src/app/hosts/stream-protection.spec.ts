import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { I18nService } from '../core/i18n/i18n';
import { createHostForm, hostBody, HostFormComponent, sourceLines } from './host-form';
import { HostListComponent } from './host-list';
import { mockFetch, pageOf, render, streamFixture } from './testing';

beforeEach(() => localStorage.setItem('npc.language', 'en'));
afterEach(() => { localStorage.removeItem('npc.language'); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const protectedStream = { ...streamFixture, allowedSources: ['203.0.113.10', '198.51.100.0/24'], crowdsecBans: true, geoMode: 'allow', geoCountries: ['TW'] };

describe('stream protection (S1)', () => {
  it('splits allowed sources on lines, commas and spaces', () => {
    expect(sourceLines(' 203.0.113.10\n198.51.100.0/24, 2001:db8::/32 \n\n')).toEqual(['203.0.113.10', '198.51.100.0/24', '2001:db8::/32']);
    expect(sourceLines('')).toEqual([]);
  });
  it('sends allowed sources, the ban switch and the country rule with the stream', () => {
    const form = createHostForm();
    form.patchValue({ incomingPort: 2222, forwardingHost: 'nas', forwardingPort: 22, allowedSources: '203.0.113.10\n198.51.100.0/24', crowdsecBans: false, geoMode: 'allow', geoCountries: ['TW'] });
    expect(hostBody('streams', form.getRawValue())).toMatchObject({ incomingPort: 2222, allowedSources: ['203.0.113.10', '198.51.100.0/24'], crowdsecBans: false, geoMode: 'allow', geoCountries: ['TW'] });
  });
  it('opens a stream with its Security tab: stored sources one per line, no HTTP-only sections', async () => {
    mockFetch(path => path === '/streams/1' ? Response.json(protectedStream) : undefined);
    const fixture = await render(HostFormComponent, 'streams', '1'), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(page.tabs().find(tab => tab.id === 'security')?.hidden).toBeFalsy();
    expect(root.querySelector<HTMLTextAreaElement>('#allowed-sources')?.value).toBe('203.0.113.10\n198.51.100.0/24');
    expect(page.form.controls.geoMode.value).toBe('allow');
    expect(root.querySelector('#waf-mode')).toBeNull(); expect(root.querySelector('#header-preset')).toBeNull();
    expect(root.textContent).toContain('A connection must pass every rule');
    expect(page.form.valid).toBe(true);
  });
  it('names the line of an invalid allowed source', async () => {
    mockFetch(); const fixture = await render(HostFormComponent, 'streams'), page = fixture.componentInstance;
    page.form.patchValue({ forwardingHost: '::1', incomingPort: 3306, allowedSources: '203.0.113.10\nnot-an-ip' });
    page.form.controls.allowedSources.markAsTouched(); fixture.detectChanges();
    expect(page.form.invalid).toBe(true);
    expect(fixture.debugElement.injector.get(I18nService).t(page.sourcesError())).toMatch(/^Line 2: /);
    page.form.patchValue({ allowedSources: '203.0.113.10' }); expect(page.form.valid).toBe(true);
  });
  it('badges protected streams in the list', async () => {
    mockFetch(path => path === '/streams' ? Response.json(pageOf([{ ...protectedStream, crowdsecBans: false }])) : undefined);
    const fixture = await render(HostListComponent, 'streams'), root = fixture.nativeElement as HTMLElement;
    const text = root.querySelector('tbody')?.textContent ?? '';
    expect(text).toContain('Allowed sources'); expect(text).toContain('Country rule'); expect(text).toContain('No CrowdSec bans');
  });
});
