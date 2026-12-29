import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { SetupStatusSchema } from '@npc/shared';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient, ApiClientError, NoContentSchema, safeNext } from './api-client';
import { SessionStore } from './session.store';
import { sessionFixture } from './test-fixtures';
import { ToastService } from '../../ui/toast/toast.service';

afterEach(() => vi.unstubAllGlobals());
beforeEach(() => TestBed.configureTestingModule({ providers: [provideRouter([])] }));

describe('ApiClient', () => {
  it('sends same-origin JSON, a 15-second abort signal and CSRF only on unsafe methods', async () => {
    TestBed.inject(SessionStore).set(sessionFixture);
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(() => Promise.resolve(new Response(null, { status: 204 })));
    vi.stubGlobal('fetch', fetchMock);
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    const api = TestBed.inject(ApiClient);
    await api.get('/session', NoContentSchema);
    await api.post('/test', NoContentSchema, { name: 'Example' });
    await api.patch('/test', NoContentSchema, { name: 'Changed' });
    await api.delete('/test');
    expect(timeout).toHaveBeenCalledWith(15_000);
    fetchMock.mock.calls.forEach(([, init], i) => {
      expect(init?.credentials).toBe('same-origin'); expect(init?.redirect).toBe('error');
      const headers = new Headers(init?.headers);
      expect(headers.get('X-CSRF-Token')).toBe(i === 0 ? null : sessionFixture.csrfToken);
    });
    expect(fetchMock.mock.calls[1]?.[1]?.body).toBe(JSON.stringify({ name: 'Example' }));
    expect(fetchMock.mock.calls[3]?.[1]?.body).toBeUndefined();
  });
  it('uses a validated per-call timeout and passes its abort signal to fetch', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 204 })); vi.stubGlobal('fetch', fetchMock);
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    await TestBed.inject(ApiClient).post('/long-operation', NoContentSchema, undefined, { timeoutMs: 130_000 });
    expect(timeout).toHaveBeenCalledWith(130_000);
    expect(fetchMock.mock.calls[0]?.[1]?.signal).toBe(timeout.mock.results[0]?.value);
  });
  it.each([999, 600_001, 1_000.5, Number.NaN])('rejects an invalid timeout value %s before fetching', async timeoutMs => {
    const fetchMock = vi.fn<typeof fetch>(); vi.stubGlobal('fetch', fetchMock);
    await expect(TestBed.inject(ApiClient).get('/test', NoContentSchema, { timeoutMs })).rejects.toMatchObject({ code: 'client_request' });
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('omits CSRF on anonymous login', async () => {
    const mock = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 204 })); vi.stubGlobal('fetch', mock);
    await TestBed.inject(ApiClient).post('/auth/login', NoContentSchema, {});
    expect(new Headers(mock.mock.calls[0]?.[1]?.headers).has('X-CSRF-Token')).toBe(false);
  });
  it('clears the session on 401 and preserves the next route', async () => {
    const router = TestBed.inject(Router); vi.spyOn(router, 'url', 'get').mockReturnValue('/audit?page=2');
    const navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true);
    TestBed.inject(SessionStore).set(sessionFixture);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: { code: 'unauthenticated', message: 'Expired' } }, { status: 401 })));
    await expect(TestBed.inject(ApiClient).get('/session', SetupStatusSchema)).rejects.toMatchObject({ code: 'unauthenticated', status: 401 });
    expect(TestBed.inject(SessionStore).user()).toBeNull();
    expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: { next: '/audit?page=2' } });
  });
  it.each([403, 409])('routes setup_required by code (HTTP %s)', async status => {
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: { code: 'setup_required', message: 'Set up first' } }, { status })));
    await expect(TestBed.inject(ApiClient).get('/session', SetupStatusSchema)).rejects.toMatchObject({ code: 'setup_required' });
    expect(navigate).toHaveBeenCalledWith('/setup');
  });
  it('parses a validated error envelope and retains validation issues', async () => {
    const details = [{ path: ['email'], code: 'custom', message: 'Invalid email' }];
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: { code: 'validation', message: 'Invalid input', details } }, { status: 400 })));
    await expect(TestBed.inject(ApiClient).post('/users', SetupStatusSchema, {})).rejects.toMatchObject({ code: 'validation', details });
  });
  it('surfaces schema mismatch as a typed error and toast', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ required: 'yes' })));
    await expect(TestBed.inject(ApiClient).get('/setup/status', SetupStatusSchema)).rejects.toBeInstanceOf(ApiClientError);
    expect(TestBed.inject(ToastService).items().at(-1)?.message).toContain('API contract');
  });
  it.each([new Response('no JSON'), Response.json({ message: 'bad envelope' }, { status: 500 })])('rejects malformed responses', async response => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response));
    await expect(TestBed.inject(ApiClient).get('/test', SetupStatusSchema)).rejects.toMatchObject({ code: 'invalid_response' });
  });
  it('turns network/timeout failures into typed errors', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new DOMException('Timeout', 'TimeoutError')));
    let failure: unknown;
    try { await TestBed.inject(ApiClient).get('/test', SetupStatusSchema); } catch (error: unknown) { failure = error; }
    expect(failure).toMatchObject({ code: 'network' });
    if (failure instanceof Error) expect(failure.message).toContain('refresh before retrying');
  });
  it('bootstrap shares concurrent requests and ignores a response after logout', async () => {
    let resolve!: (value: Response) => void;
    vi.stubGlobal('fetch', vi.fn().mockImplementation(() => new Promise<Response>(r => { resolve = r; })));
    const store = TestBed.inject(SessionStore), api = TestBed.inject(ApiClient);
    const first = store.bootstrap(api), second = store.bootstrap(api);
    store.clear(); resolve(Response.json(sessionFixture)); await Promise.all([first, second]);
    expect(fetch).toHaveBeenCalledTimes(1); expect(store.user()).toBeNull();
  });
});

describe('safeNext', () => {
  it.each(['https://evil.test', '//evil.test', '/\\evil.test', '/login?next=/login', '/setup', '/\n/evil.test'])('rejects unsafe or looping next %s', next => expect(safeNext(next)).toBe('/dashboard'));
  it('allows a local route and query', () => expect(safeNext('/audit?page=2')).toBe('/audit?page=2'));
});
