import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter } from '@angular/router';
import { afterEach, expect, it, vi } from 'vitest';
import { LoginComponent } from './login';
import { ToastService } from '../../ui/toast/toast.service';

afterEach(() => vi.unstubAllGlobals());
it('explains disabled passwordless sign-in and keeps the password fallback', async () => {
  const mock = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ error: { code: 'forbidden', message: 'Forbidden' } }, { status: 403 }));
  vi.stubGlobal('fetch', mock);
  await TestBed.configureTestingModule({ imports: [LoginComponent], providers: [provideRouter([]), { provide: ActivatedRoute, useValue: { snapshot: { queryParamMap: convertToParamMap({}) } } }] }).compileComponents();
  const fixture = TestBed.createComponent(LoginComponent); await fixture.whenStable();
  await fixture.componentInstance.usePasskey(); fixture.detectChanges();
  expect(fixture.componentInstance.state.error()).toBe('Passkey sign-in is disabled. Use your password.');
  expect(TestBed.inject(ToastService).items().map(item => item.message)).toEqual(['Passkey sign-in is disabled. Use your password.']);
  expect((fixture.nativeElement as HTMLElement).querySelector('#login-password')).not.toBeNull();
  expect(mock.mock.calls.map(call => call[0])).toEqual(['/api/v1/auth/passkeys/login/options']);
});
