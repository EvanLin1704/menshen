import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';
import { LoginResponseSchema, SessionInfoSchema, TotpConfirmResponseSchema, TotpEnrollResponseSchema } from '@npc/shared';
import type { LoginRequest, PasswordChange, SetupRequest, TotpDisable, TotpVerifyRequest } from '@npc/shared';
import { ApiClient, NoContentSchema } from './api-client';
import { SessionStore } from './session.store';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly api = inject(ApiClient);
  readonly session = inject(SessionStore);
  private readonly router = inject(Router);

  async setup(input: SetupRequest): Promise<void> { this.session.set(await this.api.post('/setup', SessionInfoSchema, input, { authRedirect: false })); }
  async login(input: LoginRequest) {
    const result = await this.api.post('/auth/login', LoginResponseSchema, input, { authRedirect: false });
    if (result.kind === 'session') this.session.set(result.session);
    else this.session.clear();
    return result;
  }
  async verify(input: TotpVerifyRequest): Promise<void> { this.session.set(await this.api.post('/auth/totp', SessionInfoSchema, input, { authRedirect: false })); }
  async logout(): Promise<void> {
    await this.api.post('/auth/logout', NoContentSchema);
    this.session.clear();
    await this.router.navigateByUrl('/login');
  }
  changePassword(input: PasswordChange): Promise<undefined> { return this.api.post('/auth/password', NoContentSchema, input); }
  enroll() { return this.api.post('/auth/totp/enroll', TotpEnrollResponseSchema); }
  async confirm(code: string) {
    const result = await this.api.post('/auth/totp/confirm', TotpConfirmResponseSchema, { code });
    return result;
  }
  async disable(input: TotpDisable): Promise<void> { await this.api.post('/auth/totp/disable', NoContentSchema, input); await this.refresh(); }
  async refresh(): Promise<void> { this.session.set(await this.api.get('/session', SessionInfoSchema)); }
}
