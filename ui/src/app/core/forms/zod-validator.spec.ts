import { FormControl, FormGroup } from '@angular/forms';
import { DomainName, Email, grammarMessages, HttpUrl, Name, Password, SetupRequestSchema } from '@npc/shared';
import { describe, expect, it } from 'vitest';
import { ApiClientError } from '../api/api-client';
import { fieldError, mapValidationErrors, punycodeDomain, punycodeUrl, zodValidator } from './zod-validator';

describe('zodValidator', () => {
  it('shares grammar messages and permits schema transforms', () => {
    const email = new FormControl('invalid', { nonNullable: true, validators: zodValidator(Email) });
    email.markAsTouched(); expect(fieldError(email)).toBe(grammarMessages.Email);
    email.setValue('operator@example.test'); expect(email.valid).toBe(true);
    const name = new FormControl(' Alice ', { validators: zodValidator(Name) }); expect(name.valid).toBe(true);
    expect(Name.parse(name.value)).toBe('Alice');
  });
  it('maps group paths to inline fields and server validation errors back onto controls', () => {
    const form = new FormGroup({ email: new FormControl('bad'), password: new FormControl('short') }, { validators: zodValidator(SetupRequestSchema.pick({ email: true, password: true })) });
    expect(fieldError(form, 'email')).toBe('');
    form.markAllAsTouched(); expect(fieldError(form, 'password')).toBe(grammarMessages.Password);
    mapValidationErrors(form, new ApiClientError('validation', 'Invalid', 400, [{ path: ['email'], message: 'Already registered' }, { path: ['unknown'], message: 'Ignored' }]));
    expect(fieldError(form, 'email')).toBe('Already registered');
    form.controls.email.setValue('a@example.test'); expect(fieldError(form, 'email')).toBe('');
  });
  it('maps nested server issue paths and handles malformed details safely', () => {
    const form = new FormGroup({ nested: new FormGroup({ value: new FormControl('') }) });
    mapValidationErrors(form, new ApiClientError('validation', 'Invalid', 400, [null, 'bad', { path: ['nested', 'value'] }]));
    expect(fieldError(form, 'nested.value')).toContain('server rejected');
    mapValidationErrors(form, new Error('Unrelated')); expect(form.invalid).toBe(true);
  });
  it('uses shared password policy', () => {
    const control = new FormControl('x'.repeat(12), { validators: zodValidator(Password) }); expect(control.valid).toBe(true);
    control.setValue('x'.repeat(129)); expect(control.invalid).toBe(true);
  });
  it('converts international domains and URL authorities before grammar validation', () => {
    expect(punycodeDomain('*.例子.測試')).toBe('*.xn--fsqu00a.xn--g6w251d');
    expect(DomainName.safeParse(punycodeDomain('例子.測試')).success).toBe(true);
    expect(punycodeUrl('https://例子.測試/a%2Fb?q=1')).toBe('https://xn--fsqu00a.xn--g6w251d/a%2Fb?q=1');
    expect(HttpUrl.safeParse(punycodeUrl('https://例子.測試/a')).success).toBe(true);
  });
  it.each(['http://user@example.test', 'http://127.1', 'http://example.test\\evil', 'http://example.test/#fragment'])('preserves invalid URL syntax for rejection: %s', input => {
    expect(HttpUrl.safeParse(punycodeUrl(input)).success).toBe(false);
  });
});
