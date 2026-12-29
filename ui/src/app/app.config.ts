import { provideBrowserGlobalErrorListeners, provideZonelessChangeDetection } from '@angular/core';
import type { ApplicationConfig } from '@angular/core';
import { provideRouter, withInMemoryScrolling } from '@angular/router';
import { TitleStrategy } from '@angular/router';
import { TranslatedTitleStrategy } from './core/i18n/title';
import { routes } from './app.routes';

export const appConfig: ApplicationConfig = {
  providers: [
    { provide: TitleStrategy, useClass: TranslatedTitleStrategy },
    provideBrowserGlobalErrorListeners(),
    provideZonelessChangeDetection(),
    provideRouter(routes, withInMemoryScrolling({ scrollPositionRestoration: 'enabled' })),
  ],
};
