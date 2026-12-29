import { Injectable, effect, inject, signal } from '@angular/core';
import { Title } from '@angular/platform-browser';
import { TitleStrategy } from '@angular/router';
import type { RouterStateSnapshot } from '@angular/router';
import type { Translation } from './i18n';
import { I18nService } from './i18n';

@Injectable()
export class TranslatedTitleStrategy extends TitleStrategy {
  private readonly i18n = inject(I18nService);
  private readonly title = inject(Title);
  private readonly source = signal<Translation>('Menshen');
  constructor() { super(); effect(() => {
    const title = this.i18n.t(this.source()), suffix = ' · Menshen';
    this.title.setTitle(title === 'Menshen' || title.endsWith(suffix) ? title : title + suffix);
  }); }
  override updateTitle(snapshot: RouterStateSnapshot): void {
    let route = snapshot.root;
    while (route.firstChild) route = route.firstChild;
    const dataTitle: unknown = route.data['title'];
    this.source.set(this.buildTitle(snapshot) ?? (typeof dataTitle === 'string' || (dataTitle && typeof dataTitle === 'object' && 'key' in dataTitle && 'params' in dataTitle) ? dataTitle as Translation : 'Menshen'));
  }
}
