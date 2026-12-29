import type { Certificate } from '@npc/shared';

export function certificateCovers(certificate: Certificate, domains: string[]): boolean {
  return domains.length > 0 && domains.every(domain => certificate.domainNames.some(san => {
    if (san === domain) return true;
    return !domain.startsWith('*.') && san.startsWith('*.') && domain.endsWith(san.slice(1)) && domain.split('.').length === san.split('.').length;
  }));
}

