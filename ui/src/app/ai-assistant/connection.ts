import { MCP_PATH } from '@npc/shared';

const serverName = 'menshen';
const tokenVariable = 'MENSHEN_MCP_TOKEN';

export function sendsTokenInClearText(page: Pick<Location, 'protocol' | 'hostname'>): boolean {
  if (page.protocol !== 'http:') return false;
  return page.hostname !== 'localhost' && !page.hostname.endsWith('.localhost') && page.hostname !== '[::1]' && !/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(page.hostname);
}

export function mcpAddress(page: Pick<Location, 'origin'>): string { return page.origin + MCP_PATH; }

export interface Connection {
  readonly claude: string;
  readonly codexVariable: string;
  readonly codex: string;
  readonly header: string;
}
export function connectionFor(address: string, token: string): Connection {
  const header = `Authorization: Bearer ${token}`;
  return {
    claude: `claude mcp add --transport http ${serverName} ${address} --header "${header}"`,
    codexVariable: `export ${tokenVariable}=${token}`,
    codex: `codex mcp add ${serverName} --url ${address} --bearer-token-env-var ${tokenVariable}`,
    header,
  };
}
