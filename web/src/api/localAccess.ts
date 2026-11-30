import { request } from './client';

/** GET/PUT /api/local-access (SPEC §8.3): skip the login for a trusted LAN range. */
export interface LocalAccess {
  /** Lets a request from the trusted network on the LAN listener skip the login. */
  skipLogin: boolean;
  /** A single IP address (192.168.2.50) or CIDR range (192.168.2.0/24) in a private network. */
  trustedNetwork: string;
}

export function getLocalAccess(): Promise<LocalAccess> {
  return request<LocalAccess>('/api/local-access');
}

export function putLocalAccess(body: LocalAccess): Promise<LocalAccess> {
  return request<LocalAccess>('/api/local-access', { method: 'PUT', body });
}
