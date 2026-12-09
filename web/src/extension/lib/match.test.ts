import { describe, expect, it } from 'vitest';
import { newItemData, type VaultItem } from '../../lib/vault/types';
import { hostMatches, itemsForPage, pageHost, sameHost, search } from './match';
import { insecureOrigin, originPattern, serverOrigin } from './settings';

const item = (name: string, url?: string, username?: string): VaultItem => ({
  id: name, ownerId: 'u', version: 1, permission: 'owner', createdAt: '', updatedAt: '',
  data: newItemData({ name, url, username }),
});

describe('site matching', () => {
  it('matches the same host and its subdomains only', () => {
    expect(hostMatches('example.com', 'example.com')).toBe(true);
    expect(hostMatches('example.com', 'www.example.com')).toBe(true);
    expect(hostMatches('www.example.com', 'example.com')).toBe(true);
    expect(hostMatches('example.com', 'accounts.example.com')).toBe(true);
    expect(hostMatches('accounts.example.com', 'example.com')).toBe(false);
    expect(hostMatches('example.com', 'evil-example.com')).toBe(false);
    expect(hostMatches('example.com', 'example.com.evil.net')).toBe(false);
    expect(hostMatches('com', 'example.com')).toBe(false);
    expect(hostMatches('localhost', 'localhost')).toBe(true);
  });

  it('reads the page host from http(s) tabs only', () => {
    expect(pageHost('https://Accounts.Example.com:8443/login?x=1')).toBe('accounts.example.com');
    expect(pageHost('chrome://settings')).toBeNull();
    expect(pageHost('file:///etc/passwd')).toBeNull();
    expect(pageHost(undefined)).toBeNull();
  });

  it('lists items for the page, the closest first', () => {
    const items = [item('Other', 'https://other.org'), item('Main', 'example.com'), item('SSO', 'https://login.example.com/x'), item('No URL')];
    expect(itemsForPage(items, 'login.example.com').map((i) => i.data.name)).toEqual(['SSO', 'Main']);
    expect(itemsForPage(items, null)).toEqual([]);
  });

  it('searches name, username and URL with every word', () => {
    const items = [item('GitHub', 'github.com', 'octo'), item('GitLab', 'gitlab.com', 'fox'), item('Bank')];
    expect(search(items, 'git').map((i) => i.data.name)).toEqual(['GitHub', 'GitLab']);
    expect(search(items, 'git fox').map((i) => i.data.name)).toEqual(['GitLab']);
    expect(search(items, '').length).toBe(3);
  });
});

describe('same host', () => {
  it('is the host itself, www aside, never a subdomain or parent', () => {
    expect(sameHost('example.com', 'example.com')).toBe(true);
    expect(sameHost('www.example.com', 'example.com')).toBe(true);
    expect(sameHost('example.com', 'blog.example.com')).toBe(false);
    expect(sameHost('blog.example.com', 'example.com')).toBe(false);
    expect(sameHost('', 'example.com')).toBe(false);
  });
});

describe('server address', () => {
  it('keeps only scheme, host and port', () => {
    expect(serverOrigin('192.168.1.20:8080')).toBe('https://192.168.1.20:8080');
    expect(serverOrigin('vault.example.com')).toBe('https://vault.example.com');
    expect(serverOrigin('http://192.168.1.20:8080')).toBe('http://192.168.1.20:8080');
    expect(serverOrigin(' https://vault.home.arpa/some/path ')).toBe('https://vault.home.arpa');
    expect(serverOrigin('ftp://x')).toBeNull();
    expect(serverOrigin('javascript:alert(1)')).toBeNull();
    expect(serverOrigin('http://user:pw@host')).toBeNull();
    expect(serverOrigin('')).toBeNull();
  });
  it('calls http unsafe except to this computer', () => {
    expect(insecureOrigin('http://192.168.1.20:8080')).toBe(true);
    expect(insecureOrigin('http://vault.example.com')).toBe(true);
    expect(insecureOrigin('https://vault.example.com')).toBe(false);
    expect(insecureOrigin('http://localhost:8080')).toBe(false);
    expect(insecureOrigin('http://127.0.0.1:8080')).toBe(false);
    expect(insecureOrigin('http://[::1]:8080')).toBe(false);
  });
  it('asks for the host on any port', () => {
    expect(originPattern('http://192.168.1.20:8080')).toBe('http://192.168.1.20/*');
  });
});
