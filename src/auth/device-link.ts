import { randomInt } from 'node:crypto';
import { randomToken, sha256Hex } from './secrets.js';

/**
 * Sign-in with a code, for a device that has no passkey and cannot reach one over the QR code / Bluetooth
 * route. The new device asks for a short code and shows it; the user types it on a device where they are
 * already signed in, sees which browser and address asked, and approves with a fresh passkey check there.
 * The new device, polling with a secret only it holds, then gets a session for that user.
 *
 * The code travels from the new device to the trusted one, never the other way: a code that leaks is
 * useless without the poll secret, and approving one shows who asked for it.
 *
 * In memory, like sessions: a restart drops pending codes.
 */

/** No 0/O, 1/I/L: easy to read aloud and to type. 31 symbols, so 8 of them carry almost 40 bits. */
const ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
const CODE_LEN = 8;
export const LINK_TTL_MS = 5 * 60 * 1000;
const MAX_LINKS = 500;

export interface LinkRequester {
  ip: string;
  userAgent: string;
}

export interface LinkApproval {
  userId: string;
  /** The approving session's passkey: removing it ends the linked session too. */
  passkeyId: string;
  /** The approving session's last passkey check, carried over so the new device can add its own passkey right away. */
  verifiedAt: number;
}

interface Link {
  code: string;
  pollHash: string;
  expires: number;
  createdAt: number;
  requester: LinkRequester;
  state: { kind: 'pending' } | { kind: 'approved'; approval: LinkApproval } | { kind: 'denied' };
}

export type PollResult =
  | { status: 'pending'; expiresAt: number }
  | { status: 'approved'; approval: LinkApproval; requester: LinkRequester }
  | { status: 'denied' }
  | { status: 'expired' };

/** Upper case, no separators: `abcd-efgh` and `ABCD EFGH` are the same code. */
export function normaliseCode(input: string): string {
  return input.toUpperCase().replace(/[^0-9A-Z]/g, '');
}

export function formatCode(code: string): string {
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

export class DeviceLinks {
  /** Keyed by the hash of the code. */
  private links = new Map<string, Link>();
  /** Poll-secret hash → code hash. */
  private byPoll = new Map<string, string>();

  constructor() {
    setInterval(() => this.sweep(), 60_000).unref();
  }

  start(requester: LinkRequester): { code: string; pollToken: string; expiresAt: number } {
    this.sweep();
    while (this.links.size >= MAX_LINKS) this.remove(this.links.keys().next().value!);
    let code = '';
    do {
      code = Array.from({ length: CODE_LEN }, () => ALPHABET[randomInt(ALPHABET.length)]).join('');
    } while (this.links.has(sha256Hex(code)));
    const pollToken = randomToken(32);
    const now = Date.now();
    const link: Link = { code, pollHash: sha256Hex(pollToken), expires: now + LINK_TTL_MS, createdAt: now, requester, state: { kind: 'pending' } };
    this.links.set(sha256Hex(code), link);
    this.byPoll.set(link.pollHash, sha256Hex(code));
    return { code: formatCode(code), pollToken, expiresAt: link.expires };
  }

  /** A pending, unexpired link for the typed code, as the approver may see it. */
  find(input: string): { code: string; requester: LinkRequester; createdAt: number; expiresAt: number } | null {
    const link = this.live(input);
    return link ? { code: formatCode(link.code), requester: link.requester, createdAt: link.createdAt, expiresAt: link.expires } : null;
  }

  approve(input: string, approval: LinkApproval): boolean {
    const link = this.live(input);
    if (!link) return false;
    link.state = { kind: 'approved', approval };
    return true;
  }

  deny(input: string): boolean {
    const link = this.live(input);
    if (!link) return false;
    link.state = { kind: 'denied' };
    return true;
  }

  /** The waiting device asks how it went. An answer other than pending is given once: the link is then gone. */
  poll(pollToken: string): PollResult {
    const key = this.byPoll.get(sha256Hex(pollToken));
    const link = key ? this.links.get(key) : undefined;
    if (!key || !link || link.expires <= Date.now()) {
      if (key) this.remove(key);
      return { status: 'expired' };
    }
    if (link.state.kind === 'pending') return { status: 'pending', expiresAt: link.expires };
    this.remove(key);
    if (link.state.kind === 'denied') return { status: 'denied' };
    return { status: 'approved', approval: link.state.approval, requester: link.requester };
  }

  /** The waiting device gave up. */
  cancel(pollToken: string): void {
    const key = this.byPoll.get(sha256Hex(pollToken));
    if (key) this.remove(key);
  }

  private live(input: string): Link | null {
    const code = normaliseCode(input);
    if (code.length !== CODE_LEN) return null;
    const link = this.links.get(sha256Hex(code));
    if (!link || link.expires <= Date.now() || link.state.kind !== 'pending') return null;
    return link;
  }

  private remove(key: string): void {
    const link = this.links.get(key);
    if (link) this.byPoll.delete(link.pollHash);
    this.links.delete(key);
  }

  private sweep(): void {
    const now = Date.now();
    for (const [k, l] of this.links) if (l.expires <= now) this.remove(k);
  }
}

/** "Edge on Windows", "Safari on iPhone": enough for the approver to recognise the device in front of them. */
export function describeUserAgent(ua: string): string {
  const browser = /Edg\//.test(ua)
    ? 'Edge'
    : /OPR\/|Opera/.test(ua)
      ? 'Opera'
      : /Firefox\/|FxiOS/.test(ua)
        ? 'Firefox'
        : /Chrome\/|CriOS/.test(ua)
          ? 'Chrome'
          : /Safari\//.test(ua)
            ? 'Safari'
            : 'A browser';
  const os = /iPhone/.test(ua)
    ? 'iPhone'
    : /iPad/.test(ua)
      ? 'iPad'
      : /Android/.test(ua)
        ? 'Android'
        : /Windows/.test(ua)
          ? 'Windows'
          : /Mac OS X|Macintosh/.test(ua)
            ? 'Mac'
            : /CrOS/.test(ua)
              ? 'ChromeOS'
              : /Linux/.test(ua)
                ? 'Linux'
                : '';
  return os ? `${browser} on ${os}` : browser;
}
