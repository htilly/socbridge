import express, { type Request, type Router } from 'express';
import { z } from 'zod';
import { describeUserAgent, DeviceLinks } from '../auth/device-link.js';
import { RequestLimiter } from '../auth/ratelimit.js';
import type { User } from '../config/schema.js';
import { auditEvent } from './audit-event.js';
import { currentUser, HttpError, requireFresh, type AppContext } from './context.js';

/**
 * Sign in a device that has no passkey with a code approved from a signed-in device (see DeviceLinks).
 *   new device:     POST /start → shows the code, POST /poll until approved, denied or expired
 *   signed-in user: POST /lookup → who asked, POST /approve (fresh passkey check) or /deny
 */

/** Codes one address may ask for per minute. */
const STARTS_PER_MINUTE = 10;
/** Codes one signed-in user may look up or answer per minute; a wrong code also counts as a failed attempt. */
const CHECKS_PER_MINUTE = 20;

const CodeBody = z.object({ code: z.string().min(1).max(32) });
const ApproveBody = z.object({ addPasskey: z.boolean().optional() });
const PollBody = z.object({ pollToken: z.string().min(16).max(128) });

function parse<T>(schema: z.ZodType<T>, value: unknown): T {
  const r = schema.safeParse(value);
  if (!r.success) throw new HttpError(400, r.error.issues.map((i) => i.message).join('; '));
  return r.data;
}

function clientKey(req: Request): string {
  return req.ip ?? 'unknown';
}

export function deviceLinkRouter(ctx: AppContext, links = new DeviceLinks()): Router {
  const router = express.Router();
  const starts = new RequestLimiter(STARTS_PER_MINUTE);
  const checks = new RequestLimiter(CHECKS_PER_MINUTE);

  const guard = (req: Request) => {
    if (ctx.authLimiter.isBlocked(clientKey(req))) throw new HttpError(429, 'Too many failed attempts; try again later');
  };

  /** The signed-in user's view of a code, or a refusal that counts against them. */
  const lookup = (req: Request, user: User) => {
    guard(req);
    if (!checks.take(user.id)) throw new HttpError(429, 'Too many codes tried; wait a minute');
    const { code } = parse(CodeBody, req.body);
    const link = links.find(code);
    if (!link) {
      ctx.authLimiter.fail(clientKey(req));
      throw new HttpError(404, 'No device is waiting with that code. Check it, or get a new code on the other device.');
    }
    return link;
  };

  // --- New device ----------------------------------------------------------
  router.post('/start', (req, res) => {
    guard(req);
    if (!starts.take(clientKey(req))) throw new HttpError(429, 'Too many codes requested; try again in a minute');
    if (ctx.setupToken() !== null) throw new HttpError(409, 'Finish setup first');
    const r = links.start({ ip: req.ip ?? 'unknown', userAgent: String(req.get('user-agent') ?? '').slice(0, 300) });
    res.json(r);
  });

  router.post('/poll', async (req, res) => {
    const { pollToken } = parse(PollBody, req.body);
    const r = links.poll(pollToken);
    if (r.status !== 'approved') {
      res.json(r.status === 'pending' ? { status: 'pending', expiresAt: r.expiresAt } : { status: r.status });
      return;
    }
    const user = ctx.store.get().users.find((u) => u.id === r.approval.userId);
    const passkey = user?.passkeys.find((p) => p.id === r.approval.passkeyId);
    // The approver could have been disabled, or removed the passkey, after approving.
    if (!user || user.disabled || !passkey) {
      res.json({ status: 'denied' });
      return;
    }
    ctx.sessions.createLinked(res, user.id, passkey.id, r.approval.addPasskey);
    await auditEvent(ctx, {
      by: user,
      action: 'auth.sign_in',
      text: 'User signed in with a code',
      access: 'read',
      details: { ip: req.ip, device: describeUserAgent(r.requester.userAgent), via: 'code' },
    });
    res.json({ status: 'approved' });
  });

  router.post('/cancel', (req, res) => {
    const { pollToken } = parse(PollBody, req.body);
    links.cancel(pollToken);
    res.json({ ok: true });
  });

  // --- Signed-in device ----------------------------------------------------
  router.post('/lookup', (req, res) => {
    const link = lookup(req, currentUser(res));
    res.json({
      code: link.code,
      device: describeUserAgent(link.requester.userAgent),
      ip: link.requester.ip,
      sameAddress: link.requester.ip === req.ip,
      createdAt: new Date(link.createdAt).toISOString(),
      expiresAt: new Date(link.expiresAt).toISOString(),
    });
  });

  router.post('/approve', requireFresh(ctx), async (req, res) => {
    const user = currentUser(res);
    const link = lookup(req, user);
    const addPasskey = parse(ApproveBody, req.body).addPasskey === true;
    const session = ctx.sessions.current(req);
    if (!session || session.userId !== user.id) throw new HttpError(401, 'Not signed in');
    if (!links.approve(link.code, { userId: user.id, passkeyId: session.passkeyId, addPasskey })) {
      throw new HttpError(404, 'The code expired; get a new one on the other device.');
    }
    await auditEvent(ctx, {
      by: user,
      action: 'auth.link.approve',
      text: 'Sign-in on another device approved',
      details: { ip: req.ip, device: describeUserAgent(link.requester.userAgent), deviceIp: link.requester.ip, addPasskey },
    });
    res.json({ ok: true });
  });

  router.post('/deny', async (req, res) => {
    const user = currentUser(res);
    const link = lookup(req, user);
    links.deny(link.code);
    await auditEvent(ctx, {
      by: user,
      action: 'auth.link.deny',
      text: 'Sign-in on another device refused',
      outcome: 'denied',
      details: { ip: req.ip, device: describeUserAgent(link.requester.userAgent), deviceIp: link.requester.ip },
    });
    res.json({ ok: true });
  });

  return router;
}
