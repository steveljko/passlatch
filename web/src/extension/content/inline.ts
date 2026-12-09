// The in-page script: a passlatch button in login fields, the menu it opens,
// and the "save this login?" bar after you sign in. It runs only when one of
// those is turned on in the extension's settings, and only in the top frame.
//
// It never sees vault data. The menu and the bar are extension pages in a
// frame, which the page cannot read; they fill and save themselves. What it
// does see is what you type into a login form, which it hands to the
// background script when you submit, for the bar to offer saving.
//
// Against clickjacking (a page tricking you into clicking the menu while it
// is hidden or covered): the frames sit in the browser's top layer, in a
// closed shadow root, styled with `all: initial !important`; a change to
// them by the page closes them; another top-layer element opening puts them
// back on top; and the menu asks this script before acting on a click, which
// refuses while the frame is transparent, transformed, filtered or moved in
// the last half second.
import { ext } from '../lib/browser';
import { isLoginField, readTyped, showsPasswordField } from '../lib/fields';
import type { CheckResult, FromPage, ToPage, Which } from '../lib/inline-messages';
import { loadSettings, serverOrigin } from '../lib/settings';

declare const __EXT_TEST__: boolean;

const ARM_MS = 500;
const MENU_WIDTH = 320;
const SAVE_WIDTH = 360;
const GAP = 4;

interface Frame {
  which: Which;
  host: HTMLDivElement;
  frame: HTMLIFrameElement;
  watch: MutationObserver;
  rect: { left: number; top: number; width: number; height: number };
  shown: boolean;
  stableSince: number;
}

const frames: Partial<Record<Which, Frame>> = {};
let icon: { host: HTMLDivElement; watch: MutationObserver } | null = null;
let field: HTMLInputElement | null = null;
let features = { menu: false, save: false };

const send = (m: FromPage) => ext.runtime.sendMessage(m).catch(() => undefined);

// ---- hosts: top layer, closed shadow root, no page styles -----------------

const BASE = 'all: initial !important; position: fixed !important; display: block !important; margin: 0 !important; padding: 0 !important; border: 0 !important; z-index: 2147483647 !important; overflow: visible !important; background: transparent !important; color-scheme: normal !important;';

function makeHost(parent: Element): { host: HTMLDivElement; root: ShadowRoot } {
  const host = document.createElement('div');
  host.setAttribute('popover', 'manual');
  host.setAttribute('style', BASE + ' width: 0 !important; height: 0 !important;');
  const root = host.attachShadow({ mode: __EXT_TEST__ ? 'open' : 'closed' });
  parent.appendChild(host);
  return { host, root };
}

/** The element to attach to: inside an open modal dialog the rest of the
 *  page is inert, so attach to that dialog. */
const parentFor = (el: Element | null): Element => el?.closest('dialog:modal') ?? document.documentElement;

function place(host: HTMLElement, watch: MutationObserver, r: { left: number; top: number; width: number; height: number }) {
  host.setAttribute(
    'style',
    `${BASE} left: ${Math.round(r.left)}px !important; top: ${Math.round(r.top)}px !important; width: ${Math.round(r.width)}px !important; height: ${Math.round(r.height)}px !important;`,
  );
  watch.takeRecords(); // our own change
}

/** Close a frame when the page touches its host. */
function guard(host: HTMLElement, onTamper: () => void): MutationObserver {
  const mo = new MutationObserver((records) => {
    if (records.length) onTamper();
  });
  mo.observe(host, { attributes: true });
  return mo;
}

function raise(host: HTMLElement) {
  if (!host.isConnected) return;
  try {
    if (host.matches(':popover-open')) host.hidePopover();
    host.showPopover();
  } catch {
    /* removed meanwhile */
  }
}

// ---- the button in the field ----------------------------------------------

/** A padlock, drawn with DOM calls (never HTML from strings). */
function lockIcon(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const el = <K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string>) => {
    const e = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    return e;
  };
  const svg = el('svg', { viewBox: '0 0 24 24', width: '16', height: '16', 'aria-hidden': 'true', fill: 'none', stroke: 'currentColor', 'stroke-width': '2.2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' });
  svg.append(el('rect', { x: '4', y: '10.5', width: '16', height: '10', rx: '2.5' }), el('path', { d: 'M8 10.5V8a4 4 0 0 1 8 0v2.5' }));
  return svg;
}

function showIcon(el: HTMLInputElement) {
  hideIcon();
  field = el;
  const { host, root } = makeHost(parentFor(el));
  const style = document.createElement('style');
  style.textContent = `button{all:initial;box-sizing:border-box;display:grid;place-items:center;width:22px;height:22px;border-radius:6px;cursor:pointer;color:#fff;background:#ff6a1a;box-shadow:0 1px 3px rgba(0,0,0,.25)}button:hover{filter:brightness(1.08)}button:focus-visible{outline:2px solid #ff6a1a;outline-offset:2px}`;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.title = 'passlatch';
  btn.setAttribute('aria-label', 'Open passlatch');
  btn.append(lockIcon());
  // Keep the focus in the field while clicking.
  btn.addEventListener('pointerdown', (e) => e.preventDefault());
  btn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopPropagation();
    if (frames.menu) closeFrame('menu');
    else if (field) openMenu(field);
  });
  root.append(style, btn);
  icon = { host, watch: guard(host, hideIcon) };
  raise(host);
  placeIcon();
}

function placeIcon() {
  if (!icon || !field) return;
  if (!field.isConnected || !isLoginField(field)) return hideIcon();
  const r = field.getBoundingClientRect();
  const size = 22;
  if (r.width < 60 || r.height < 18) return hideIcon();
  place(icon.host, icon.watch, { left: r.right - size - 6, top: r.top + (r.height - size) / 2, width: size, height: size });
}

function hideIcon() {
  if (!icon) return;
  icon.watch.disconnect();
  icon.host.remove();
  icon = null;
}

// ---- the menu and the save bar -------------------------------------------

function openFrame(which: Which, near: HTMLInputElement | null): Frame {
  closeFrame(which);
  const { host, root } = makeHost(parentFor(near));
  const frame = document.createElement('iframe');
  frame.title = which === 'menu' ? 'passlatch' : 'passlatch: save this login?';
  frame.setAttribute('style', 'all: initial; display: block; width: 100%; height: 100%; border: 0; border-radius: 12px; box-shadow: 0 8px 30px rgba(0,0,0,.28), 0 0 0 1px rgba(0,0,0,.08); background: transparent; color-scheme: normal;');
  frame.src = ext.runtime.getURL(`${which}.html`);
  root.append(frame);
  const f: Frame = {
    which,
    host,
    frame,
    watch: guard(host, () => closeFrame(which)),
    rect: { left: 0, top: 0, width: 0, height: 0 },
    shown: false,
    stableSince: Number.POSITIVE_INFINITY,
  };
  frames[which] = f;
  return f;
}

function openMenu(el: HTMLInputElement) {
  const f = openFrame('menu', el);
  f.rect.height = 120;
  f.shown = true;
  raise(f.host);
  placeFrame(f);
}

function placeFrame(f: Frame) {
  const vw = document.documentElement.clientWidth;
  const vh = document.documentElement.clientHeight;
  let r: Frame['rect'];
  if (f.which === 'menu') {
    if (!field?.isConnected) return closeFrame('menu');
    const fr = field.getBoundingClientRect();
    const width = Math.min(Math.max(fr.width, MENU_WIDTH), 380, vw - 16);
    const height = Math.min(f.rect.height, 340);
    const left = Math.min(Math.max(8, fr.left), vw - width - 8);
    const below = fr.bottom + GAP;
    const top = below + height <= vh - 8 || fr.top - GAP - height < 8 ? below : fr.top - GAP - height;
    r = { left, top, width, height };
  } else {
    const width = Math.min(SAVE_WIDTH, vw - 16);
    r = { left: vw - width - 12, top: 12, width, height: Math.min(f.rect.height, vh - 24) };
  }
  const moved = r.left !== f.rect.left || r.top !== f.rect.top || r.width !== f.rect.width || r.height !== f.rect.height;
  f.rect = r;
  if (!f.shown) return;
  place(f.host, f.watch, r);
  if (moved || !Number.isFinite(f.stableSince)) f.stableSince = performance.now();
}

function closeFrame(which: Which) {
  const f = frames[which];
  if (!f) return;
  f.watch.disconnect();
  f.host.remove();
  delete frames[which];
}

/** Whether a click on the frame can be trusted to be what you meant. */
function check(which: Which): CheckResult {
  const f = frames[which];
  if (!f || !f.shown || !f.host.isConnected) return { ok: false, reason: 'closed' };
  if (!f.host.matches(':popover-open') || document.fullscreenElement) return { ok: false, reason: 'covered' };
  for (const el of [f.host, document.documentElement]) {
    const cs = getComputedStyle(el);
    const plain =
      cs.opacity === '1' &&
      cs.visibility === 'visible' &&
      cs.display !== 'none' &&
      cs.filter === 'none' &&
      cs.clipPath === 'none' &&
      (cs.maskImage === 'none' || cs.maskImage === '') &&
      cs.mixBlendMode === 'normal' &&
      (el !== f.host || (cs.transform === 'none' && cs.scale === 'none' && cs.rotate === 'none' && cs.translate === 'none'));
    if (!plain) return { ok: false, reason: 'covered' };
  }
  const r = f.host.getBoundingClientRect();
  if (Math.abs(r.left - f.rect.left) > 1 || Math.abs(r.top - f.rect.top) > 1 || Math.abs(r.width - f.rect.width) > 1 || Math.abs(r.height - f.rect.height) > 1) {
    return { ok: false, reason: 'covered' };
  }
  if (performance.now() - f.stableSince < ARM_MS) return { ok: false, reason: 'wait' };
  return { ok: true };
}

// ---- noticing a submitted login --------------------------------------------

let lastSent = '';
let lastSentAt = 0;

function typed(from: Element | null) {
  if (!features.save) return;
  const t = readTyped(from);
  if (!t.password && !t.username) return;
  const key = `${t.username}\u0000${t.password}`;
  if (key === lastSent && Date.now() - lastSentAt < 2000) return;
  lastSent = key;
  lastSentAt = Date.now();
  void send({ type: 'inline-typed', username: t.username, password: t.password });
  // Pages that sign in without loading a new page: offer once it has
  // moved on (no password field showing any more).
  if (t.password) setTimeout(() => void offerSave(), 2500);
}

async function offerSave() {
  if (!features.save || frames.save || showsPasswordField()) return;
  const show = (await send({ type: 'inline-pending' })) as boolean | undefined;
  if (show && !frames.save) openFrame('save', null);
}

// ---- wiring ---------------------------------------------------------------

function onMessage(msg: ToPage, sender: chrome.runtime.MessageSender, reply: (r: unknown) => void): undefined {
  if (sender.id !== ext.runtime.id) return;
  const f = frames[msg.which];
  switch (msg.type) {
    case 'inline-size':
      if (f) {
        f.rect.height = Math.max(40, Math.min(msg.height, 600));
        placeFrame(f);
      }
      break;
    case 'inline-show':
      if (f && !f.shown) {
        f.shown = true;
        raise(f.host);
        placeFrame(f);
      }
      break;
    case 'inline-close':
      closeFrame(msg.which);
      if (msg.which === 'menu') field?.focus();
      break;
    case 'inline-check':
      reply(check(msg.which));
      break;
  }
  return undefined;
}

let queued = false;
function reposition() {
  if (queued) return;
  queued = true;
  requestAnimationFrame(() => {
    queued = false;
    placeIcon();
    for (const f of Object.values(frames)) placeFrame(f);
  });
}

/** Another element entered the top layer: put ours back above it. */
function onTopLayer(e: Event) {
  const t = e.target as Element | null;
  if (!t || t === icon?.host || Object.values(frames).some((f) => f.host === t)) return;
  for (const f of Object.values(frames)) {
    raise(f.host);
    f.stableSince = performance.now();
  }
  if (icon) raise(icon.host);
}

async function start() {
  const s = await loadSettings();
  // Not on the passlatch server's own pages: they have their own sign-in.
  if (s.server && serverOrigin(location.origin) === s.server) return;
  features = { menu: s.inlineMenu, save: s.saveLogins };
  if (!features.menu && !features.save) return;

  ext.runtime.onMessage.addListener(onMessage);

  if (features.menu) {
    document.addEventListener('focusin', (e) => {
      const t = e.composedPath()[0] ?? e.target;
      if (isLoginField(t) && t !== field) showIcon(t);
    }, true);
    document.addEventListener('focusout', (e) => {
      const t = e.target;
      setTimeout(() => {
        if (t === field && document.activeElement !== field && !frames.menu) {
          hideIcon();
          field = null;
        }
      }, 200);
    }, true);
    document.addEventListener('pointerdown', (e) => {
      const m = frames.menu;
      if (!m) return;
      const path = e.composedPath();
      if (!path.includes(m.host) && !path.includes(field as EventTarget) && !(icon && path.includes(icon.host))) closeFrame('menu');
    }, true);
    document.addEventListener('keydown', (e) => {
      if (!e.isTrusted || !frames.menu) return;
      if (e.key === 'Escape') closeFrame('menu');
      else if (e.key === 'ArrowDown' && e.target === field) {
        e.preventDefault();
        frames.menu.frame.focus();
      }
    }, true);
    if (isLoginField(document.activeElement)) showIcon(document.activeElement);
  }

  if (features.save) {
    document.addEventListener('submit', (e) => {
      if (e.isTrusted) typed(e.target as Element);
    }, true);
    document.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      const b = (e.target as Element | null)?.closest?.('button, input[type="submit"], input[type="button"], [role="button"]');
      if (b) typed(b);
    }, true);
    document.addEventListener('keydown', (e) => {
      if (e.isTrusted && e.key === 'Enter' && e.target instanceof HTMLInputElement) typed(e.target);
    }, true);
    void offerSave();
  }

  addEventListener('scroll', reposition, { capture: true, passive: true });
  addEventListener('resize', reposition, { passive: true });
  document.addEventListener('toggle', onTopLayer, true);
  document.addEventListener('fullscreenchange', () => closeFrame('menu'));
  // Modal dialogs opening (showModal sets the open attribute).
  new MutationObserver((records) => {
    for (const r of records) if (r.target instanceof HTMLDialogElement && r.target.open) onTopLayer({ target: r.target } as unknown as Event);
  }).observe(document.documentElement, { attributes: true, attributeFilter: ['open'], subtree: true });
}

void start();
