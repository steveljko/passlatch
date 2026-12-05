// The Emergency Kit: a PDF made on the device with the email, server URL,
// Secret Key (as text and QR code) and a blank line for the master
// password. The QR code holds the same three values so sign-in on a new
// device can scan it.
import { encode } from 'uqr';
import { PdfPage } from './pdf';
import { normalizeSecretKeyInput } from './secretkey';

export interface KitData {
  email: string;
  serverUrl: string;
  secretKey: string;
  createdAt?: Date;
}

const KIT_SCHEME = 'passlatch-kit:';

export function kitQrText(k: KitData): string {
  const q = new URLSearchParams({ v: '1', url: k.serverUrl, email: k.email, sk: k.secretKey });
  return `${KIT_SCHEME}?${q.toString()}`;
}

export function parseKitQr(text: string): Omit<KitData, 'createdAt'> | null {
  if (!text.startsWith(KIT_SCHEME + '?')) {
    // A bare Secret Key is fine too.
    const s = normalizeSecretKeyInput(text);
    return s.length === 30 ? { email: '', serverUrl: '', secretKey: text.trim() } : null;
  }
  const q = new URLSearchParams(text.slice(KIT_SCHEME.length + 1));
  const sk = q.get('sk');
  if (q.get('v') !== '1' || !sk) return null;
  return { email: q.get('email') ?? '', serverUrl: q.get('url') ?? '', secretKey: sk };
}

export function qrMatrix(text: string): boolean[][] {
  return encode(text, { ecc: 'M', border: 0 }).data;
}

export function emergencyKitPdf(k: KitData): Uint8Array {
  const p = new PdfPage();
  const left = 56;
  const right = p.width - 56;
  const created = (k.createdAt ?? new Date()).toISOString().slice(0, 10);

  p.rect(0, 0, p.width, 8, 0.15);
  p.text(left, 72, 28, 'passlatch', 'bold');
  p.text(left, 100, 16, 'Emergency Kit', 'bold', 0.25);
  p.text(left, 122, 10, `Created ${created}. Print it or keep it somewhere safe and offline.`, 'regular', 0.4);
  p.line(left, 140, right, 140, 0.85);

  const label = (y: number, s: string) => p.text(left, y, 9, s.toUpperCase(), 'bold', 0.45);
  label(172, 'Sign-in address');
  p.text(left, 192, 13, k.email);
  label(224, 'Server');
  p.text(left, 244, 13, k.serverUrl);

  label(276, 'Secret Key');
  p.strokeRect(left, 286, right - left, 46, 0.8, 1);
  p.text(left + 14, 315, 15, k.secretKey, 'mono');

  label(368, 'Master password');
  p.line(left, 412, right, 412, 0.3, 0.8);
  p.text(left, 428, 9, 'Write it here only if this paper will be kept somewhere safe.', 'regular', 0.45);

  const matrix = qrMatrix(kitQrText(k));
  const cell = 132 / matrix.length;
  p.modules(right - 132, 466, matrix, cell);
  p.text(left, 480, 11, 'Signing in on a new device', 'bold');
  const lines = [
    'Open the server address, enter your email, then type the',
    'Secret Key or scan this QR code, then your master password.',
    '',
    'Both the Secret Key and the master password are needed to',
    'decrypt your vault. Nobody, not even the server admin, can',
    'recover them for you. If you lose both this kit and every',
    'signed-in device, your data cannot be recovered.',
  ];
  lines.forEach((l, i) => p.text(left, 500 + i * 15, 10, l, 'regular', 0.25));

  p.line(left, 780, right, 780, 0.85);
  p.text(left, 798, 8, 'Keep this kit private. Anyone with it and your master password can open your vault.', 'regular', 0.5);
  return p.toBytes('passlatch Emergency Kit');
}
