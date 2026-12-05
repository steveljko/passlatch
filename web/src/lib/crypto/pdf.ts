// A minimal one-page PDF writer (PDF 1.4, standard fonts, WinAnsi text,
// filled rectangles and lines). Enough for the Emergency Kit, generated on
// the device without a PDF library.

export type Font = 'regular' | 'bold' | 'mono';
const FONT_NAMES: Record<Font, string> = { regular: 'F1', bold: 'F2', mono: 'F3' };

export class PdfPage {
  readonly width = 595.28; // A4 in points
  readonly height = 841.89;
  #ops: string[] = [];

  /** y is measured from the top of the page. */
  text(x: number, y: number, size: number, s: string, font: Font = 'regular', gray = 0): this {
    this.#ops.push(`BT ${gray} g /${FONT_NAMES[font]} ${size} Tf ${n(x)} ${n(this.height - y)} Td (${escape(s)}) Tj ET`);
    return this;
  }

  rect(x: number, y: number, w: number, h: number, gray = 0): this {
    this.#ops.push(`${gray} g ${n(x)} ${n(this.height - y - h)} ${n(w)} ${n(h)} re f`);
    return this;
  }

  strokeRect(x: number, y: number, w: number, h: number, gray = 0, width = 1): this {
    this.#ops.push(`${gray} G ${width} w ${n(x)} ${n(this.height - y - h)} ${n(w)} ${n(h)} re S`);
    return this;
  }

  line(x1: number, y1: number, x2: number, y2: number, gray = 0, width = 1): this {
    this.#ops.push(`${gray} G ${width} w ${n(x1)} ${n(this.height - y1)} m ${n(x2)} ${n(this.height - y2)} l S`);
    return this;
  }

  /** Draw a module matrix (QR code) with its top-left corner at x, y. */
  modules(x: number, y: number, matrix: boolean[][], cell: number): this {
    const parts: string[] = ['0 g'];
    matrix.forEach((row, r) =>
      row.forEach((on, c) => {
        if (on) parts.push(`${n(x + c * cell)} ${n(this.height - y - (r + 1) * cell)} ${n(cell)} ${n(cell)} re`);
      }),
    );
    parts.push('f');
    this.#ops.push(parts.join(' '));
    return this;
  }

  toBytes(title: string): Uint8Array {
    const content = this.#ops.join('\n');
    const objects = [
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${n(this.width)} ${n(this.height)}] ` +
        '/Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents 7 0 R >>',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>',
      `<< /Length ${content.length} >>\nstream\n${content}\nendstream`,
      `<< /Title (${escape(title)}) /Producer (passlatch) >>`,
    ];
    let out = '%PDF-1.4\n%\xe2\xe3\xcf\xd3\n';
    const offsets: number[] = [];
    objects.forEach((o, i) => {
      offsets.push(out.length);
      out += `${i + 1} 0 obj\n${o}\nendobj\n`;
    });
    const xref = out.length;
    out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (const off of offsets) out += `${String(off).padStart(10, '0')} 00000 n \n`;
    out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info ${objects.length} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
    const bytes = new Uint8Array(out.length);
    for (let i = 0; i < out.length; i++) bytes[i] = out.charCodeAt(i) & 0xff;
    return bytes;
  }
}

const n = (v: number) => (Math.round(v * 100) / 100).toString();

/** Escape for a PDF literal string; characters outside Latin-1 become "?". */
function escape(s: string): string {
  let out = '';
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (ch === '(' || ch === ')' || ch === '\\') out += '\\' + ch;
    else if (c < 32 || c > 255) out += '?';
    else out += ch;
  }
  return out;
}
