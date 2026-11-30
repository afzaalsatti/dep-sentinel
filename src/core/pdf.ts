import { deflateSync } from 'zlib';

/**
 * Minimal PDF 1.4 writer for text reports: wrapped paragraphs, filled boxes, rules and link annotations,
 * using the standard Helvetica/Courier fonts (no font embedding, no dependencies).
 * Text is limited to WinAnsi; anything else is transliterated or dropped (see `pdfText`).
 */

export type Font = 'R' | 'B' | 'M' | 'MB';
export type RGB = readonly [number, number, number];

export interface Run {
  text: string;
  font?: Font;
  color?: RGB;
  /** Vetted http(s) URL: the run becomes a clickable link. */
  url?: string;
}

export interface TextOptions {
  size?: number;
  font?: Font;
  color?: RGB;
  /** Extra left indent in points. */
  indent?: number;
  /** Line height as a multiple of the font size (default 1.35). */
  leading?: number;
  /** Right-align instead of left-align (single short lines only). */
  align?: 'left' | 'right';
}

export const hex = (h: string): RGB => [parseInt(h.slice(1, 3), 16) / 255, parseInt(h.slice(3, 5), 16) / 255, parseInt(h.slice(5, 7), 16) / 255];

const FONT_NAME: Record<Font, string> = { R: 'F1', B: 'F2', M: 'F3', MB: 'F4' };
const BASE_FONT: Record<Font, string> = { R: 'Helvetica', B: 'Helvetica-Bold', M: 'Courier', MB: 'Courier-Bold' };

// Advance widths (1/1000 em) for ASCII 32..126, from the Adobe Core 14 AFM files.
// prettier-ignore
const HELVETICA = [278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584];
// prettier-ignore
const HELVETICA_BOLD = [278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584];
/** Widths of the few WinAnsi characters above ASCII that `pdfText` keeps: bullet, en dash, middle dot. */
const HIGH: Record<string, number> = { '\x95': 350, '\x96': 556, '\xb7': 278 };

const REPLACE: Record<string, string> = {
  '–': '\x96', '—': '\x96', '•': '\x95', '·': '\xb7', '›': '>', '»': '>', '→': '->', '←': '<-', '…': '...', '‘': "'", '’': "'", '“': '"', '”': '"', '≥': '>=', '≤': '<=', '×': 'x', ' ': ' ', '\t': ' ',
};

/** Reduce a string to what the standard fonts can show: transliterate accents and punctuation, drop emoji and other symbols. */
export function pdfText(s: string): string {
  let out = '';
  for (const ch of s.normalize('NFKD').replace(/[̀-ͯ]/g, '')) {
    if (REPLACE[ch] !== undefined) out += REPLACE[ch];
    else if (ch >= ' ' && ch <= '~') out += ch;
    else if (ch === '\n' || ch === '\r') out += ' ';
    else if (/[←-⯿️‍]|[\ud800-\udfff]/.test(ch)) continue; // arrows, symbols, emoji
    else out += '?';
  }
  return out;
}

export function textWidth(s: string, font: Font, size: number): number {
  if (font === 'M' || font === 'MB') return s.length * 600 * size / 1000;
  const table = font === 'B' ? HELVETICA_BOLD : HELVETICA;
  let w = 0;
  for (const ch of s) {
    const c = ch.charCodeAt(0);
    w += c >= 32 && c <= 126 ? table[c - 32] : HIGH[ch] ?? 556;
  }
  return w * size / 1000;
}

const esc = (s: string) => s.replace(/[\\()]/g, (c) => `\\${c}`);
const num = (n: number) => (Math.round(n * 100) / 100).toString();
const rgb = (c: RGB) => c.map(num).join(' ');

interface Segment { text: string; font: Font; color: RGB; url?: string; x: number; w: number }
interface Link { x: number; y: number; w: number; h: number; url: string }
interface Page { ops: string[]; links: Link[] }

export class PdfDocument {
  readonly width = 595.28; // A4
  readonly height = 841.89;
  readonly margin = 48;
  /** Distance from the top of the page to the current baseline area. */
  y = 0;
  private readonly pages: Page[] = [];
  private readonly bottom: number;

  constructor(private readonly meta: { title: string; footer: string; created?: Date }) {
    this.bottom = this.height - this.margin - 14; // leave room for the footer
    this.addPage();
  }

  get contentWidth() {
    return this.width - 2 * this.margin;
  }

  private get page() {
    return this.pages[this.pages.length - 1];
  }

  addPage() {
    this.pages.push({ ops: [], links: [] });
    this.y = this.margin;
  }

  /** Start a new page unless `h` points still fit. */
  ensure(h: number) {
    if (this.y + h > this.bottom) this.addPage();
  }

  space(h: number) {
    this.y += h;
  }

  /** Filled rectangle; `y` is measured from the top of the page. */
  rect(x: number, y: number, w: number, h: number, fill: RGB) {
    this.page.ops.push(`${rgb(fill)} rg ${num(x)} ${num(this.height - y - h)} ${num(w)} ${num(h)} re f`);
  }

  rule(color: RGB = [0.85, 0.85, 0.85], width = 0.5) {
    const y = this.height - this.y;
    this.page.ops.push(`${rgb(color)} RG ${num(width)} w ${num(this.margin)} ${num(y)} m ${num(this.width - this.margin)} ${num(y)} l S`);
  }

  /** Lay out runs as a wrapped paragraph at the cursor and advance it. Returns the height used. */
  text(content: string | Run[], opts: TextOptions = {}): number {
    const size = opts.size ?? 10;
    const lineH = size * (opts.leading ?? 1.35);
    const indent = opts.indent ?? 0;
    const runs = typeof content === 'string' ? [{ text: content }] : content;
    const lines = this.wrap(runs, opts.font ?? 'R', opts.color ?? [0.13, 0.13, 0.13], size, this.contentWidth - indent);
    for (const line of lines) {
      this.ensure(lineH);
      const lineW = line.reduce((w, s) => Math.max(w, s.x + s.w), 0);
      const x0 = this.margin + indent + (opts.align === 'right' ? this.contentWidth - indent - lineW : 0);
      const baseline = this.y + size;
      this.drawLine(line, x0, baseline, size);
      this.y += lineH;
    }
    return lines.length * lineH;
  }

  /** Draw a single unwrapped line at an absolute position (top of the line box at `y`). */
  textAt(content: string | Run[], x: number, y: number, opts: TextOptions = {}) {
    const size = opts.size ?? 10;
    const runs = typeof content === 'string' ? [{ text: content }] : content;
    const line = this.wrap(runs, opts.font ?? 'R', opts.color ?? [0.13, 0.13, 0.13], size, Infinity)[0] ?? [];
    const lineW = line.reduce((w, s) => Math.max(w, s.x + s.w), 0);
    this.drawLine(line, opts.align === 'right' ? x - lineW : x, y + size, size);
  }

  private drawLine(line: Segment[], x0: number, baseline: number, size: number) {
    const parts: string[] = ['BT'];
    for (const s of line) {
      const y = this.height - baseline;
      parts.push(`/${FONT_NAME[s.font]} ${num(size)} Tf ${rgb(s.color)} rg 1 0 0 1 ${num(x0 + s.x)} ${num(y)} Tm (${esc(s.text)}) Tj`);
      if (s.url) this.page.links.push({ x: x0 + s.x, y: y - size * 0.25, w: s.w, h: size * 1.15, url: s.url });
    }
    parts.push('ET');
    if (line.length) this.page.ops.push(parts.join(' '));
  }

  private wrap(runs: Run[], font: Font, color: RGB, size: number, maxW: number): Segment[][] {
    const lines: Segment[][] = [];
    let line: Segment[] = [];
    let x = 0;
    const push = () => {
      while (line.length && /^\s+$/.test(line[line.length - 1].text)) line.pop();
      lines.push(line);
      line = [];
      x = 0;
    };
    const add = (text: string, r: Run) => {
      const f = r.font ?? font;
      const w = textWidth(text, f, size);
      const last = line[line.length - 1];
      if (last && last.font === f && last.color === (r.color ?? color) && last.url === r.url) {
        last.text += text;
        last.w += w;
      } else line.push({ text, font: f, color: r.color ?? color, url: r.url, x, w });
      x += w;
    };
    for (const r of runs) {
      const f = r.font ?? font;
      for (const token of pdfText(r.text).split(/(\s+)/)) {
        if (!token) continue;
        const blank = /^\s+$/.test(token);
        if (blank) {
          if (line.length) add(' ', r);
          continue;
        }
        const w = textWidth(token, f, size);
        if (x + w > maxW && line.length) push();
        if (w > maxW) {
          // A single word longer than the line (long URL, package path): break it by characters.
          let chunk = '';
          for (const ch of token) {
            if (x + textWidth(chunk + ch, f, size) > maxW && chunk) {
              add(chunk, r);
              push();
              chunk = '';
            }
            chunk += ch;
          }
          if (chunk) add(chunk, r);
          continue;
        }
        add(token, r);
      }
    }
    if (line.length || !lines.length) push();
    return lines;
  }

  /** Serialize to PDF bytes. */
  toBuffer(): Buffer {
    const objects: (string | Buffer)[] = [];
    const reserve = () => objects.push('');
    const set = (id: number, body: string | Buffer) => (objects[id - 1] = body);

    const catalogId = reserve();
    const pagesId = reserve();
    const fontIds = (['R', 'B', 'M', 'MB'] as Font[]).map((f) => {
      const id = reserve();
      set(id, `<< /Type /Font /Subtype /Type1 /BaseFont /${BASE_FONT[f]} /Encoding /WinAnsiEncoding >>`);
      return id;
    });
    const fontRes = (['R', 'B', 'M', 'MB'] as Font[]).map((f, i) => `/${FONT_NAME[f]} ${fontIds[i]} 0 R`).join(' ');
    const d = this.meta.created ?? new Date();
    const pdfDate = `D:${d.toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
    const infoId = reserve();
    set(infoId, `<< /Title (${esc(pdfText(this.meta.title))}) /Producer (DepSentinel) /CreationDate (${pdfDate}) >>`);

    const total = this.pages.length;
    const pageIds: number[] = [];
    this.pages.forEach((p, i) => {
      // Footer: drawn now that the page count is known.
      const fy = this.height - this.margin + 18;
      this.textAtPage(p, pdfText(this.meta.footer), this.margin, fy);
      const label = `Page ${i + 1} of ${total}`;
      this.textAtPage(p, label, this.width - this.margin - textWidth(label, 'R', 8), fy);

      const stream = deflateSync(Buffer.from(p.ops.join('\n'), 'latin1'));
      const contentId = reserve();
      set(contentId, Buffer.concat([Buffer.from(`<< /Length ${stream.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'), stream, Buffer.from('\nendstream', 'latin1')]));
      const annotIds = p.links.map((l) => {
        const id = reserve();
        set(id, `<< /Type /Annot /Subtype /Link /Rect [${num(l.x)} ${num(l.y)} ${num(l.x + l.w)} ${num(l.y + l.h)}] /Border [0 0 0] /A << /S /URI /URI (${esc(l.url)}) >> >>`);
        return id;
      });
      const pageId = reserve();
      pageIds.push(pageId);
      set(
        pageId,
        `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${num(this.width)} ${num(this.height)}] /Resources << /Font << ${fontRes} >> >> /Contents ${contentId} 0 R${annotIds.length ? ` /Annots [${annotIds.map((a) => `${a} 0 R`).join(' ')}]` : ''} >>`,
      );
    });
    set(pagesId, `<< /Type /Pages /Kids [${pageIds.map((p) => `${p} 0 R`).join(' ')}] /Count ${total} >>`);
    set(catalogId, `<< /Type /Catalog /Pages ${pagesId} 0 R >>`);

    const chunks: Buffer[] = [Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
    let offset = chunks[0].length;
    const offsets: number[] = [];
    objects.forEach((body, i) => {
      offsets.push(offset);
      const buf = Buffer.concat([Buffer.from(`${i + 1} 0 obj\n`, 'latin1'), typeof body === 'string' ? Buffer.from(body, 'latin1') : body, Buffer.from('\nendobj\n', 'latin1')]);
      chunks.push(buf);
      offset += buf.length;
    });
    const xref = [`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`, ...offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`)].join('');
    chunks.push(Buffer.from(`${xref}trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R /Info ${infoId} 0 R >>\nstartxref\n${offset}\n%%EOF\n`, 'latin1'));
    return Buffer.concat(chunks);
  }

  private textAtPage(p: Page, text: string, x: number, y: number) {
    p.ops.push(`BT /F1 8 Tf 0.45 0.45 0.45 rg 1 0 0 1 ${num(x)} ${num(this.height - y)} Tm (${esc(text)}) Tj ET`);
  }
}
