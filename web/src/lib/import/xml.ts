// A small, strict-enough XML reader for KeePass files: elements,
// attributes, text, CDATA and the predefined and numeric entities. It
// ignores DTDs entirely, so there is no entity expansion to abuse.

export interface XmlNode {
  name: string;
  attrs: Record<string, string>;
  children: XmlNode[];
  text: string;
}

const ENT: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return ENT[e] ?? m;
  });
}

export function parseXml(src: string): XmlNode {
  const root: XmlNode = { name: '#document', attrs: {}, children: [], text: '' };
  const stack: XmlNode[] = [root];
  let i = 0;
  while (i < src.length) {
    const lt = src.indexOf('<', i);
    const top = stack[stack.length - 1]!;
    if (lt < 0) {
      top.text += decodeEntities(src.slice(i));
      break;
    }
    if (lt > i) top.text += decodeEntities(src.slice(i, lt));
    if (src.startsWith('<!--', lt)) {
      i = end(src, '-->', lt) + 3;
    } else if (src.startsWith('<![CDATA[', lt)) {
      const e = end(src, ']]>', lt);
      top.text += src.slice(lt + 9, e);
      i = e + 3;
    } else if (src.startsWith('<?', lt)) {
      i = end(src, '?>', lt) + 2;
    } else if (src.startsWith('<!', lt)) {
      i = end(src, '>', lt) + 1; // DOCTYPE: skipped, never processed
    } else if (src[lt + 1] === '/') {
      const e = end(src, '>', lt);
      const name = src.slice(lt + 2, e).trim();
      if (stack.length < 2 || top.name !== name) throw new Error(`Malformed XML near </${name}>`);
      stack.pop();
      i = e + 1;
    } else {
      const e = tagEnd(src, lt);
      let body = src.slice(lt + 1, e);
      const selfClose = body.endsWith('/');
      if (selfClose) body = body.slice(0, -1);
      const m = /^([^\s/>]+)/.exec(body);
      if (!m) throw new Error('Malformed XML tag');
      const node: XmlNode = { name: m[1]!, attrs: {}, children: [], text: '' };
      for (const a of body.slice(m[1]!.length).matchAll(/([^\s=]+)\s*=\s*("([^"]*)"|'([^']*)')/g)) node.attrs[a[1]!] = decodeEntities(a[3] ?? a[4] ?? '');
      top.children.push(node);
      if (!selfClose) stack.push(node);
      i = e + 1;
    }
  }
  if (stack.length !== 1) throw new Error('Malformed XML: unclosed elements');
  return root.children.length === 1 ? root.children[0]! : root;
}

function end(src: string, token: string, from: number): number {
  const e = src.indexOf(token, from);
  if (e < 0) throw new Error('Malformed XML');
  return e;
}

/** Find the closing '>' of a tag, skipping quoted attribute values. */
function tagEnd(src: string, from: number): number {
  let q: string | null = null;
  for (let i = from + 1; i < src.length; i++) {
    const c = src[i];
    if (q) {
      if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === '>') return i;
  }
  throw new Error('Malformed XML');
}
