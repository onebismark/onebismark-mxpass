// Safe Markdown for entry notes (KeeWeb renders notes as Markdown too).
// Builds DOM nodes directly (no innerHTML), so notes from an untrusted database can't inject
// script or styles. Supports: headings, bold, italic, strike, inline code, code blocks,
// bullet/numbered lists, task lists, quotes, horizontal rules and http(s)/mailto links.
import { h, raw } from './dom.js';

function inline(text, onLink) {
  const out = [];
  // tokens: `code`, **bold**, *em*/_em_, ~~strike~~, [label](url), bare URLs
  const re = /(`[^`]+`)|(\*\*[^*]+\*\*|__[^_]+__)|(~~[^~]+~~)|(\*[^*\s][^*]*\*|_[^_\s][^_]*_)|(\[[^\]]+\]\([^)\s]+\))|(https?:\/\/[^\s<>()]+[^\s<>().,;:!?'"])/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(raw(text.slice(last, m.index)));
    const t = m[0];
    if (m[1]) out.push(h('code', null, raw(t.slice(1, -1))));
    else if (m[2]) out.push(h('strong', null, ...inline(t.slice(2, -2), onLink)));
    else if (m[3]) out.push(h('del', null, ...inline(t.slice(2, -2), onLink)));
    else if (m[4]) out.push(h('em', null, ...inline(t.slice(1, -1), onLink)));
    else if (m[5] || m[6]) {
      const label = m[5] ? t.slice(1, t.indexOf('](')) : t;
      const url = m[5] ? t.slice(t.indexOf('](') + 2, -1) : t;
      if (/^(https?:|mailto:)/i.test(url)) {
        out.push(h('a', { href: url, rel: 'noopener noreferrer', onclick: (e) => { e.preventDefault(); onLink?.(url); } }, raw(label)));
      } else out.push(label);
    }
    last = m.index + t.length;
  }
  if (last < text.length) out.push(raw(text.slice(last)));
  return out;
}

export function renderMarkdown(src, onLink) {
  const root = h('div', { class: 'md' });
  const lines = String(src).replace(/\r\n?/g, '\n').split('\n');
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^```/.test(line)) {
      const buf = [];
      i++;
      while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]);
      i++;
      root.append(h('pre', null, h('code', null, buf.join('\n'))));
      continue;
    }
    const hm = line.match(/^(#{1,4})\s+(.*)$/);
    if (hm) { root.append(h(`h${Math.min(6, hm[1].length + 2)}`, null, ...inline(hm[2], onLink))); i++; continue; }
    if (/^(\*{3,}|-{3,}|_{3,})\s*$/.test(line)) { root.append(h('hr')); i++; continue; }
    if (/^>\s?/.test(line)) {
      const buf = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) buf.push(lines[i++].replace(/^>\s?/, ''));
      root.append(h('blockquote', null, ...inline(buf.join(' '), onLink)));
      continue;
    }
    if (/^\s*([-*+]|\d+[.)])\s+/.test(line)) {
      const ordered = /^\s*\d+[.)]/.test(line);
      const list = h(ordered ? 'ol' : 'ul');
      while (i < lines.length && /^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) {
        let item = lines[i++].replace(/^\s*([-*+]|\d+[.)])\s+/, '');
        const task = item.match(/^\[([ xX])\]\s+(.*)$/);
        if (task) {
          item = task[2];
          list.append(h('li', { class: 'task' }, h('input', { type: 'checkbox', checked: task[1] !== ' ', disabled: true }), ' ', ...inline(item, onLink)));
        } else list.append(h('li', null, ...inline(item, onLink)));
      }
      root.append(list);
      continue;
    }
    if (!line.trim()) { i++; continue; }
    const buf = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,4}\s|```|>|\s*([-*+]|\d+[.)])\s+)/.test(lines[i])) buf.push(lines[i++]);
    const p = h('p');
    buf.forEach((b, k) => { if (k) p.append(h('br')); p.append(...inline(b, onLink)); });
    root.append(p);
  }
  return root;
}
