// Link previews: when a report is shared on LinkedIn, Discord, WhatsApp or X, the page carries
// Open Graph tags pointing at a 1200x630 PNG score card. Most of those sites do not show SVG
// images, so the card is drawn as SVG and rendered to PNG on the server.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Resvg } from '@resvg/resvg-js';
import { labelFor } from '@slopscore/core/review/rubric';
import { scoreColor } from './badge.js';

const fontFiles = ['Inter-Regular.ttf', 'Inter-Bold.ttf'].map((f) => fileURLToPath(new URL(`../assets/${f}`, import.meta.url)));
const escapeXml = (s) => String(s).replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' })[c]);
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** Splits text into lines of at most `width` characters, on word boundaries. */
function wrap(text, width, maxLines) {
  const lines = [''];
  for (const word of text.split(/\s+/)) {
    const line = lines.at(-1);
    if (!line) lines[lines.length - 1] = word;
    else if (`${line} ${word}`.length <= width) lines[lines.length - 1] = `${line} ${word}`;
    else lines.push(word);
  }
  if (lines.length > maxLines) {
    lines.length = maxLines;
    lines[maxLines - 1] = clip(`${lines[maxLines - 1]} …`, width);
  }
  return lines;
}

/**
 * The card as SVG.
 * @param {{name:string, score:number, label:string}|null} entry null for the site's own card
 */
export function cardSvg(entry) {
  const head = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
<rect width="1200" height="630" fill="#fafaf9"/>
<rect x="0" y="0" width="1200" height="10" fill="${scoreColor(entry?.score ?? null)}"/>
<text x="80" y="110" font-family="Inter" font-weight="700" font-size="40" fill="#1c1917">slop<tspan fill="#a8a29e">/</tspan>score</text>`;
  if (!entry) {
    return `${head}
<text x="80" y="300" font-family="Inter" font-weight="700" font-size="76" fill="#1c1917">How sloppy is this repo?</text>
<text x="80" y="380" font-family="Inter" font-size="34" fill="#57534e">Paste a public GitHub link and get a score from 1 to 100,</text>
<text x="80" y="428" font-family="Inter" font-size="34" fill="#57534e">with every lost point tied to a file and line.</text>
<text x="80" y="560" font-family="Inter" font-size="28" fill="#78716c">slopscore.onrender.com</text></svg>`;
  }
  const color = scoreColor(entry.score);
  const blurb = wrap(labelFor(entry.score)?.blurb ?? '', 34, 3);
  return `${head}
<circle cx="250" cy="355" r="150" fill="none" stroke="${color}" stroke-width="26"/>
<text x="250" y="385" text-anchor="middle" font-family="Inter" font-weight="700" font-size="${entry.score === 100 ? 100 : 120}" fill="${color}">${entry.score}</text>
<text x="250" y="440" text-anchor="middle" font-family="Inter" font-size="26" fill="#78716c">out of 100</text>
<text x="470" y="270" font-family="Inter" font-weight="700" font-size="${entry.name.length > 26 ? 40 : 52}" fill="#1c1917">${escapeXml(clip(entry.name, 38))}</text>
<text x="470" y="345" font-family="Inter" font-weight="700" font-size="44" fill="${color}">${escapeXml(entry.label)}</text>
${blurb.map((l, i) => `<text x="470" y="${405 + i * 44}" font-family="Inter" font-size="32" fill="#57534e">${escapeXml(l)}</text>`).join('\n')}
<text x="80" y="590" font-family="Inter" font-size="26" fill="#78716c">Scored on slopscore.onrender.com</text></svg>`;
}

const cache = new Map(); // a rendered card per score, so repeat previews cost nothing
const CACHE_MAX = 300;

/** The card as a PNG buffer. */
export function cardPng(entry) {
  const key = entry ? `${entry.name}|${entry.score}|${entry.label}` : '';
  const hit = cache.get(key);
  if (hit) return hit;
  const png = new Resvg(cardSvg(entry), { font: { fontFiles, loadSystemFonts: false, defaultFontFamily: 'Inter' } }).render().asPng();
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
  cache.set(key, png);
  return png;
}

/** Replaces the page's title and description and adds Open Graph / Twitter tags. */
export function withMeta(html, { title, description, image, url }) {
  const t = escapeXml(title);
  const d = escapeXml(description);
  const tags = [
    `<meta property="og:type" content="website" />`,
    `<meta property="og:site_name" content="SlopScore" />`,
    `<meta property="og:title" content="${t}" />`,
    `<meta property="og:description" content="${d}" />`,
    `<meta property="og:url" content="${escapeXml(url)}" />`,
    `<meta property="og:image" content="${escapeXml(image)}" />`,
    `<meta property="og:image:width" content="1200" />`,
    `<meta property="og:image:height" content="630" />`,
    `<meta name="twitter:card" content="summary_large_image" />`,
  ].join('\n    ');
  return html
    .replace(/<title>[^<]*<\/title>/, `<title>${t}</title>`)
    .replace(/<meta name="description" content="[^"]*"\s*\/>/, `<meta name="description" content="${d}" />`)
    .replace('</head>', `    ${tags}\n  </head>`);
}

/** Loads the built index.html once. */
export function readIndex(staticDir) {
  return readFileSync(`${staticDir}/index.html`, 'utf8');
}
