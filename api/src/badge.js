// README badges: a flat two-part SVG, "slopscore | 92 clean", in the same colours as the site.

/** The colour for a score (null = never scored). Matches app/src/components/score.tsx. */
export function scoreColor(score) {
  if (score === null || score === undefined) return '#78716c';
  if (score >= 90) return '#047857';
  if (score >= 70) return '#b45309';
  if (score >= 40) return '#c2410c';
  return '#b91c1c';
}

// Approximate advance widths of 11px Verdana, the usual badge font, so the boxes fit the text.
const NARROW = /[ijlI.,:;'!|()[\]]/;
const WIDE = /[mwMW@%]/;
function textWidth(text) {
  let w = 0;
  for (const ch of text) w += NARROW.test(ch) ? 3.6 : WIDE.test(ch) ? 9.6 : /[A-Z0-9]/.test(ch) ? 7.5 : 6.6;
  return Math.ceil(w);
}

const escapeXml = (s) => String(s).replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' })[c]);

/**
 * @param {{score:number,label:string,scannedAt:Date}|null} entry the repo's latest score, or null
 * @param {string} repo "owner/repo", for the hover text
 */
export function badgeSvg(entry, repo) {
  const left = 'slopscore';
  const right = entry ? `${entry.score} ${entry.label.toLowerCase()}` : 'not scored';
  const title = entry ? `${repo}: ${entry.score}/100 (${entry.label}) on SlopScore, scored ${entry.scannedAt.toISOString().slice(0, 10)}` : `${repo} has not been scored on SlopScore yet`;
  const lw = textWidth(left) + 12;
  const rw = textWidth(right) + 12;
  const width = lw + rw;
  const color = scoreColor(entry?.score ?? null);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="20" role="img" aria-label="${escapeXml(`${left}: ${right}`)}">
<title>${escapeXml(title)}</title>
<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
<clipPath id="r"><rect width="${width}" height="20" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#44403c"/><rect x="${lw}" width="${rw}" height="20" fill="${color}"/><rect width="${width}" height="20" fill="url(#s)"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="${lw / 2}" y="15" fill="#010101" fill-opacity=".3">${left}</text><text x="${lw / 2}" y="14">${left}</text>
<text x="${lw + rw / 2}" y="15" fill="#010101" fill-opacity=".3">${escapeXml(right)}</text><text x="${lw + rw / 2}" y="14">${escapeXml(right)}</text>
</g></svg>`;
}
