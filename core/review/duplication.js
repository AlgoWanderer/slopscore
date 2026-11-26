// Copy-paste detection: hashes every window of WINDOW consecutive meaningful lines and
// reports windows that appear in more than one place.
import { createHash } from 'node:crypto';
import { isTestFile } from './source.js';

const WINDOW = 8;
const MIN_LINE = 12; // characters; short lines like "}" or "return x;" are too common to count

const TRIVIAL = /^(?:[{}()[\];,]+|\/\/.*|#.*|\*.*|\/\*.*|import\b.*|from\b.*|export\s*\{.*|<\/?[\w.-]+>|end|else|pass|return;?)$/;

function meaningful(content) {
  const out = [];
  content.split(/\r?\n/).forEach((raw, i) => {
    const text = raw.trim().replace(/\s+/g, ' ');
    if (text.length >= MIN_LINE && !TRIVIAL.test(text)) out.push({ text, line: i + 1 });
  });
  return out;
}

/**
 * @param {{path:string,content:string}[]} sources the author's own source files
 * @returns {{duplicatedLines:number, totalLines:number, ratio:number, blocks:{a:{file,line},b:{file,line},lines:number}[]}}
 */
export function findDuplication(sources) {
  const seen = new Map(); // hash -> first {file, line, index}
  const dupLines = new Map(); // file -> Set(line)
  const pairs = new Map(); // "fileA:lineA|fileB" -> block
  let totalLines = 0;

  for (const { path, content } of sources) {
    if (isTestFile(path)) continue;
    const lines = meaningful(content);
    totalLines += lines.length;
    for (let i = 0; i + WINDOW <= lines.length; i++) {
      const key = createHash('sha1').update(lines.slice(i, i + WINDOW).map((l) => l.text).join('\n')).digest('base64');
      const first = seen.get(key);
      if (!first) {
        seen.set(key, { file: path, index: i, line: lines[i].line });
        continue;
      }
      if (first.file === path && i - first.index < WINDOW) continue; // overlapping repeat, e.g. a run of similar lines
      if (!dupLines.has(path)) dupLines.set(path, new Set());
      for (let k = i; k < i + WINDOW; k++) dupLines.get(path).add(lines[k].line);
      // Merge consecutive windows into one block per pair of locations.
      const pairKey = `${first.file}|${path}|${first.index - i}`;
      const block = pairs.get(pairKey);
      if (block && block.lastIndex === i - 1) {
        block.lines += 1;
        block.lastIndex = i;
      } else if (!block) {
        pairs.set(pairKey, { a: { file: first.file, line: first.line }, b: { file: path, line: lines[i].line }, lines: WINDOW, lastIndex: i });
      }
    }
  }

  let duplicatedLines = 0;
  for (const set of dupLines.values()) duplicatedLines += set.size;
  const blocks = [...pairs.values()].sort((x, y) => y.lines - x.lines).map(({ lastIndex, ...b }) => b);
  return { duplicatedLines, totalLines, ratio: totalLines ? duplicatedLines / totalLines : 0, blocks };
}
