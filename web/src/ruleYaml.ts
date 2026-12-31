import { isMap, isNode, isScalar, isSeq, parseDocument, type YAMLMap } from 'yaml';

type Track = 'policies' | 'watches';

// Go remains the authority for types and CEL. Keep lexical scalars here: a
// numeric-looking identifier, for example, must never pass through JS Number.
function read(source: string, track: Track) {
  const doc = parseDocument(source, { schema: 'failsafe' });
  const seq = doc.get(track, true);
  if (doc.errors.length || doc.warnings.length || !isSeq(seq)) throw new Error('Invalid rule source');
  const rows = seq.items.map(node => {
    if (!isMap(node)) throw new Error('Unsupported rule node');
    return node;
  });
  return { doc, seq, rows };
}

// The form emits immutable rows: add/delete/move preserve object identity,
// and a field edit replaces just the row at its index (even for an ID edit).
// Never match an unvalidated draft by its possibly duplicate or empty ID.
export function mergeRuleYAML<T extends { id: string }>(
  source: string, track: Track, before: T[], next: T[], serialize: (rows: T[]) => string,
  options: { replaceAt?: number } = {},
): string {
  const { doc, seq, rows } = read(source, track);
  if (rows.length !== before.length || rows.some((row, i) => String(row.get('id')).trim() !== before[i].id.trim())) {
    throw new Error('Rule source and editor disagree');
  }
  const original = doc.toJS({ maxAliasCount: 0 });
  const single = (row: T) => read(serialize([row]), track).rows[0];
  const edited = next.map((row, i) => {
    const at = before.indexOf(row);
    if (at >= 0) return rows[at];
    const added = single(row);
    if (before.length !== next.length || options.replaceAt === i) return added;
    // Compare only the two projections of the changed row. Preserve omitted
    // defaults, raw conditions, comments and fields outside the form.
    const was = single(before[i]);
    const node = rows[i];
    for (const key of new Set([...keys(was), ...keys(added)])) {
      const replacement = added.get(key, true);
      if (JSON.stringify(was.get(key)) === JSON.stringify(added.get(key))) continue;
      if (!isNode(replacement)) {
        node.delete(key);
        continue;
      }
      const prev = node.get(key, true);
      if (isNode(prev)) {
        replacement.comment = prev.comment;
        replacement.commentBefore = prev.commentBefore;
      }
      node.set(key, replacement);
    }
    return node;
  });
  seq.items = edited;
  if (!rows.length && edited.length) seq.flow = false;
  const expected = doc.toJS({ maxAliasCount: 0 });
  for (const [i, row] of next.entries()) {
    const at = before.indexOf(row);
    if (at >= 0 && JSON.stringify(original[track][at]) !== JSON.stringify(expected[track][i])) {
      throw new Error('Unrelated rule changed');
    }
  }
  // For an ordinary append, keep the old bytes too, including block scalars.
  let output: string;
  if (!seq.flow && seq.range && !source.slice(seq.range[1]).trim() && rows.length &&
      next.length === before.length + 1 && before.every((r, i) => next[i] === r)) {
    const start = seq.range[0];
    const pad = source.slice(source.lastIndexOf('\n', start) + 1, start);
    const suffix = serialize(next.slice(-1)).split(`\n${track}:\n`)[1];
    if (!suffix || pad.trim()) throw new Error('Cannot append to source');
    output = source + (source.endsWith('\n') ? '' : '\n') + suffix.replace(/^  /gm, pad);
  } else {
    output = doc.toString({ lineWidth: 0, flowCollectionPadding: false });
    // Editing one row should not reformat its neighbours. Splice the rendered
    // mapping only when both documents place it at the same indentation.
    const index = next.findIndex((row, i) => row !== before[i]);
    if (index >= 0 && options.replaceAt === undefined && next.length === before.length && next.every((row,i) => i === index || row === before[i])) {
      const oldRange = rows[index].range;
      const newRange = read(output, track).rows[index].range;
      if (oldRange && newRange && (rows[index].flow ||
          oldRange[0] - source.lastIndexOf('\n', oldRange[0]) === newRange[0] - output.lastIndexOf('\n', newRange[0]))) {
        output = source.slice(0, oldRange[0]) + output.slice(newRange[0], newRange[1]) + source.slice(oldRange[1]);
      }
    }
  }
  const actual = read(output, track).doc.toJS({ maxAliasCount: 0 });
  if (JSON.stringify(expected) !== JSON.stringify(actual)) throw new Error('Unsafe YAML round trip');
  return output;
}

function keys(row: YAMLMap) {
  return row.items.map(({ key }) => {
    if (!isScalar(key)) throw new Error('Unsupported rule key');
    return String(key.value);
  });
}
