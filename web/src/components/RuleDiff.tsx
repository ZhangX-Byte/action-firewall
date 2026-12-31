import { diffLines } from 'diff';
import { useMemo } from 'react';
import { useCatalog } from '../i18n/catalog';

export function RuleDiff({ before, after, inherited }: { before: string; after: string; inherited?: boolean }) {
  const c = useCatalog();
  // Limit work, never truncate content. For unrelated documents fall back
  // to a full replacement instead of spending quadratic time on the UI thread.
  const chunks = useMemo(() => diffLines(before, after, { maxEditLength: 500 }) ?? [
    { value: before, removed: true, added: false }, { value: after, added: true, removed: false },
  ], [before, after]);
  return <details className="min-w-0 rounded-md border border-border bg-white text-xs">
    <summary className="cursor-pointer px-3 py-2 font-medium">{c('fullDiff')}</summary>
    {inherited && <p className="px-3 pb-2">{c('inheritedWatches')}</p>}
    <pre tabIndex={0} className="max-h-80 overflow-auto border-t border-border bg-[#fafafa] font-mono leading-5">
      {chunks.map((chunk, i) => {
        const prefix = chunk.added ? '+ ' : chunk.removed ? '- ' : '  ';
        return <span key={i} className={'block w-max min-w-full px-2 ' + (chunk.added ? 'bg-blue-50 text-blue-950' : chunk.removed ? 'bg-red-50 text-red-950' : 'text-zinc-600')}>
          {prefix + chunk.value.replace(/\n$/, '').replaceAll('\n', '\n' + prefix)}
          {!chunk.value.endsWith('\n') && ' ⟵ ' + c('noNewline')}
        </span>;
      })}
    </pre>
  </details>;
}
