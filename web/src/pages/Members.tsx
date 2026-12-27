import { ArrowUpRight, ChevronDown, Search } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { useMemberDirectory, useMemberLabels } from '../components/MemberApprovals';
import { Note } from '../components/ui';
import { fill, useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { useWords } from '../i18n/words';

export function Members() {
  const { meta } = useAuth();
  const { t } = useI18n();
  const c = useCatalog();
  const { tool, reason } = useWords();
  const { name } = useMemberLabels();
  const { data: directory, error, retry } = useMemberDirectory();
  const [query, setQuery] = useState('');
  const [expanded, expand] = useState('');
  const rows = directory?.members.filter(m => [m.id, name(m.id)].some(value =>
    value.toLowerCase().includes(query.trim().toLowerCase()))) || [];
  return <div className="space-y-5">
    <header className="flex flex-wrap items-center justify-between gap-3">
      <h1 className="page-title">{c('members')} {directory && <span className="ml-1 text-sm font-normal text-slate-500">{directory.members.length}</span>}</h1>
      <label className="relative min-w-0">
        <Search className="absolute left-3 top-2.5 text-slate-400" size={15}/>
        <input type="search" className="input !pl-9" aria-label={c('findMember')} placeholder={c('findMember')} value={query} onChange={e => setQuery(e.target.value)}/>
      </label>
    </header>
    {error && <Note kind="err">{c('memberLoadError')} <button type="button" onClick={retry} className="btn-link">{t.common.refresh}</button></Note>}
    {!directory && !error && <p className="empty">{t.common.connecting}</p>}
    {directory && !directory.complete && <Note kind="info">{c('directoryPartial')}</Note>}
    {directory && <div className="member-list">
      <div className="member-row member-head"><span>{c('member')}</span><span>{c('rights')}</span><span>{c('reviewerRules')}</span></div>
      {!rows.length && <div className="empty">{t.console.noData}</div>}
      {rows.map(m => {
        const rights = [m.can_approve && c('reviewer'), m.can_manage && c('manageRequests'), m.policy_admin && c('publish'), m.watch_admin && c('manageWatch')].filter(Boolean);
        const open = expanded === m.id;
        return <section key={m.id}>
          <div className="member-row">
            <div className="flex min-w-0 items-center gap-3">
              <span aria-hidden className="initials">{m.id.replace(/^(user_|eng_|com_)/, '').slice(0, 2).toUpperCase()}</span>
              <div className="min-w-0">
                <strong>{name(m.id)}</strong>
                {meta?.approver.approver_id === m.id && <small className="ml-2 text-slate-500">{c('self')}</small>}
                {name(m.id) !== m.id && <code className="block text-xs text-slate-500">{m.id}</code>}
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5">{(rights.length ? rights : [c('viewer')]).map(label => <span key={String(label)} className="review-chip">{label}</span>)}</div>
            <button type="button" aria-expanded={open} aria-label={name(m.id) + ' · ' + c('reviewerRules') + ' ' + m.rules.length}
              onClick={() => expand(open ? '' : m.id)} className="member-count" disabled={!m.rules.length}>
              <span>{c('reviewerRules')}</span>{m.rules.length}{!!m.rules.length && <ChevronDown size={14} className={open ? 'rotate-180' : ''}/>}
            </button>
          </div>
          {open && <div className="member-rules">
            {m.rules.map(r => <Link key={r.tool + '/' + r.rule} to={'/policies?' + new URLSearchParams({ tool: r.tool, rule: r.rule })}>
              <span>{tool(r.tool)}</span><span>{reason(r.reason_code)}</span><code>{r.rule}</code>
              {r.step && <small>{fill(c('step'), { n: r.step })}</small>}<ArrowUpRight size={14}/>
            </Link>)}
          </div>}
        </section>;
      })}
    </div>}
  </div>;
}
