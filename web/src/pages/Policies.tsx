import { Play, Upload } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { explainReleaseError } from '../i18n/explain';
import { Art, ToolTile } from '../components/art';
import { BundleSettings } from '../components/Checks';
import { PolicySource } from '../components/PolicySource';
import { Releases } from '../components/Releases';
import { WatchStudio } from '../components/WatchBuilder';
import { useWords } from '../i18n/words';
import { Note, PageHead, StatusBadge, Tabs } from '../components/ui';
import type { ActivePolicy, ReplayReport } from '../types';

export function Policies() {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const { ui, tool: toolWord, reason, route } = useWords();
  const P = t.policies;
  const [policies, setPolicies] = useState<ActivePolicy[]>([]);
  // ?tool=&release=&track= is the link that an author sends to an approver or Watch admin.
  const [searchParams, setSearchParams] = useSearchParams();
  const releaseId = searchParams.get('release') || '';
  const [track, setTrack] = useState<'decisions' | 'watches'>(searchParams.get('track') === 'watches' ? 'watches' : 'decisions');
  const [selectedTool, setSelectedTool] = useState('');
  const [draftYAML, setDraftYAML] = useState('');
  const [fixtureName, setFixtureName] = useState('refund_order');
  const [uploadedJSONL, setUploadedJSONL] = useState('');
  const [uploadName, setUploadName] = useState('');
  const [validation, setValidation] = useState<{ valid: boolean; message: string; rules?: number } | null>(null);
  const [report, setReport] = useState<ReplayReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [savedId, setSavedId] = useState('');
  const [textTaken, setTextTaken] = useState(false);
  const editor = useRef<HTMLTextAreaElement>(null);
  const admin = !!meta?.approver.policy_admin;
  // Three things that one does one at a time: read the rules, try a change, release it.
  const [chosen, setView] = useState<'rules' | 'edit' | 'release'>(releaseId ? 'release' : 'rules');
  const view = chosen === 'release' && !admin ? 'rules' : chosen; // a link may reach somebody who cannot release
  const openEditor = () => { flushSync(() => setView('edit')); editor.current?.focus({ preventScroll: true }); };

  const load = useCallback(async () => {
    const res = await api.activePolicies(token);
    setPolicies(res.policies || []);
    if (res.policies?.length && !selectedTool) {
      const first = res.policies.find((p) => p.tool === searchParams.get('tool')) || res.policies[0];
      setSelectedTool(first.tool);
      setDraftYAML(first.yaml);
      setFixtureName(first.tool);
    }
  }, [token, selectedTool]);

  // After an activation. A draft that nobody has touched starts from the new rules.
  const reload = async () => {
    const { policies: after = [] } = await api.activePolicies(token);
    const text = (list: ActivePolicy[]) => list.find((p) => p.tool === selectedTool)?.yaml;
    setPolicies(after);
    setDraftYAML((draft) => (draft === text(policies) ? text(after) ?? draft : draft));
  };

  const openRelease = (id: string, tool = selectedTool, nextTrack = track) => {
    const params: Record<string, string> = {};
    if (tool) params.tool = tool;
    if (id && nextTrack === 'decisions') params.release = id;
    if (nextTrack === 'watches') params.track = 'watches';
    setSearchParams(params, { replace: true });
  };

  const onSelectTrack = (nextTrack: 'decisions' | 'watches') => {
    setTrack(nextTrack);
    openRelease(nextTrack === 'decisions' ? releaseId : '', selectedTool, nextTrack);
  };

  const writeRelease = (yaml?: string) => {
    if (yaml !== undefined) setDraftYAML(yaml);
    setTextTaken(yaml !== undefined);
    setValidation(null);
    setReport(null);
    openEditor();
  };

  const saveRelease = async () => {
    setBusy(true);
    setValidation(null);
    try {
      const { release } = await api.createRelease(token, { tool: selectedTool, yaml: draftYAML });
      setTextTaken(false);
      setSavedId(release.release_id);
      openRelease(release.release_id);
      setView('release');
    } catch (e) {
      setValidation({ valid: false, message: explainReleaseError(e, t, P.validationFailed) });
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    void load();
  }, [load]);

  const onSelectTool = (tool: string) => {
    setSelectedTool(tool);
    const p = policies.find((item) => item.tool === tool);
    if (p) setDraftYAML(p.yaml);
    setUploadedJSONL('');
    setUploadName('');
    setFixtureName(tool);
    setValidation(null);
    setReport(null);
    setTextTaken(false);
    if (admin || track === 'watches') openRelease('', tool, track);
  };

  const onValidate = async () => {
    setBusy(true);
    try {
      const res = await api.validatePolicy(token, { tool: selectedTool, yaml: draftYAML });
      setValidation({
        valid: res.valid,
        rules: res.rule_count,
        message: `${P.compiledPrefix} ${res.rule_count} ${P.compiledMid} ${res.policy_version?.slice(0, 12)})`,
      });
    } catch (e) {
      setValidation({ valid: false, message: explainReleaseError(e, t, P.validationFailed) });
    } finally {
      setBusy(false);
    }
  };

  const onReplay = async () => {
    setBusy(true);
    setReport(null);
    try {
      const res = await api.replay(token, {
        tool: selectedTool,
        draft_yaml: draftYAML,
        ...(uploadedJSONL ? { cases_jsonl: uploadedJSONL } : { fixture_name: fixtureName }),
      });
      setReport(res);
      setValidation({ valid: true, message: `${P.replayCompletePrefix} ${res.changed} ${P.replayCompleteMid} ${res.total} ${P.replayCompleteSuffix}` });
    } catch (e) {
      setValidation({ valid: false, message: explainReleaseError(e, t, P.replayFailed) });
    } finally {
      setBusy(false);
    }
  };

  const onFileUpload = async (file?: File) => {
    if (!file) return;
    if (file.size > 1 << 20) {
      setValidation({ valid: false, message: P.fileTooLarge });
      return;
    }
    const text = await file.text();
    setUploadedJSONL(text);
    setUploadName(file.name);
  };

  const activePolicy = policies.find((item) => item.tool === selectedTool);
  // The server has replay cases only for its built-in policies, never for a bundle.
  const isBundle = !!activePolicy?.access;

  const rules = activePolicy?.rules || [];
  const notifies = rules.some((r) => r.notify?.length);
  const invalidCount = (report?.results || []).filter(
    (r) => r.baseline.reason_code === 'INVALID_ACTION' || r.candidate?.reason_code === 'INVALID_ACTION' || r.baseline.reason_code === 'EVALUATION_ERROR',
  ).length;

  return (
    <div className="space-y-3">
      <PageHead title={t.console.policies}>
        {selectedTool && <Link className="btn-quiet" to={'/actions/' + encodeURIComponent(selectedTool)}>{t.console.actions} ↗</Link>}
        {policies.length > 1 && <Tabs label={ui.chooseTool} value={selectedTool} onChange={onSelectTool}
          items={policies.map((p) => ({ key: p.tool, title: p.tool, badge: track === 'watches' ? p.watch_count : p.rule_count, label: <><ToolTile tool={p.tool} className="-my-1 h-7 w-7" />{toolWord(p.tool)}</> }))} />}
        <Tabs label={t.watches.watchTrack} value={track} onChange={onSelectTrack} items={[
          { key: 'decisions', label: t.watches.decisionTrack, badge: activePolicy?.rule_count },
          { key: 'watches', label: t.watches.watchTrack, badge: activePolicy?.watch_count },
        ]} />
        {track === 'decisions' && <Tabs label={P.title} value={view} onChange={setView} items={[
          { key: 'rules', label: P.activeRulesTitle },
          { key: 'edit', label: ui.editTitle },
          ...(admin ? [{ key: 'release' as const, label: t.releases.title }] : []),
        ]} />}
      </PageHead>

      {track === 'watches' ? (
        <WatchStudio tool={selectedTool} isBundle={isBundle} />
      ) : (
      <>
      <div hidden={view !== 'rules'} className="space-y-3">
        {rules.length > 0 && (
          <section className="card overflow-x-auto" aria-label={P.activeRulesTitle}>
            <table className="w-full min-w-[42rem] text-left">
              <thead className="table-head [&_tr]:border-t-0">
                <tr>{[P.colReason, P.colDecision, ui.whoApproves, ...(notifies ? [ui.notifies] : []), P.colRuleId].map((name) => <th key={name}>{name}</th>)}</tr>
              </thead>
              <tbody className="table-body">
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td className="font-semibold text-slate-900" title={r.reason_code}>{reason(r.reason_code)}</td>
                    <td><StatusBadge value={r.decision} /></td>
                    <td className="text-slate-800">
                      {r.approval_route ? <span title={r.approval_route} className="font-medium">{route(r.approval_route)}</span> : '—'}
                      {r.disallow_self_approval && <span className="ml-2 text-xs text-slate-500">{P.noSelfApproval}</span>}
                    </td>
                    {notifies && <td className="font-mono text-xs text-slate-700">{r.notify?.join(', ') || '—'}</td>}
                    <td className="font-mono text-xs text-slate-500 [overflow-wrap:anywhere]">{r.id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}
        {activePolicy && <PolicySource policy={activePolicy} admin={admin} />}
        {activePolicy && <BundleSettings policy={activePolicy} />}
      </div>

      {admin && activePolicy && view === 'release' && (
        <Releases key={activePolicy.tool} policy={activePolicy} selected={releaseId} savedId={savedId} onSelect={openRelease} onWrite={writeRelease} onActivated={reload} />
      )}

      <section hidden={view !== 'edit'} aria-label={ui.editTitle} className="space-y-3">
        {validation && <Note kind={validation.valid ? 'ok' : 'err'}>{validation.message}</Note>}

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
          <section className="card flex flex-col overflow-hidden">
            <div className="card-head">
              <h3 className="card-title">{P.draftTitle}</h3>
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" disabled={busy || !draftYAML.trim()} onClick={() => void onValidate()} className="btn-quiet">{P.validateBtn}</button>
                {admin && (
                  <button type="button" disabled={busy || !draftYAML.trim()} aria-describedby="save-release-hint" onClick={() => void saveRelease()} className="btn-quiet">
                    {t.releases.saveDraft}
                  </button>
                )}
              </div>
            </div>
            {admin && (
              <p className="px-4 pb-3 text-slate-600">
                {textTaken && <strong className="font-medium text-slate-900">{t.releases.textTaken} </strong>}
                <span id="save-release-hint">{t.releases.saveDraftHint}</span>
              </p>
            )}
            <textarea
              ref={editor}
              aria-label={P.draftTitle}
              value={draftYAML}
              onChange={(e) => setDraftYAML(e.target.value)}
              spellCheck={false}
              rows={12}
              className="min-h-[18rem] w-full flex-1 resize-none rounded-b-[6px] border-t border-border bg-[#fafafa] p-4 font-mono text-xs leading-relaxed text-slate-900 xl:min-h-[calc(100vh-19.5rem)]"
            />
          </section>

          <section className="card flex flex-col overflow-hidden">
            <div className="card-head">
              <h3 className="card-title">{P.replayTitle}</h3>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label={P.colCase}
                  value={uploadedJSONL ? 'upload' : fixtureName}
                  onChange={(e) => {
                    setUploadedJSONL('');
                    setUploadName('');
                    setFixtureName(e.target.value);
                  }}
                  className="input !mt-0 !w-auto max-w-full"
                >
                  <option value={selectedTool || 'refund_order'}>{isBundle ? P.noBuiltinCases : `${P.builtinPrefix} ${toolWord(selectedTool || 'refund_order')}`}</option>
                  {uploadedJSONL && <option value="upload">{P.filePrefix} {uploadName}</option>}
                </select>
                <label className="btn-quiet cursor-pointer focus-within:outline focus-within:outline-2 focus-within:outline-accent-600">
                  <Upload className="h-4 w-4" aria-hidden="true" />JSONL
                  <input type="file" accept=".jsonl,.json,.txt" className="sr-only" onChange={(e) => void onFileUpload(e.target.files?.[0])} />
                </label>
                <button type="button" disabled={busy || !draftYAML.trim() || (isBundle && !uploadedJSONL)} onClick={() => void onReplay()} className="btn-primary">
                  <Play className="h-4 w-4" aria-hidden="true" />{P.runReplayBtn}
                </button>
              </div>
            </div>

            {!report ? (
              <div className="flex min-h-[14rem] flex-1 flex-col items-center justify-center p-4 text-center text-sm text-slate-500"><Art name="records" className="mb-2.5 h-9 w-9" />{P.emptyReplay}</div>
            ) : (
              <div className="flex-1 overflow-auto xl:max-h-[calc(100vh-19.5rem)]">
                <p className="flex flex-wrap gap-x-6 gap-y-1 border-b border-border bg-[#fafafa] px-4 py-2 font-mono text-xs text-slate-700">
                  <span>{P.totalLabel} <strong className="text-slate-900">{report.total}</strong></span>
                  <span className="inline-flex items-center gap-1.5">
                    {report.changed > 0 && <span className="h-1.5 w-1.5 rounded-full bg-accent-600" aria-hidden="true" />}
                    {P.changedLabel} <strong className="text-slate-900">{report.changed}</strong>
                  </span>
                  {invalidCount > 0 && (
                    <span className="inline-flex items-center gap-1.5">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#dc2626]" aria-hidden="true" />
                      {P.invalidLabel} <strong className="text-slate-900">{invalidCount}</strong>
                    </span>
                  )}
                </p>
                <table className="w-full min-w-[40rem] text-left">
                  <thead className="table-head">
                    <tr>{[P.colCase, P.colBaseline, P.colDraft].map((name) => <th key={name}>{name}</th>)}</tr>
                  </thead>
                  <tbody className="table-body">
                    {report.results.map((r) => (
                      <tr key={r.case} className={r.changed ? 'bg-[#fafafa]' : ''}>
                        <td>
                          <span className="inline-flex items-center gap-1.5 text-slate-900" title={r.baseline.reason_code}>
                            {r.changed && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-accent-600" aria-hidden="true" />}
                            <span className={r.changed ? 'font-semibold' : ''}>{reason(r.baseline.reason_code)}{r.changed && r.candidate ? ` → ${reason(r.candidate.reason_code)}` : ''}</span>
                          </span>
                          <span className="block font-mono text-xs text-slate-500">{r.case}</span>
                        </td>
                        <td><StatusBadge value={r.baseline.decision} /></td>
                        <td>{r.candidate ? <StatusBadge value={r.candidate.decision} /> : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      </section>
      </>
      )}
    </div>
  );
}
