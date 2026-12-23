import { Play, Upload } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useDemo } from '../DemoContext';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { explainReleaseError } from '../i18n/explain';
import { BundleSettings } from '../components/Checks';
import { PolicySource } from '../components/PolicySource';
import { Releases } from '../components/Releases';
import { useWords } from '../i18n/words';
import { Note, PageHead, StatusBadge } from '../components/ui';
import type { ActivePolicy, ReplayReport } from '../types';

export function Policies() {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const { ui, tool: toolWord, reason, route } = useWords();
  const P = t.policies;
  const { inspected } = useDemo();
  const [policies, setPolicies] = useState<ActivePolicy[]>([]);
  // ?tool=&release= is the link that an author sends to an approver.
  const [searchParams, setSearchParams] = useSearchParams();
  const releaseId = searchParams.get('release') || '';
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

  const openRelease = (id: string, tool = selectedTool) => setSearchParams(id ? { tool, release: id } : { tool }, { replace: true });

  const writeRelease = (yaml?: string) => {
    if (yaml !== undefined) setDraftYAML(yaml);
    setTextTaken(yaml !== undefined);
    setValidation(null);
    setReport(null);
    editor.current?.focus();
  };

  const saveRelease = async () => {
    setBusy(true);
    setValidation(null);
    try {
      const { release } = await api.createRelease(token, { tool: selectedTool, yaml: draftYAML });
      setTextTaken(false);
      setSavedId(release.release_id);
      openRelease(release.release_id);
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
    if (admin) openRelease('', tool);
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
      setValidation({ valid: false, message: e instanceof Error ? e.message : P.validationFailed });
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
      if (meta?.demo_mode && selectedTool === 'refund_order' && res.changed > 0 && /amount"\]\s*>\s*400\b/.test(draftYAML)) inspected();
      setValidation({ valid: true, message: `${P.replayCompletePrefix} ${res.changed} ${P.replayCompleteMid} ${res.total} ${P.replayCompleteSuffix}` });
    } catch (e) {
      setValidation({ valid: false, message: e instanceof Error ? e.message : P.replayFailed });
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
    <div className="space-y-6">
      <PageHead title={P.title} hint={P.subtitle} />

      {policies.length > 1 && (
        <div role="group" aria-label={ui.chooseTool} className="flex flex-wrap gap-2">
          {policies.map((p) => (
            <button key={p.tool} type="button" aria-pressed={p.tool === selectedTool} title={p.tool} onClick={() => onSelectTool(p.tool)}
              className={`rounded-lg px-4 py-2 font-medium transition-colors ${p.tool === selectedTool ? 'bg-accent-600 text-white' : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-50'}`}>
              {toolWord(p.tool)}<span className={`ml-2 text-xs font-normal ${p.tool === selectedTool ? 'text-accent-100' : 'text-slate-500'}`}>{p.rule_count} {P.rulesSuffix}</span>
            </button>
          ))}
        </div>
      )}

      {rules.length > 0 && (
        <section className="card overflow-hidden">
          <div className="card-head"><h2 className="card-title">{P.activeRulesTitle}</h2><span className="text-slate-500">{rules.length} {P.rulesSuffix}</span></div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[40rem] text-left">
              <thead className="table-head">
                <tr>{[P.colReason, P.colDecision, ui.whoApproves, ...(notifies ? [ui.notifies] : []), P.colRuleId].map((name) => <th key={name} className="px-5 py-3 font-medium">{name}</th>)}</tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td className="px-5 py-3 text-slate-900" title={r.reason_code}>{reason(r.reason_code)}</td>
                    <td className="px-5 py-3"><StatusBadge value={r.decision} /></td>
                    <td className="px-5 py-3 text-slate-700">
                      {r.approval_route ? <span title={r.approval_route}>{route(r.approval_route)}</span> : '—'}
                      {r.disallow_self_approval && <span className="block text-xs text-slate-500">{P.noSelfApproval}</span>}
                    </td>
                    {notifies && <td className="px-5 py-3 text-slate-700">{r.notify?.join(', ') || '—'}</td>}
                    <td className="px-5 py-3 font-mono text-xs text-slate-500">{r.id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {activePolicy && <PolicySource policy={activePolicy} admin={admin} />}

      {admin && activePolicy && (
        <Releases key={activePolicy.tool} policy={activePolicy} selected={releaseId} savedId={savedId} onSelect={openRelease} onWrite={writeRelease} onActivated={reload} />
      )}

      <section className="space-y-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">{ui.editTitle}</h2>
          <p className="page-hint">{ui.editHint}</p>
        </div>
        {meta?.demo_mode && selectedTool === 'refund_order' && !isBundle && (
          <Note>
            <span className="flex flex-wrap items-center gap-4">
              <button type="button" disabled={busy || !/500\b/.test(draftYAML)} className="btn-quiet"
                onClick={() => {
                  setDraftYAML(draftYAML.replace(/(amount"\]\s*(?:>|<=)\s*)500\b/g, (_, prefix) => prefix + '400'));
                  setReport(null);
                  setValidation(null);
                }}>{P.tryLimitBtn}</button>
              <span className="min-w-0 flex-1 basis-64">{P.tryLimitHint}</span>
            </span>
          </Note>
        )}
        {validation && <Note kind={validation.valid ? 'ok' : 'err'}>{validation.message}</Note>}

        <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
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
              <p className="border-b border-border px-5 py-3 text-slate-600">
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
              rows={22}
              className="w-full flex-1 resize-y bg-white p-5 font-mono text-sm leading-relaxed text-slate-900"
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
                  className="max-w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700"
                >
                  <option value={selectedTool || 'refund_order'}>{isBundle ? P.noBuiltinCases : `${P.builtinPrefix} ${toolWord(selectedTool || 'refund_order')}`}</option>
                  {uploadedJSONL && <option value="upload">{P.filePrefix} {uploadName}</option>}
                </select>
                <label className="btn-quiet cursor-pointer focus-within:outline focus-within:outline-2 focus-within:outline-accent-500">
                  <Upload className="h-4 w-4" aria-hidden="true" />JSONL
                  <input type="file" accept=".jsonl,.json,.txt" className="sr-only" onChange={(e) => void onFileUpload(e.target.files?.[0])} />
                </label>
                <button type="button" disabled={busy || !draftYAML.trim() || (isBundle && !uploadedJSONL)} onClick={() => void onReplay()} className="btn-primary">
                  <Play className="h-4 w-4" aria-hidden="true" />{P.runReplayBtn}
                </button>
              </div>
            </div>

            {!report ? (
              <p className="flex min-h-[18rem] flex-1 items-center justify-center p-8 text-center text-slate-500">{P.emptyReplay}</p>
            ) : (
              <div className="flex-1 overflow-x-auto">
                <p className="flex flex-wrap gap-x-6 gap-y-1 border-b border-border px-5 py-3">
                  <span>{P.totalLabel} <strong>{report.total}</strong></span>
                  <span className={report.changed > 0 ? 'text-amber-800' : ''}>{P.changedLabel} <strong>{report.changed}</strong></span>
                  {invalidCount > 0 && <span className="text-rose-700">{P.invalidLabel} <strong>{invalidCount}</strong></span>}
                </p>
                <table className="w-full min-w-[40rem] text-left">
                  <thead className="table-head">
                    <tr>{[P.colCase, P.colBaseline, P.colDraft].map((name) => <th key={name} className="px-5 py-3 font-medium">{name}</th>)}</tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {report.results.map((r) => (
                      <tr key={r.case} className={r.changed ? 'bg-amber-50' : ''}>
                        <td className="px-5 py-3">
                          <span className="text-slate-900" title={r.baseline.reason_code}>{reason(r.baseline.reason_code)}{r.changed && r.candidate ? ` → ${reason(r.candidate.reason_code)}` : ''}</span>
                          <span className="block font-mono text-xs text-slate-500">{r.case}</span>
                        </td>
                        <td className="px-5 py-3"><StatusBadge value={r.baseline.decision} /></td>
                        <td className="px-5 py-3">{r.candidate ? <StatusBadge value={r.candidate.decision} /> : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      </section>

      {activePolicy && <BundleSettings policy={activePolicy} />}
    </div>
  );
}
