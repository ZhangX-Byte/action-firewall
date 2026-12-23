import { CheckCircle2, Play, Upload, XCircle } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { useDemo } from '../DemoContext';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { BundleSettings } from '../components/Checks';
import { StatusBadge } from '../components/ui';
import type { ActivePolicy, ReplayReport } from '../types';

export function Policies() {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const P = t.policies;
  const { inspected } = useDemo();
  const [policies, setPolicies] = useState<ActivePolicy[]>([]);
  const [selectedTool, setSelectedTool] = useState('');
  const [draftYAML, setDraftYAML] = useState('');
  const [fixtureName, setFixtureName] = useState('refund_order');
  const [uploadedJSONL, setUploadedJSONL] = useState('');
  const [uploadName, setUploadName] = useState('');
  const [validation, setValidation] = useState<{ valid: boolean; message: string; rules?: number } | null>(null);
  const [report, setReport] = useState<ReplayReport | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const res = await api.activePolicies(token);
    setPolicies(res.policies || []);
    if (res.policies?.length && !selectedTool) {
      setSelectedTool(res.policies[0].tool);
      setDraftYAML(res.policies[0].yaml);
      setFixtureName(res.policies[0].tool);
    }
  }, [token, selectedTool]);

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

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">{P.title}</h1>
          <p className="text-xs text-slate-500">{P.subtitle}</p>
        </div>
        {policies.length > 1 && (
          <select
            value={selectedTool}
            onChange={(e) => onSelectTool(e.target.value)}
            className="max-w-full rounded-md border border-border bg-white px-3 py-1.5 font-mono text-xs text-slate-800"
          >
            {policies.map((p) => (
              <option key={p.tool} value={p.tool}>
                {p.tool} ({p.rule_count} {P.rulesSuffix})
              </option>
            ))}
          </select>
        )}
      </div>

      {meta?.demo_mode && selectedTool === 'refund_order' && !isBundle && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-indigo-200 bg-indigo-50 p-3 text-xs text-indigo-950">
          <button type="button" disabled={busy || !/500\b/.test(draftYAML)}
            className="rounded-md bg-indigo-700 px-3 py-2 font-medium text-white disabled:opacity-50"
            onClick={() => {
              setDraftYAML(draftYAML.replace(/(amount"\]\s*(?:>|<=)\s*)500\b/g, (_, prefix) => prefix + '400'));
              setReport(null);
              setValidation(null);
            }}>{P.tryLimitBtn}</button>
          {P.tryLimitHint}
        </div>
      )}

      {validation && (
        <div
          className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${
            validation.valid
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-700'
          }`}
        >
          {validation.valid ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <XCircle className="h-4 w-4 shrink-0" />}
          <span className="font-mono">{validation.message}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Left: YAML editor */}
        <section className="flex flex-col rounded-lg border border-border bg-white shadow-sm overflow-hidden">
          <div className="flex items-center justify-between border-b border-border bg-slate-50/70 px-4 py-2.5">
            <span className="text-xs font-semibold text-slate-800">{P.draftTitle}</span>
            <button
              type="button"
              disabled={busy || !draftYAML.trim()}
              onClick={() => void onValidate()}
              className="rounded-md border border-border bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              {P.validateBtn}
            </button>
          </div>
          <textarea
            value={draftYAML}
            onChange={(e) => setDraftYAML(e.target.value)}
            spellCheck={false}
            rows={24}
            className="w-full flex-1 resize-y bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100 focus:outline-none"
          />
        </section>

        {/* Right: Replay Diff */}
        <section className="flex flex-col rounded-lg border border-border bg-white shadow-sm overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-slate-50/70 px-4 py-2.5">
            <span className="text-xs font-semibold text-slate-800">{P.replayTitle}</span>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={uploadedJSONL ? 'upload' : fixtureName}
                onChange={(e) => {
                  setUploadedJSONL('');
                  setUploadName('');
                  setFixtureName(e.target.value);
                }}
                className="max-w-full rounded border border-border bg-white px-2 py-1 text-[11px] text-slate-700"
              >
                <option value={selectedTool || 'refund_order'}>{isBundle ? P.noBuiltinCases : `${P.builtinPrefix} ${selectedTool || 'refund_order'}`}</option>
                {uploadedJSONL && <option value="upload">{P.filePrefix} {uploadName}</option>}
              </select>
              <label className="inline-flex cursor-pointer items-center gap-1 rounded border border-border bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50">
                <Upload className="h-3 w-3" />
                <span>JSONL</span>
                <input
                  type="file"
                  accept=".jsonl,.json,.txt"
                  className="hidden"
                  onChange={(e) => void onFileUpload(e.target.files?.[0])}
                />
              </label>
              <button
                type="button"
                disabled={busy || !draftYAML.trim() || (isBundle && !uploadedJSONL)}
                onClick={() => void onReplay()}
                className="inline-flex items-center gap-1 rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <Play className="h-3 w-3" />
                <span>{P.runReplayBtn}</span>
              </button>
            </div>
          </div>

          {!report ? (
            <div className="flex flex-1 min-h-[280px] items-center justify-center p-8 text-center text-xs text-slate-400">
              {P.emptyReplay}
            </div>
          ) : (
            <div className="flex-1 overflow-x-auto">
              <div className="flex items-center gap-4 border-b border-border px-4 py-2 text-xs">
                <span>
                  {P.totalLabel} <strong className="font-mono">{report.total}</strong>
                </span>
                <span className={report.changed > 0 ? 'text-amber-700' : 'text-emerald-700'}>
                  {P.changedLabel} <strong className="font-mono">{report.changed}</strong>
                </span>
                {(() => {
                  const invalidCount = report.results.filter(
                    (r) =>
                      r.baseline.reason_code === 'INVALID_ACTION' ||
                      r.candidate?.reason_code === 'INVALID_ACTION' ||
                      r.baseline.reason_code === 'EVALUATION_ERROR',
                  ).length;
                  return invalidCount > 0 ? (
                    <span className="text-rose-700">
                      {P.invalidLabel} <strong className="font-mono">{invalidCount}</strong>
                    </span>
                  ) : null;
                })()}
              </div>
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-3 py-2">{P.colCase}</th>
                    <th className="px-3 py-2">{P.colBaseline}</th>
                    <th className="px-3 py-2">{P.colDraft}</th>
                    <th className="px-3 py-2">{P.colCost}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {report.results.map((r) => (
                    <tr key={r.case} className={r.changed ? 'bg-amber-50/70' : ''}>
                      <td className="px-3 py-2 font-mono text-slate-800">
                        <div>{r.case}</div>
                        <div className="text-[10px] text-slate-500">
                          {r.baseline.reason_code}
                          {r.changed && r.candidate ? ` → ${r.candidate.reason_code}` : ''}
                        </div>
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge value={r.baseline.decision} />
                      </td>
                      <td className="px-3 py-2">
                        {r.candidate ? <StatusBadge value={r.candidate.decision} /> : '—'}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-500">
                        {r.candidate?.cel_cost ?? r.baseline.cel_cost}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {activePolicy && <BundleSettings policy={activePolicy} />}

      {activePolicy && activePolicy.rules && activePolicy.rules.length > 0 && (
        <section className="rounded-lg border border-border bg-white shadow-sm overflow-hidden">
          <div className="border-b border-border bg-slate-50/70 px-4 py-2.5 text-xs font-semibold text-slate-800">
            {P.activeRulesTitle} ({activePolicy.rules.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-slate-50 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-4 py-2">{P.colRuleId}</th>
                  <th className="px-4 py-2">{P.colDecision}</th>
                  <th className="px-4 py-2">{P.colReason}</th>
                  <th className="px-4 py-2">{P.colRouteGov}</th>
                  <th className="px-4 py-2">{P.colNotify}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {activePolicy.rules.map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-2 font-mono text-slate-900">{r.id}</td>
                    <td className="px-4 py-2"><StatusBadge value={r.decision} /></td>
                    <td className="px-4 py-2 font-mono text-slate-600">{r.reason_code}</td>
                    <td className="px-4 py-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {r.approval_route ? (
                          <span className="rounded bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] text-amber-800 ring-1 ring-amber-200">
                            {r.approval_route}
                          </span>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                        {r.disallow_self_approval && (
                          <span className="rounded bg-rose-50 px-1.5 py-0.5 text-[10px] font-medium text-rose-700 ring-1 ring-rose-200">
                            {P.noSelfApproval}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-2">
                      {r.notify && r.notify.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {r.notify.map((ch) => (
                            <span key={ch} className="rounded border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] text-sky-800">
                              {ch}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
