import { Check, Lock, Play, Plus, RotateCcw, ShieldAlert, Trash2, Upload, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { fill, useI18n } from '../i18n';
import { explainError } from '../i18n/explain';
import { useCatalog } from '../i18n/catalog';
import { useWords } from '../i18n/words';
import type {
  AlertDeliveryStatus,
  AlertNotifyStatus,
  PublicWatchRuleSummary,
  TenantWatchView,
  WatchKeywordOperator,
  WatchMatchMode,
  WatchReplayReport,
  WatchRuleSummary,
  WatchSeverity,
} from '../types';
import { editableWatches, serializeWatchesYAML, slugifyWatchId } from '../watches';
import { mergeRuleYAML } from '../ruleYaml';
import { RuleDiff } from './RuleDiff';
import { Art } from './art';
import { CopyHash, formatTime, Note, Tabs } from './ui';

const SEVERITY_DOT: Record<WatchSeverity, string> = {
  critical: '#dc2626',
  high: '#ea580c',
  warning: '#d97706',
  info: '#64748b',
};

const DELIVERY_DOT: Record<string, string> = {
  NOTIFIED: '#16a34a',
  PARTIAL: '#d97706',
  FAILED: '#dc2626',
  PENDING: '#2563eb',
  PREVIEW: '#0284c7',
  SUPPRESSED: '#7c3aed',
  NONE: '#94a3b8',
};

export function WatchSeverityBadge({ severity }: { severity: WatchSeverity }) {
  const { t } = useI18n();
  const label = t.watches.severity[severity] || severity.toUpperCase();
  const dot = SEVERITY_DOT[severity] || '#64748b';
  return (
    <span
      title={severity}
      className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold tracking-[0.015em] text-slate-800"
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: dot }} aria-hidden="true" />
      {label}
    </span>
  );
}

export function AlertDeliveryBadge({ status }: { status: AlertNotifyStatus | AlertDeliveryStatus }) {
  const { t } = useI18n();
  const label = (t.watches.delivery as Record<string, string>)[status] || status;
  const dot = DELIVERY_DOT[status] || '#94a3b8';
  return (
    <span
      title={status}
      className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700"
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: dot }} aria-hidden="true" />
      {label}
    </span>
  );
}

function WatchStageGuide() {
  return <p className="text-sm text-slate-600">{useCatalog()('lifecycle')}</p>;
}

type WatchCountListener = (tool: string, count: number) => void;

export function WatchStudio({ tool, isBundle, onActiveCount }: {
  tool: string; isBundle?: boolean; onActiveCount: WatchCountListener;
}) {
  const { token, meta } = useAuth();
  if (!tool) return null;
  if (!meta?.approver.watch_admin) {
    return <ReadOnlyWatchSummary tool={tool} token={token} />;
  }
  return <AdminWatchEditor key={tool} tool={tool} token={token} isBundle={!!isBundle} onActiveCount={onActiveCount} />;
}

export function watchDraft(v: TenantWatchView) {
  const rules = editableWatches(v.rules);
  if (!v.mandatory_rules.length || v.source !== 'file') return { rules, text: v.watches_yaml, readOnly: false };
  try {
    const text = mergeRuleYAML(v.watches_yaml, 'watches', v.rules, rules, rows =>
      serializeWatchesYAML({toolName: v.tool, toolVersion: v.tool_version, rules: rows}));
    return { rules, text, readOnly: false };
  } catch {
    return { rules, text: v.watches_yaml, readOnly: true };
  }
}

function ReadOnlyWatchSummary({ tool, token }: { tool: string; token: string }) {
  const { t } = useI18n();
  const W = t.watches;
  const [watches, setWatches] = useState<PublicWatchRuleSummary[]>([]);
  const [error, setError] = useState('');

  useEffect(() => {
    const ctrl = new AbortController();
    setError('');
    api.action(token, tool, ctrl.signal).then(
      (info) => {
        if (!ctrl.signal.aborted) {
          setWatches(info.public_watches || []);
        }
      },
      (e) => {
        if (!ctrl.signal.aborted) setError(explainError(e, t, t.console.error));
      },
    );
    return () => ctrl.abort();
  }, [token, tool, t]);

  return (
    <div className="space-y-3">
      <Note kind="info">{W.readOnlyHint}</Note>
      {error && <Note kind="err">{error}</Note>}
      <section className="card overflow-hidden" aria-label={W.readOnlyTitle}>
        <div className="card-head">
          <h3 className="card-title">{W.readOnlyTitle}</h3>
        </div>
        {watches.length === 0 ? (
          <p className="p-6 text-center text-sm text-slate-500">{t.console.noData}</p>
        ) : (
          <div className="divide-y divide-border">
            {watches.map((w) => (
              <article key={w.id} className="px-4 py-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h4 className="font-semibold text-slate-900">
                      {w.name}
                      {w.mandatory && (
                        <span className="ml-2 inline-flex items-center gap-1 rounded-[4px] border border-border bg-[#fafafa] px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-600">
                          <Lock className="h-3 w-3" aria-hidden="true" />
                          {W.mandatoryBadge}
                        </span>
                      )}
                    </h4>
                    <p className="mt-1 text-sm text-slate-600">{W.summaryHint}</p>
                  </div>
                  <WatchSeverityBadge severity={w.severity} />
                </div>
                <dl className="mt-3 grid gap-2 text-xs sm:grid-cols-3">
                  <div className="rounded-[4px] border border-border bg-[#fafafa] px-3 py-2">
                    <dt className="text-slate-500">{W.hasKeywords}</dt>
                    <dd className="mt-0.5 font-medium text-slate-900">{w.has_keywords ? t.console.yes : t.console.no}</dd>
                  </div>
                  <div className="rounded-[4px] border border-border bg-[#fafafa] px-3 py-2">
                    <dt className="text-slate-500">{W.hasCondition}</dt>
                    <dd className="mt-0.5 font-medium text-slate-900">{w.has_condition ? t.console.yes : t.console.no}</dd>
                  </div>
                  <div className="rounded-[4px] border border-border bg-[#fafafa] px-3 py-2">
                    <dt className="text-slate-500">{W.hasNotify}</dt>
                    <dd className="mt-0.5 font-medium text-slate-900">{w.has_notify ? t.console.yes : t.console.no}</dd>
                  </div>
                </dl>
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

type WatchTab = 'visual' | 'yaml' | 'replay' | 'history';

function AdminWatchEditor({ tool, token, isBundle, onActiveCount }: {
  tool: string; token: string; isBundle: boolean; onActiveCount: WatchCountListener;
}) {
  const { t } = useI18n();
  const { tool: toolWord } = useWords();
  const W = t.watches;

  const [view, setView] = useState<TenantWatchView | null>(null);
  useEffect(() => {
    if (view?.tool === tool) onActiveCount(tool, view.rule_count);
  }, [view, tool, onActiveCount]);
  const cat = useCatalog();
  const [tab, setTab] = useState<WatchTab>('visual');
  const [rules, setRules] = useState<WatchRuleSummary[]>([]);
  const [draftYAML, setDraftYAML] = useState('');
  const [readOnly, setReadOnly] = useState(false);
  const [keywordInputs, setKeywordInputs] = useState<Record<number, string>>({});

  const [replaySource, setReplaySource] = useState<'history' | 'builtin' | 'upload'>('history');
  const [uploadedJSONL, setUploadedJSONL] = useState('');
  const [uploadName, setUploadName] = useState('');
  const [report, setReport] = useState<WatchReplayReport | null>(null);
  const [acked, setAcked] = useState<Record<string, boolean>>({});
  const [publishReason, setPublishReason] = useState('');

  const [reverting, setReverting] = useState(false);
  const [revertReason, setRevertReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null);

  const [yamlEdited, setYamlEdited] = useState(false);
  const [loadError, setLoadError] = useState<unknown>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    const v = await api.watch(token, tool, signal);
    if (signal?.aborted) return;
    const draft = watchDraft(v);
    setView(v);
    setRules(draft.rules);
    // Keep the original source until a visual edit actually changes it.
    // Mandatory file rules are inherited, so they cannot appear in a draft.
    setDraftYAML(draft.text);
    setReadOnly(draft.readOnly);
    if (draft.readOnly) setTab('yaml');
    setYamlEdited(false);
    setKeywordInputs({});
    setReport(null);
    setAcked({});
    setLoadError(null);
  }, [token, tool]);

  useEffect(() => {
    const ctrl = new AbortController();
    void load(ctrl.signal).catch((e) => {
      if (!ctrl.signal.aborted) setLoadError(e);
    });
    return () => ctrl.abort();
  }, [load]);

  const updateVisualRules = (next: WatchRuleSummary[]) => {
    setReport(null);
    setAcked({});
    if (!view || readOnly) return;
    try {
      const text = mergeRuleYAML(draftYAML, 'watches', rules, next, rows =>
        serializeWatchesYAML({ toolName: view.tool, toolVersion: view.tool_version, rules: rows }));
      setRules(next);
      setDraftYAML(text);
      setNotice(null);
    } catch {
      setNotice({kind: 'err', text: cat('mergeFailed')});
    }
  };

  const onSwitchTab = async (nextTab: WatchTab) => {
    if (busy || (readOnly && nextTab === 'replay')) return;
    if (nextTab === 'visual' && yamlEdited) {
      setBusy(true);
      setNotice(null);
      try {
        // Parse with the very same strict compiler that will publish it.
        // Never infer a partial rule set from malformed or unsupported YAML.
        const parsed = await api.validateWatch(token, tool, draftYAML);
        setRules(editableWatches(parsed.rules));
        setKeywordInputs({});
        setYamlEdited(false);
      } catch (e) {
        setTab('yaml');
        setNotice({ kind: 'err', text: explainError(e, t, t.errors.watch_invalid) });
        return;
      } finally {
        setBusy(false);
      }
    }
    setTab(nextTab);
  };

  const addRule = () => {
    const defaultField = view?.allowed_fields.find((f) => f.kind === 'argument')?.path || 'action.intent_summary';
    let idx = rules.length + 1;
    while (rules.some((r) => r.id === `watch-custom-${idx}`)) idx++;
    const next: WatchRuleSummary = {
      id: `watch-custom-${idx}`,
      name: fill(W.defaultRuleName, { n: idx }),
      severity: 'warning',
      fields: [defaultField],
      match_mode: 'contains',
      keyword_operator: 'any',
      keywords: [],
      condition: '',
      notify: [],
    };
    setKeywordInputs(prev=>Object.fromEntries(Object.entries(prev).map(([i,v])=>[Number(i)+1,v])));
    updateVisualRules([next, ...rules]);
    requestAnimationFrame(()=>document.getElementById('watch-0')?.scrollIntoView({block:'start'}));
  };

  const patchRule = (index: number, patch: Partial<WatchRuleSummary>) => {
    const next = rules.map((r, i) => {
      if (i !== index) return r;
      const merged = { ...r, ...patch };
      if (merged.severity === 'info') {
        merged.notify = [];
      }
      return merged;
    });
    updateVisualRules(next);
  };

  const removeRule = (index: number) => {
    setKeywordInputs((prev) => Object.fromEntries(Object.entries(prev)
      .filter(([i]) => Number(i) !== index)
      .map(([i, value]) => [Number(i) > index ? Number(i) - 1 : Number(i), value])));
    updateVisualRules(rules.filter((_, i) => i !== index));
  };

  const addKeyword = (index: number) => {
    const raw = (keywordInputs[index] || '').trim();
    if (!raw) return;
    const parts = raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const existing = rules[index].keywords || [];
    const merged = [...existing];
    for (const p of parts) {
      if (!merged.some((k) => k.toLowerCase() === p.toLowerCase())) {
        merged.push(p);
      }
    }
    const fields=rules[index].fields?.length ? rules[index].fields : ['action.intent_summary'];
    patchRule(index, { keywords: merged,fields });
    setKeywordInputs((prev) => ({ ...prev, [index]: '' }));
  };

  const toggleField = (index: number, fieldPath: string) => {
    const cur = rules[index].fields || [];
    const next = cur.includes(fieldPath) ? cur.filter((f) => f !== fieldPath) : [...cur, fieldPath];
    patchRule(index, { fields: next });
  };

  const toggleChannel = (index: number, channelId: string) => {
    const cur = rules[index].notify || [];
    const exists = cur.some((n) => n.channel === channelId);
    const next = exists
      ? cur.filter((n) => n.channel !== channelId)
      : [...cur, { channel: channelId, include_summary: false }];
    patchRule(index, { notify: next });
  };

  const toggleIncludeSummary = (index: number, channelId: string, allowWatchSummary: boolean) => {
    if (!allowWatchSummary) return;
    const cur = rules[index].notify || [];
    const next = cur.map((n) => (n.channel === channelId ? { ...n, include_summary: !n.include_summary } : n));
    patchRule(index, { notify: next });
  };

  const onValidate = async () => {
    if (readOnly) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await api.validateWatch(token, tool, draftYAML);
      setNotice({
        kind: 'ok',
        text: fill(W.validatedMsg, {
          count: res.rule_count || 0,
          version: (res.watch_version || '').slice(0, 15),
        }),
      });
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, t.errors.watch_invalid) });
    } finally {
      setBusy(false);
    }
  };

  const onFileUpload = async (file?: File) => {
    if (!file) return;
    if (file.size > 1 << 20) {
      setNotice({ kind: 'err', text: t.policies.fileTooLarge });
      return;
    }
    setBusy(true);
    try {
      const text = await file.text();
      setUploadedJSONL(text);
      setUploadName(file.name);
      setReplaySource('upload');
      setReport(null);
      setAcked({});
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, t.policies.replayFailed) });
    } finally {
      setBusy(false);
    }
  };

  const onReplay = async () => {
    if (readOnly) return;
    setBusy(true);
    setNotice(null);
    setReport(null);
    setAcked({});
    try {
      const res = await api.replayWatch(token, tool, {
        watches_yaml: draftYAML,
        source: replaySource,
        ...(replaySource === 'upload' ? { cases_jsonl: uploadedJSONL } : {}),
      });
      setReport(res);
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, t.policies.replayFailed) });
    } finally {
      setBusy(false);
    }
  };

  const onPublish = async () => {
    if (!view || !report || readOnly) return;
    setBusy(true);
    setNotice(null);
    try {
      const findings = (report.findings || []).filter((f) => acked[f]);
      const res = await api.publishWatch(token, tool, {
        watches_yaml: draftYAML,
        expected_seq: view.seq,
        acknowledged_report_hash: report.report_hash,
        acknowledged_findings: findings,
        reason: publishReason.trim(),
        report,
        report_signature: report.report_signature,
      });
      setPublishReason('');
      await load();
      setNotice({
        kind: 'ok',
        text: fill(W.publishedOk, {
          version: res.head.watch_version.slice(0, 15),
          seq: res.head.seq,
        }),
      });
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, t.console.error) });
    } finally {
      setBusy(false);
    }
  };

  const onRevertToFile = async () => {
    if (!view || !revertReason.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await api.useWatchFile(token, tool, {
        expected_seq: view.seq,
        reason: revertReason.trim(),
      });
      setReverting(false);
      setRevertReason('');
      await load();
      setNotice({
        kind: 'ok',
        text: fill(W.revertedOk, { seq: res.head.seq }),
      });
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, t.console.error) });
    } finally {
      setBusy(false);
    }
  };

  if (!view) {
    if (!loadError) return <p className="empty">…</p>;
    return <Note kind="err">
      {explainError(loadError, t, t.console.error)}
      <button type="button" className="btn-quiet ml-2" onClick={() => {
        setLoadError(null);
        void load().catch(setLoadError);
      }}>{t.common.refresh}</button>
    </Note>;
  }

  const requiredFindings = (report?.findings || []).filter((f) => f !== 'INTERFERENCE_DETECTED');
  const allFindingsAcked = requiredFindings.every((f) => acked[f]);
  const blockedByInterference = (report?.business_decisions_changed || 0) > 0;
  const skippedTotal = Object.values(report?.skipped_samples || {}).reduce((a, b) => a + b, 0);

  return (
    <fieldset disabled={busy} aria-busy={busy} className="min-w-0 space-y-3">
      {notice && <Note kind={notice.kind}>{notice.text}</Note>}
      {readOnly && <Note kind="warn">{cat('watchReadOnlySource')} <button type="button" className="btn-quiet" onClick={() => void load().catch((e) => setNotice({kind:'err', text:explainError(e,t,t.console.error)}))}>{t.common.refresh}</button></Note>}

      {/* Active Watch source & version header */}
      <section className="card px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-[#fafafa] px-2.5 py-1 font-mono font-semibold text-slate-800">
              {view.source === 'release' ? fill(W.sourceRelease, { seq: view.seq }) : W.sourceFile}
            </span>
            <span className="text-slate-500">watch_version:</span>
            <CopyHash value={view.watch_version} length={16} />
            <span className="text-slate-500">policy_version:</span>
            <CopyHash value={view.policy_version} length={14} />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {view.source === 'release' && !reverting && (
              <button type="button" disabled={busy} onClick={() => setReverting(true)} className="btn-quiet">
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                {W.revertToFileBtn}
              </button>
            )}
            <button type="button" disabled={busy || readOnly || !draftYAML.trim()} onClick={() => void onValidate()} className="btn-quiet">
              {W.validateWatchBtn}
            </button>
          </div>
        </div>

        {reverting && (
          <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-border pt-3">
            <input
              value={revertReason}
              onChange={(e) => setRevertReason(e.target.value)}
              placeholder={W.revertReasonPlaceholder}
              className="input !mt-0 min-w-[16rem] flex-1"
            />
            <button
              type="button"
              disabled={busy || !revertReason.trim()}
              onClick={() => void onRevertToFile()}
              className="btn-primary"
            >
              {W.confirmRevertBtn}
            </button>
            <button type="button" onClick={() => setReverting(false)} className="btn-quiet">
              {t.common.cancel}
            </button>
          </div>
        )}
      </section>

      {/* Locked Platform Mandatory Rules */}
      {view.mandatory_rules.length > 0 && (
        <section className="card border-l-2 border-l-slate-900 bg-[#fafafa] px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900">
              <Lock className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
              {W.mandatoryTitle}
            </h3>
            <span className="font-mono text-xs text-slate-500">{view.mandatory_rules.length}</span>
          </div>
          <p className="mt-1 text-xs text-slate-600">{W.mandatoryHint}</p>
          <div className="mt-2.5 flex flex-wrap gap-2">
            {view.mandatory_rules.map((m) => (
              <div
                key={m.id}
                className="inline-flex flex-wrap items-center gap-2 rounded-[4px] border border-border bg-white px-2.5 py-1 text-xs"
              >
                <WatchSeverityBadge severity={m.severity} />
                <span className="font-medium text-slate-900">{m.name}</span>
                <code className="font-mono text-[11px] text-slate-500">{m.id}</code>
              </div>
            ))}
          </div>
        </section>
      )}


      <WatchStageGuide />

      {/* Sub-navigation */}
      <Tabs
        label={W.watchTrack}
        value={tab}
        onChange={onSwitchTab}
        items={[
          { key: 'visual', label: W.tabVisual, badge: rules.length },
          { key: 'yaml', label: W.tabYaml },
          ...(!readOnly ? [{ key: 'replay' as const, label: W.tabReplay }] : []),
          { key: 'history', label: W.tabHistory, badge: view.activations?.length || 0 },
        ]}
      />

      {/* 1. VISUAL BUILDER */}
      {tab === 'visual' && (
        <fieldset disabled={readOnly} className="min-w-0 space-y-3">
          {rules.length > 0 && <div className="flex justify-end"><button className="btn-primary" type="button" onClick={addRule}><Plus size={15}/>{W.addRuleBtn}</button></div>}
          {rules.length === 0 ? (
            <div className="card p-6 text-center text-sm text-slate-600">
              <p>{W.emptyTenantRules}</p>
              <button type="button" onClick={addRule} className="btn-primary mt-3">
                <Plus className="h-4 w-4" aria-hidden="true" />
                {W.addRuleBtn}
              </button>
            </div>
          ) : (
            rules.map((rule, idx) => (
              <section key={idx} id={"watch-"+idx} className="card space-y-4 p-4">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-3">
                  <div className="grid flex-1 gap-3 sm:grid-cols-3">
                    <div>
                      <label className="label">{W.ruleNameLabel}</label>
                      <input
                        value={rule.name}
                        onChange={(e) => {
                          const name = e.target.value;
                          const autoId =
                            !rule.id || rule.id.startsWith('watch-custom-')
                              ? slugifyWatchId(name, idx + 1)
                              : rule.id;
                          patchRule(idx, { name, id: autoId });
                        }}
                        placeholder={W.ruleNamePlaceholder}
                        className="input"
                      />
                    </div>
                    <div>
                      <label className="label">{W.ruleIdLabel}</label>
                      <input
                        value={rule.id}
                        onChange={(e) => patchRule(idx, { id: e.target.value })}
                        className="input font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label className="label">{W.severityLabel}</label>
                      <select
                        value={rule.severity}
                        onChange={(e) => patchRule(idx, { severity: e.target.value as WatchSeverity })}
                        className="input"
                      >
                        {(['critical', 'high', 'warning', 'info'] as WatchSeverity[]).map((sev) => (
                          <option key={sev} value={sev}>
                            {W.severity[sev]}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => removeRule(idx)}
                    className="btn-quiet text-slate-600 hover:text-[#dc2626]"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    {W.removeRuleBtn}
                  </button>
                </div>

                {(!rule.condition || /^event\.state == "(SUCCEEDED|FAILED|UNKNOWN)"$/.test(rule.condition)) &&
                  <label className="flex flex-wrap items-center gap-3 text-xs font-medium">
                    {cat('event')}
                    <select className="input !mt-0 !w-auto" value={rule.condition || ''} onChange={e=>{
                      const condition=e.target.value;
                      const fields=condition && !rule.keywords?.length ? [] : rule.fields;
                      patchRule(idx,{condition,fields});
                    }}>
                      <option value="">{cat('any')}</option>
                      <option value={'event.state == "SUCCEEDED"'}>{cat('success')}</option>
                      <option value={'event.state == "FAILED"'}>{cat('failed')}</option>
                      <option value={'event.state == "UNKNOWN"'}>{cat('unknown')}</option>
                    </select>
                  </label>}
                {/* Monitored fields + Keyword matching */}
                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="space-y-3">
                    <div>
                      <span className="label">{W.fieldsLabel}</span>
                      <div className="mt-1.5 flex flex-wrap gap-2">
                        {view.allowed_fields.map((f) => {
                          const checked = (rule.fields || []).includes(f.path);
                          return (
                            <label
                              key={f.path}
                              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-[4px] border px-2.5 py-1 font-mono text-xs ${
                                checked
                                  ? 'border-slate-900 bg-slate-900 text-white'
                                  : 'border-border bg-white text-slate-700 hover:border-slate-400'
                              }`}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleField(idx, f.path)}
                                className="sr-only"
                              />
                              {f.path}
                            </label>
                          );
                        })}
                      </div>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label className="label">{W.matchModeLabel}</label>
                        <select
                          value={rule.match_mode || 'contains'}
                          onChange={(e) => patchRule(idx, { match_mode: e.target.value as WatchMatchMode })}
                          className="input"
                        >
                          {(['contains', 'word', 'exact'] as WatchMatchMode[]).map((m) => (
                            <option key={m} value={m}>
                              {W.matchModes[m]}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label className="label">{W.keywordOpLabel}</label>
                        <select
                          value={rule.keyword_operator || 'any'}
                          onChange={(e) => patchRule(idx, { keyword_operator: e.target.value as WatchKeywordOperator })}
                          className="input"
                        >
                          {(['any', 'all'] as WatchKeywordOperator[]).map((op) => (
                            <option key={op} value={op}>
                              {W.keywordOps[op]}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div>
                      <label className="label">{W.keywordsLabel}</label>
                      <div className="mt-1 flex gap-2">
                        <input
                          value={keywordInputs[idx] || ''}
                          onChange={(e) => setKeywordInputs((prev) => ({ ...prev, [idx]: e.target.value }))}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault();
                              addKeyword(idx);
                            }
                          }}
                          placeholder={W.keywordInputPlaceholder}
                          className="input !mt-0 flex-1"
                        />
                        <button type="button" onClick={() => addKeyword(idx)} className="btn-quiet">
                          {W.addKeywordBtn}
                        </button>
                      </div>
                      {(rule.keywords || []).length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {(rule.keywords || []).map((kw) => (
                            <span
                              key={kw}
                              className="inline-flex items-center gap-1 rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 font-mono text-xs text-slate-800"
                            >
                              {kw}
                              <button
                                type="button"
                                aria-label={fill(W.removeKeywordAria, { keyword: kw })}
                                onClick={() =>
                                  patchRule(idx, { keywords: (rule.keywords || []).filter((k) => k !== kw) })
                                }
                                className="text-slate-400 hover:text-slate-900"
                              >
                                <X className="h-3 w-3" />
                              </button>
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Notification Channels & Summary Privacy + Optional CEL */}
                  <div className="space-y-3">
                    <div>
                      <span className="label">{W.channelsLabel}</span>
                      {rule.severity === 'info' ? (
                        <p className="mt-1.5 rounded-[5px] border border-border bg-[#fafafa] px-3 py-2 text-xs text-slate-600">
                          {W.infoConsoleOnlyHint}
                        </p>
                      ) : view.authorized_channels.length === 0 ? (
                        <p className="mt-1.5 rounded-[5px] border border-border bg-[#fafafa] px-3 py-2 text-xs text-slate-600">
                          {W.noChannelsConfigured}
                        </p>
                      ) : (
                        <div className="mt-1.5 space-y-2">
                          {view.authorized_channels.map((ch) => {
                            const selected = (rule.notify || []).find((n) => n.channel === ch.id);
                            return (
                              <div
                                key={ch.id}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-[5px] border border-border bg-[#fafafa] px-3 py-2 text-xs"
                              >
                                <label className="inline-flex cursor-pointer items-center gap-2 font-mono font-medium text-slate-900">
                                  <input
                                    type="checkbox"
                                    checked={!!selected}
                                    onChange={() => toggleChannel(idx, ch.id)}
                                    className="accent-accent-600"
                                  />
                                  #{ch.id}
                                  <span className="text-[11px] font-normal text-slate-500">({ch.type})</span>
                                </label>
                                {selected && (
                                  <label
                                    title={!ch.allow_watch_summary ? W.summaryLockedByServer : undefined}
                                    className={`inline-flex items-center gap-1.5 ${
                                      ch.allow_watch_summary
                                        ? 'cursor-pointer text-slate-700'
                                        : 'cursor-not-allowed text-slate-400'
                                    }`}
                                  >
                                    <input
                                      type="checkbox"
                                      disabled={!ch.allow_watch_summary}
                                      checked={ch.allow_watch_summary && selected.include_summary}
                                      onChange={() => toggleIncludeSummary(idx, ch.id, ch.allow_watch_summary)}
                                      className="accent-accent-600"
                                    />
                                    <span>{W.includeSummaryToggle}</span>
                                    {!ch.allow_watch_summary && <Lock className="h-3 w-3 shrink-0" aria-hidden="true" />}
                                  </label>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    <details open={!!rule.condition && !/^event\.state == "(SUCCEEDED|FAILED|UNKNOWN)"$/.test(rule.condition)} className="rounded-[5px] border border-border bg-white p-3">
                      <summary className="cursor-pointer text-xs font-medium text-slate-700">
                        {W.advancedConditionTitle}
                      </summary>
                      <div className="mt-2 space-y-1.5">
                        <textarea
                          rows={Math.min(10, Math.max(2, (rule.condition || '').split('\n').length))}
                          value={rule.condition || ''}
                          onChange={(e) => patchRule(idx, { condition: e.target.value })}
                          placeholder={W.conditionPlaceholder}
                          className="input !mt-0 font-mono text-xs"
                        />
                        {!view.has_inspector && (
                          <p className="text-[11px] text-slate-500">{W.wasmInspectorNote}</p>
                        )}
                      </div>
                    </details>
                  </div>
                </div>
              </section>
            ))
          )}

          {rules.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button type="button" onClick={addRule} className="btn-quiet">
                <Plus className="h-4 w-4" aria-hidden="true" />
                {W.addRuleBtn}
              </button>
              <button
                type="button"
                onClick={() => {
                  setTab('replay');
                  void onReplay();
                }}
                className="btn-primary"
              >
                <Play className="h-4 w-4" aria-hidden="true" />
                {W.runWatchReplayBtn}
              </button>
            </div>
          )}
        </fieldset>
      )}

      {/* 2. YAML SOURCE */}
      {tab === 'yaml' && (
        <section className="card flex flex-col overflow-hidden">
          <div className="card-head">
            <h3 className="card-title">{W.tabYaml}</h3>
            <div className="flex items-center gap-2">
              <button type="button" disabled={busy || readOnly || !draftYAML.trim()} onClick={() => void onValidate()} className="btn-quiet">
                {W.validateWatchBtn}
              </button>
              <button
                type="button"
                disabled={busy || readOnly || !draftYAML.trim()}
                onClick={() => {
                  setTab('replay');
                  void onReplay();
                }}
                className="btn-primary"
              >
                <Play className="h-4 w-4" aria-hidden="true" />
                {W.runWatchReplayBtn}
              </button>
            </div>
          </div>
          <textarea
            aria-label={W.tabYaml}
            readOnly={readOnly}
            value={draftYAML}
            onChange={(e) => {
              setDraftYAML(e.target.value);
              setYamlEdited(true);
              setReport(null);
              setAcked({});
            }}
            spellCheck={false}
            rows={16}
            className="min-h-[22rem] w-full flex-1 resize-none border-t border-border bg-[#fafafa] p-4 font-mono text-xs leading-relaxed text-slate-900"
          />
        </section>
      )}

      {/* 3. DUAL-TRACK REPLAY & BOUND PUBLISH */}
      {tab === 'replay' && !readOnly && (
        <div className="space-y-3">
          <section className="card overflow-hidden">
            <div className="card-head">
              <h3 className="card-title">{W.tabReplay}</h3>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label={W.replaySourceAria}
                  value={replaySource}
                  onChange={(e) => {
                    setReplaySource(e.target.value as 'history' | 'builtin' | 'upload');
                    setReport(null);
                    setAcked({});
                  }}
                  className="input !mt-0 !w-auto"
                >
                  <option value="history">{W.replaySourceHistory}</option>
                  {!isBundle && <option value="builtin">{W.replaySourceBuiltin} ({toolWord(tool)})</option>}
                  {uploadedJSONL && <option value="upload">{W.replaySourceUpload}: {uploadName}</option>}
                </select>
                <label className="btn-quiet cursor-pointer" aria-label={W.uploadJsonlLabel}>
                  <Upload className="h-4 w-4" aria-hidden="true" />
                  {W.uploadJsonlLabel}
                  <input
                    type="file"
                    accept=".jsonl,.json,.txt"
                    className="sr-only"
                    onChange={(e) => void onFileUpload(e.target.files?.[0])}
                  />
                </label>
                <button
                  type="button"
                  disabled={busy || !draftYAML.trim() || (replaySource === 'upload' && !uploadedJSONL)}
                  onClick={() => void onReplay()}
                  className="btn-primary"
                >
                  <Play className="h-4 w-4" aria-hidden="true" />
                  {W.runWatchReplayBtn}
                </button>
              </div>
            </div>

            {!report ? (
              <div className="flex min-h-[12rem] flex-col items-center justify-center p-6 text-center text-sm text-slate-500">
                <Art name="records" className="mb-2.5 h-9 w-9" />
                {W.emptyWatchReplay}
              </div>
            ) : (
              <div className="space-y-4 p-4">
                <p className="text-xs text-slate-600">
                  {report.sample_source === 'history' || (!report.sample_source && replaySource === 'history')
                    ? fill(W.replayWindowHistory, { days: report.window_days || 7, count: report.sampled_count ?? report.total_samples })
                    : report.sample_source === 'builtin'
                      ? fill(W.replayWindowBuiltin, { count: report.sampled_count ?? report.total_samples })
                      : fill(W.replayWindowUpload, { count: report.sampled_count ?? report.total_samples })}
                </p>
                {/* 8 Dual-Track Metrics Grid */}
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <div className="rounded-[5px] border border-border bg-[#fafafa] p-3">
                    <div className="text-xs text-slate-500">{W.metrics.businessChanged}</div>
                    <div className="mt-1 font-mono text-sm font-semibold">
                      {report.business_decisions_changed === 0 ? (
                        <span className="inline-flex items-center gap-1 text-[#16a34a]">
                          <Check className="h-4 w-4" />
                          {W.metrics.nonInterfering}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-[#dc2626]">
                          <ShieldAlert className="h-4 w-4" />
                          {report.business_decisions_changed}
                        </span>
                      )}
                    </div>
                  </div>
                  <MetricTile label={W.metrics.alertsAdded} value={report.alerts_added} prefix="+" />
                  <MetricTile label={W.metrics.alertsRemoved} value={report.alerts_removed} prefix="-" />
                  <MetricTile label={W.metrics.severityChanged} value={report.severity_changed} />
                  <MetricTile label={W.metrics.channelsChanged} value={report.channels_changed} />
                  <MetricTile label={W.metrics.summaryChanged} value={report.summary_exposure_changed} />
                  <MetricTile
                    label={W.metrics.evalErrors}
                    value={report.evaluation_errors}
                    danger={report.evaluation_errors > 0}
                  />
                  <MetricTile
                    label={W.metrics.skipped}
                    value={skippedTotal}
                    sub={
                      report.skipped_samples
                        ? Object.entries(report.skipped_samples)
                            .map(([k, v]) => `${W.skipReasons[k] || k}: ${v}`)
                            .join(', ')
                        : undefined
                    }
                  />
                </div>

                <RuleDiff before={view.watches_yaml} after={draftYAML} inherited={!!view.mandatory_rules.length && view.source === 'file'}/>
                {/* Findings Acknowledgements & Bound Publish Form */}
                <div className="rounded-[5px] border border-border bg-[#fafafa] p-4 space-y-3">
                  {blockedByInterference && <Note kind="err">{t.errors.interference_detected}</Note>}

                  {requiredFindings.length > 0 && (
                    <div className="space-y-2">
                      <p className="text-xs font-semibold text-slate-900">{W.findingsTitle}</p>
                      {requiredFindings.map((f) => (
                        <label key={f} className="flex cursor-pointer items-start gap-2 text-xs text-slate-800">
                          <input
                            type="checkbox"
                            checked={!!acked[f]}
                            onChange={() => setAcked((prev) => ({ ...prev, [f]: !prev[f] }))}
                            className="mt-0.5 accent-accent-600"
                          />
                          <span>
                            <code className="mr-1.5 font-mono text-[11px] font-semibold text-slate-900">{f}</code>
                            {W.findingLabels[f] || f}
                          </span>
                        </label>
                      ))}
                    </div>
                  )}

                  <div className="flex flex-wrap items-end gap-3 pt-1">
                    <div className="min-w-[16rem] flex-1">
                      <label className="label">{W.publishReasonLabel}</label>
                      <input
                        value={publishReason}
                        onChange={(e) => setPublishReason(e.target.value)}
                        placeholder={W.publishReasonPlaceholder}
                        className="input"
                      />
                    </div>
                    <button
                      type="button"
                      disabled={busy || blockedByInterference || !allFindingsAcked || !publishReason.trim()}
                      onClick={() => void onPublish()}
                      className="btn-primary"
                    >
                      {W.publishBtn}
                    </button>
                  </div>
                </div>

                {/* Per-case Replay Diff Table */}
                {(report.cases || []).length > 0 && (
                  <div className="overflow-x-auto rounded-[5px] border border-border">
                    <table className="w-full min-w-[38rem] text-left">
                      <thead className="table-head">
                        <tr>
                          <th>{t.policies.colCase}</th>

                          <th>{W.colWatchChanges}</th>
                        </tr>
                      </thead>
                      <tbody className="table-body">
                        {(report.cases || []).map((c) => (
                          <tr key={c.case} className={c.changed ? 'bg-[#fafafa]' : ''}>
                            <td className="font-mono text-xs text-slate-800">{c.case}</td>
                            <td className="space-y-1 text-xs">
                              {c.interference_note && (
                                <span className="ml-2 text-xs font-semibold text-[#dc2626]">{c.interference_note}</span>
                              )}
                              {!c.changed && <span className="text-slate-400">{W.noDiffChanges}</span>}
                              {(c.added || []).map((a) => (
                                <div key={`+${a.watch_id}`} className="flex flex-wrap items-center gap-1.5 text-[#16a34a]">
                                  <span className="font-mono font-semibold">+ {a.watch_name}</span>
                                  <WatchSeverityBadge severity={a.severity} />
                                </div>
                              ))}
                              {(c.removed || []).map((r) => (
                                <div key={`-${r.watch_id}`} className="flex flex-wrap items-center gap-1.5 text-[#dc2626]">
                                  <span className="font-mono font-semibold">- {r.watch_name}</span>
                                  <WatchSeverityBadge severity={r.severity} />
                                </div>
                              ))}
                              {(c.modified || []).map((m) => (
                                <div key={`~${m.watch_id}`} className="flex flex-wrap items-center gap-1.5 text-amber-700">
                                  <span className="font-mono font-semibold">~ {m.watch_name}</span>
                                  <span>
                                    ({m.before_severity} → {m.after_severity})
                                  </span>
                                </div>
                              ))}
                              {(c.candidate_errors || []).map((err) => (
                                <div key={`!${err.watch_id}`} className="font-mono text-[#dc2626]" title={err.reason_code}>
                                  ! {err.watch_id}: {W.evalErrorReasons[err.reason_code] || err.reason_code}
                                </div>
                              ))}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      )}

      {/* 4. RELEASE & ACTIVATION HISTORY */}
      {tab === 'history' && (
        <div className="grid gap-3 xl:grid-cols-2">
          <section className="card overflow-x-auto">
            <div className="card-head">
              <h3 className="card-title">{W.historyReleasesTitle}</h3>
            </div>
            {!view.releases?.length ? (
              <p className="p-6 text-center text-sm text-slate-500">{t.console.noData}</p>
            ) : (
              <table className="w-full text-left">
                <thead className="table-head">
                  <tr>
                    <th>{W.colReleaseId}</th>
                    <th>{W.colReleaseState}</th>
                    <th>{W.colAuthor}</th>
                    <th>{W.colReason}</th>
                  </tr>
                </thead>
                <tbody className="table-body">
                  {view.releases.map((r) => (
                    <tr key={r.release_id}>
                      <td className="font-mono text-xs">
                        <CopyHash value={r.release_id} length={14} />
                      </td>
                      <td>
                        <span className="inline-flex items-center whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700" title={r.state}>
                          {W.releaseState[r.state] || r.state}
                        </span>
                      </td>
                      <td className="text-xs text-slate-700">{r.author}</td>
                      <td className="text-xs text-slate-700">{r.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="card overflow-x-auto">
            <div className="card-head">
              <h3 className="card-title">{W.historyActivationsTitle}</h3>
            </div>
            {!view.activations?.length ? (
              <p className="p-6 text-center text-sm text-slate-500">{t.console.noData}</p>
            ) : (
              <table className="w-full text-left">
                <thead className="table-head">
                  <tr>
                    <th>{W.colSeq}</th>
                    <th>{W.colSource}</th>
                    <th>{W.colBy}</th>
                    <th>{W.colActivatedAt}</th>
                  </tr>
                </thead>
                <tbody className="table-body">
                  {view.activations.map((a) => (
                    <tr key={a.seq}>
                      <td className="font-mono text-xs font-semibold">#{a.seq}</td>
                      <td className="font-mono text-xs text-slate-700">{a.release_id || W.sourceFile}</td>
                      <td className="text-xs text-slate-700">
                        <div>{a.activated_by}</div>
                        <div className="text-slate-500">{a.reason}</div>
                      </td>
                      <td className="font-mono text-xs text-slate-500">{formatTime(a.activated_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </div>
      )}
    </fieldset>
  );
}

function MetricTile({
  label,
  value,
  prefix = '',
  danger = false,
  sub,
}: {
  label: string;
  value: number;
  prefix?: string;
  danger?: boolean;
  sub?: string;
}) {
  return (
    <div className="rounded-[5px] border border-border bg-[#fafafa] p-3">
      <div className="text-xs text-slate-500">{label}</div>
      <div className={`mt-1 font-mono text-sm font-semibold ${danger ? 'text-[#dc2626]' : 'text-slate-900'}`}>
        {value > 0 ? `${prefix}${value}` : '0'}
      </div>
      {sub && <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500" title={sub}>{sub}</div>}
    </div>
  );
}
