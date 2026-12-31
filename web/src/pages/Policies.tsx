import { AlertTriangle, ArrowUpRight, Bell, Code2, Eye, Play, Search, Shield, SlidersHorizontal, Upload } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { Art, ToolTile } from '../components/art';
import { BundleSettings } from '../components/Checks';
import { useCatalog } from '../i18n/catalog';
import { useMemberDirectory, useMemberLabels } from '../components/MemberApprovals';
import { PolicyEditor, createPolicyRule, focusRule } from '../components/PolicyEditor';
import { PolicySource } from '../components/PolicySource';
import { Releases } from '../components/Releases';
import { ReportView } from '../components/ReleaseReport';
import { RuleDiff } from '../components/RuleDiff';
import { mergeRuleYAML } from '../ruleYaml';
import { CopyHash, Note, Section, StatusBadge } from '../components/ui';
import { WatchStudio } from '../components/WatchBuilder';
import { fill, useI18n } from '../i18n';
import { explainReleaseError } from '../i18n/explain';
import { useGovernance } from '../i18n/governance';
import { useWords } from '../i18n/words';
import {
  ruleSummaryToEditable,
  serializePolicyYAML,
  summarizeReplayReport,
  summarizeRuleTrigger,
  type EditablePolicyRule,
} from '../policyBuilder';
import type { ActionInfo, ActivePolicy, ReplayReport, RuleImpact, RuleSummary } from '../types';

function titleCase(value: string): string {
  return value
    .replaceAll('_', ' ')
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function readableField(value: string): string {
  const known: Record<string, string> = {
    'context.actor.id': 'caller',
    'context.subject.id': 'subject',
    'context.agent.id': 'AI tool',
    'context.tenant_id': 'workspace',
    'action.target.id': 'target',
    'action.target.type': 'target type',
  };
  if (known[value]) return known[value];
  const clean = value.replace(/^(arguments|facts|counters|usage)\./, '');
  return titleCase(clean);
}

function readableTrigger(text: string): string {
  return text
    .replace(/\b(?:arguments|facts|counters|usage)\.[a-zA-Z0-9_.-]+|\bcontext\.[a-zA-Z0-9_.-]+|\baction\.[a-zA-Z0-9_.-]+/g, (field) => readableField(field))
    .replace(/\s*>=\s*/g, ' is at least ')
    .replace(/\s*<=\s*/g, ' is at most ')
    .replace(/\s*!=\s*/g, ' is not ')
    .replace(/\s*==\s*/g, ' is ')
    .replace(/\s*>\s*/g, ' is greater than ')
    .replace(/\s*<\s*/g, ' is less than ')
    .replace(/\s+in\s+/g, ' is one of ')
    .replace(/\"([^\"]*)\"/g, '$1')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^./, (letter) => letter.toUpperCase());
}

export function Policies() {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const { ui, tool: toolWord, reason, route } = useWords();
  const { plan, name: memberName } = useMemberLabels();
  const P = t.policies;
  const G = useGovernance().policies;

  const [policies, setPolicies] = useState<ActivePolicy[]>([]);
  const [actionInfo, setActionInfo] = useState<ActionInfo | undefined>();
  const [sidebarQuery, setSidebarQuery] = useState('');

  // ?tool=&release=&track= is the link that an author sends to an approver or Watch admin.
  const [searchParams, setSearchParams] = useSearchParams();
  const releaseId = searchParams.get('release') || '';
  const track = searchParams.get('track') === 'watches' ? 'watches' : 'decisions';
  const directory = useMemberDirectory(track === 'decisions');
  const requestedTool = searchParams.get('tool');
  const [selectedTool, setSelectedTool] = useState('');
  const activePolicy = policies.find((item) => item.tool === selectedTool);
  const [draftBase, setDraftBase] = useState<ActivePolicy>();
  const staleBase = !!draftBase && (draftBase.tool !== selectedTool || draftBase.seq !== activePolicy?.seq ||
    draftBase.policy_version !== activePolicy?.policy_version);

  // /policies/active describes decisions. Counts come from tenant-scoped
  // metadata and the last loaded active Watch set, never from a draft.
  const [watchCounts, setWatchCounts] = useState(() =>
    new Map(meta?.policies.map(p => [p.tool, p.watch_count] as const)),
  );
  const rememberCount = useCallback((tool: string, count: number) => {
    setWatchCounts(prev => prev.get(tool) === count ? prev : new Map(prev).set(tool, count));
  }, []);
  const watchCount = (p: ActivePolicy) => watchCounts.get(p.tool) ?? p.watch_count ?? '–';

  // Active rule detail drawer/card state
  const [selectedRuleId, setSelectedRuleId] = useState('');
  const [detailMode, setDetailMode] = useState<'normal' | 'advanced'>('normal');

  // Draft editor state (Visual Builder <-> Full YAML)
  const [editorMode, setEditorMode] = useState<'visual' | 'yaml'>('visual');
  const [editableRules, setEditableRules] = useState<EditablePolicyRule[]>([]);
  const [draftYAML, setDraftYAML] = useState('');
  const [impact, setImpact] = useState<RuleImpact>();
  const pending = useRef<AbortController>();
  useEffect(() => {
    setImpact(undefined);
    return () => { pending.current?.abort(); };
  }, [token, draftYAML, selectedTool, track, requestedTool, releaseId, activePolicy?.seq, activePolicy?.policy_version]);
  const [yamlDirty, setYamlDirty] = useState(false);

  const missingReviewer = editorMode === 'visual' ? editableRules.findIndex(rule =>
    rule.decision === 'approve' && (rule.approval_steps
      ? rule.approval_steps.some(step => !step.members.length)
      : !rule.approval_route.trim())) : -1;

  const [fixtureName, setFixtureName] = useState('refund_order');
  const [uploadedJSONL, setUploadedJSONL] = useState('');
  const [uploadName, setUploadName] = useState('');
  const [validation, setValidation] = useState<{ valid: boolean; message: string; rules?: number } | null>(null);
  const [report, setReport] = useState<ReplayReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [savedId, setSavedId] = useState('');
  const [textTaken, setTextTaken] = useState(false);
  const editor = useRef<HTMLTextAreaElement>(null);

  const cat = useCatalog();
  const admin = !!meta?.approver.policy_admin || (actionInfo?.tool === selectedTool && !!actionInfo?.can_release);
  const [chosen, setView] = useState<'rules' | 'edit' | 'release'>(releaseId ? 'release' : 'rules');
  const view = chosen === 'release' && !admin ? 'rules' : chosen;

  const syncDraftFromPolicy = useCallback((p: ActivePolicy) => {
    setDraftBase(p);
    setDraftYAML(p.yaml);
    setEditableRules((p.rules || []).map(ruleSummaryToEditable));
    setYamlDirty(false);
    // Keep the rules list compact on first entry. Details open only after the
    // user explicitly chooses a rule.
    setSelectedRuleId('');
  }, []);

  useEffect(() => {
    let current = true;
    void api.activePolicies(token).then(res => {
      if (current) setPolicies(res.policies || []);
    });
    return () => { current = false; };
  }, [token]);

  // Fetch ActionInfo for the selected tool so Visual Builder offers real arguments, facts, and routes.
  useEffect(() => {
    if (!selectedTool) {
      setActionInfo(undefined);
      return;
    }
    const ctrl = new AbortController();
    api.action(token, selectedTool, ctrl.signal).then(
      (info) => {
        if (ctrl.signal.aborted || info.tool !== selectedTool) return;
        setActionInfo(info);
        const count = info.watch_count ?? info.public_watches?.length;
        if (count !== undefined) rememberCount(info.tool, count);
      },
      () => {
        if (!ctrl.signal.aborted) setActionInfo(undefined);
      },
    );
    return () => ctrl.abort();
  }, [token, selectedTool, rememberCount]);

  const reload = async () => {
    const { policies: after = [] } = await api.activePolicies(token);
    const prevText = policies.find((p) => p.tool === selectedTool)?.yaml;
    const nextPolicy = after.find((p) => p.tool === selectedTool);
    setPolicies(after);
    directory.retry();
    if (nextPolicy && draftYAML === prevText) {
      syncDraftFromPolicy(nextPolicy);
    }
  };

  const openRelease = (id: string, tool = selectedTool, nextTrack: 'decisions' | 'watches' = track) => {
    const params: Record<string, string> = {};
    if (tool) params.tool = tool;
    if (id && nextTrack === 'decisions') params.release = id;
    if (nextTrack === 'watches') params.track = 'watches';
    setSearchParams(params, { replace: true });
  };

  const onSelectTrack = (nextTrack: 'decisions' | 'watches') => {
    openRelease(nextTrack === 'decisions' ? releaseId : '', selectedTool, nextTrack);
  };

  const openEditor = () => {
    flushSync(() => setView('edit'));
    if (editorMode === 'yaml') editor.current?.focus({ preventScroll: true });
  };

  const writeRelease = (yaml?: string) => {
    if (yaml !== undefined) {
      setDraftBase(activePolicy);
      setDraftYAML(yaml);
      setYamlDirty(true);
      setEditorMode('yaml');
    }
    setTextTaken(yaml !== undefined);
    setValidation(null);
    setReport(null);
    openEditor();
  };

  const saveRelease = async () => {
    if (!meta || busy || actionInfo?.tool !== selectedTool || !actionInfo.can_release || !draftBase || staleBase ||
      (requestedTool && requestedTool !== selectedTool) || track !== 'decisions') return;
    const ctrl = pending.current = new AbortController();
    setBusy(true);
    setValidation(null);
    try {
      if (!impact) {
        const untouched = editorMode === 'visual' ? draftBase.rules.filter(rule =>
          editableRules.some(row => row.id === rule.id && JSON.stringify(row) === JSON.stringify(ruleSummaryToEditable(rule)))
        ).map(rule => rule.id) : undefined;
        const result = await api.impact(token, { tool: selectedTool, policy_version: draftBase.policy_version,
          policy_seq: draftBase.seq ?? 0, yaml: draftYAML, unchanged_rules: untouched }, ctrl.signal);
        if (ctrl.signal.aborted) return;
        if (result.tool !== selectedTool || result.tenant_id !== meta.approver.tenant_id || !result.report ||
            !result.preview_id || result.yaml !== draftYAML || !result.base_yaml || result.base_yaml !== draftBase.yaml ||
            (result.scope !== 'shared' && result.scope !== 'workspace') ||
            result.scope !== actionInfo.policy_scope || result.scope !== draftBase.policy_scope) throw new Error();
        setImpact(result);
        return;
      }
      if (impact.tool !== selectedTool || impact.yaml !== draftYAML || !impact.preview_id || impact.tenant_id !== meta.approver.tenant_id) return;
      const { release } = await api.createRelease(token, { tool: selectedTool, yaml: draftYAML, preview_id: impact.preview_id });
      if (ctrl.signal.aborted) return;
      if (release.tool !== selectedTool || release.state !== 'DRAFT' || !release.release_id) throw new Error();
      setImpact(undefined);
      setTextTaken(false);
      setSavedId(release.release_id);
      openRelease(release.release_id);
      setView('release');
    } catch (e) {
      if (ctrl.signal.aborted) return;
      setImpact(undefined);
      setValidation({ valid: false, message: explainReleaseError(e, t, P.validationFailed) });
    } finally {
      if (pending.current === ctrl) setBusy(false);
    }
  };

  // Follow both sidebar selections and links opened while this page is
  // mounted. Changing only the track must preserve the current policy draft.
  useEffect(() => {
    const p = policies.find(item => item.tool === requestedTool) || policies[0];
    if (busy || !p || p.tool === selectedTool) return;
    setActionInfo(undefined);
    setSelectedTool(p.tool);
    syncDraftFromPolicy(p);
    setUploadedJSONL('');
    setUploadName('');
    setFixtureName(p.tool);
    setValidation(null);
    setReport(null);
    setTextTaken(false);
    setEditorMode('visual');
  }, [busy, policies, requestedTool, selectedTool, syncDraftFromPolicy]);

  const requestedRule = searchParams.get('rule');
  useEffect(() => {
    if (requestedRule && selectedTool === requestedTool && track === 'decisions') {
      setView('rules');
      setSelectedRuleId(requestedRule);
      const frame = requestAnimationFrame(() => document.getElementById('selected-rule')?.scrollIntoView({ block: 'nearest' }));
      return () => cancelAnimationFrame(frame);
    }
  }, [requestedRule, selectedTool, requestedTool, track]);

  const onSelectTool = (tool: string) => {
    if (!busy && tool !== selectedTool) openRelease('', tool, track);
  };

  const isBundle = !!activePolicy?.access;
  const rules = activePolicy?.rules || [];
  const selectedRule: RuleSummary | undefined = rules.find((r) => r.id === selectedRuleId);

  const participants = (rule: RuleSummary) => {
    if (rule.approval_steps) return plan(rule.approval_steps);
    if (!rule.approval_route) return G.noApproverNeeded;
    const people = directory.data?.members.filter(person =>
      person.rules.some(entry => entry.tool === selectedTool && entry.rule === rule.id));
    const label = route(rule.approval_route);
    if (!people?.length) return label;
    return <>{label}<span className="mt-1 block font-normal text-slate-600 [overflow-wrap:anywhere]">
      {people.map(person => memberName(person.id)).join(' · ')}{directory.data?.complete ? '' : ' …'}
    </span></>;
  };

  const onVisualRulesChange = (next: EditablePolicyRule[], previous = editableRules, replaceAt?: number) => {
    setImpact(undefined);
    if (!draftBase) return;
    try {
      const text = mergeRuleYAML(draftYAML, 'policies', previous, next, rows => serializePolicyYAML({
        toolName: draftBase.tool, toolVersion: draftBase.tool_version, rules: rows,
      }), { replaceAt });
      setEditableRules(next);
      setDraftYAML(text);
    } catch {
      setValidation({valid: false, message: cat('mergeFailed')});
      return;
    }
    setYamlDirty(false);
    setValidation(null);
    setReport(null);
  };

  const onSwitchEditorMode = async (nextMode: 'visual' | 'yaml') => {
    if (busy || nextMode === editorMode) return;
    if (nextMode === 'visual' && yamlDirty) {
      setBusy(true);
      setValidation(null);
      try {
        // Parse strictly through the backend Go compiler before populating form rows.
        const res = await api.validatePolicy(token, { tool: selectedTool, yaml: draftYAML });
        if (res.rules) {
          setEditableRules(res.rules.map(ruleSummaryToEditable));
        }
        setYamlDirty(false);
      } catch (e) {
        setValidation({ valid: false, message: explainReleaseError(e, t, P.validationFailed) });
        setEditorMode('yaml');
        return;
      } finally {
        setBusy(false);
      }
    }
    setEditorMode(nextMode);
  };

  const beginRule = async (add: boolean) => {
    setView('edit');
    let rows = editableRules;
    if (editorMode === 'yaml' && yamlDirty) {
      setBusy(true);
      try {
        const checked = await api.validatePolicy(token, { tool: selectedTool, yaml: draftYAML });
        if (!checked.rules) return;
        rows = checked.rules.map(ruleSummaryToEditable);
        setEditableRules(rows);
        setYamlDirty(false);
      } catch (e) {
        setValidation({valid:false, message:explainReleaseError(e,t,P.validationFailed)});
        return;
      } finally { setBusy(false); }
    }
    setEditorMode('visual');
    if (add) {
      const base = actionInfo?.origin === 'local_gate' && rows.length === 1 && rows[0].id === 'unconfigured' && rows[0].rawCondition === 'false' ? [] : rows;
      onVisualRulesChange([...base, createPolicyRule(base,actionInfo,activePolicy)], rows, base !== rows ? 0 : undefined);
      focusRule(base.length);
    } else {
      focusRule(Math.max(0,rows.findIndex(r=>r.id===selectedRuleId)));
    }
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
      setValidation({
        valid: true,
        message: `${P.replayCompletePrefix} ${res.changed} ${P.replayCompleteMid} ${res.total} ${P.replayCompleteSuffix}`,
      });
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

  const filteredPolicies = policies.filter((p) => {
    const q = sidebarQuery.trim().toLowerCase();
    if (!q) return true;
    return p.tool.toLowerCase().includes(q) || (p.display_name || toolWord(p.tool)).toLowerCase().includes(q);
  });

  const breakdown = report ? summarizeReplayReport(report) : null;
  const triggerLabels = {
    summaryRequire: G.summaryRequire,
    summaryAdvanced: G.summaryAdvanced,
    summaryAnd: G.summaryAnd,
    summaryOr: G.summaryOr,
  };
  const decisionCounts = rules.reduce<Record<string, number>>((counts, rule) => {
    counts[rule.decision] = (counts[rule.decision] || 0) + 1;
    return counts;
  }, {});
  const decisionSummary: Record<string, string> = {
    allow: G.summaryAllow,
    approve: G.summaryApprove,
    deny: G.summaryDeny,
    quarantine: G.summaryQuarantine,
  };
  const behaviorSummary = (['allow', 'approve', 'quarantine', 'deny'] as const)
    .filter((decision) => decisionCounts[decision])
    .map((decision) => `${decisionCounts[decision]} ${decisionSummary[decision]}`)
    .join(' · ');

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <Link className="btn-link" to="/scenarios">← {cat('scenarios')}</Link>
          <h1 className="page-title">{G.pageTitle}</h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600">{G.pageSubtitle}</p>
        </div>
        {selectedTool && (
          <div className="flex flex-wrap items-center gap-2">
            <Link className="btn-quiet" to={'/actions/' + encodeURIComponent(selectedTool)}>
              {t.console.actions}
              <ArrowUpRight size={14} aria-hidden="true" />
            </Link>
            <Link className="btn-quiet" to={'/records?tool_name=' + encodeURIComponent(selectedTool)}>
              {G.detailAuditLink}
              <ArrowUpRight size={14} aria-hidden="true" />
            </Link>
          </div>
        )}
      </div>

      <div className="grid items-start gap-4 lg:grid-cols-[17.5rem_minmax(0,1fr)]">
        {/* Left Sidebar: Searchable Business Actions */}
        <aside className="card overflow-hidden" aria-label={G.sidebarTitle}>
          <div className="border-b border-border bg-[#fafafa] p-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-xs font-semibold uppercase tracking-[0.04em] text-slate-600">
                {G.sidebarTitle}
              </h2>
              <span className="font-mono text-xs text-slate-500">{policies.length}</span>
            </div>
            <label className="finder mt-2 bg-white">
              <Search size={14} />
              <input
                type="search"
                value={sidebarQuery}
                onChange={(e) => setSidebarQuery(e.target.value)}
                placeholder={G.sidebarSearch}
                aria-label={G.sidebarSearch}
              />
            </label>
          </div>
          <div className="max-h-[36rem] divide-y divide-border overflow-y-auto">
            {filteredPolicies.length === 0 ? (
              <p className="p-4 text-center text-xs text-slate-500">{G.sidebarEmpty}</p>
            ) : (
              filteredPolicies.map((p) => {
                const active = p.tool === selectedTool;
                return (
                  <button
                    key={p.tool}
                    type="button"
                    aria-current={active ? 'true' : undefined}
                    onClick={() => onSelectTool(p.tool)}
                    className={`flex w-full items-start gap-2.5 px-3 py-3 text-left transition ${
                      active
                        ? 'bg-[#f4f4f5] shadow-[inset_3px_0_0_#2563eb]'
                        : 'bg-white hover:bg-[#fafafa]'
                    }`}
                  >
                    <ToolTile tool={p.tool} className="mt-0.5 h-7 w-7" />
                    <div className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-semibold text-slate-900">
                        {p.display_name || toolWord(p.tool)}
                      </span>
                      <div className="mt-1 flex flex-wrap items-center justify-between gap-1 text-[11px] text-slate-600">
                        <span>{fill(G.sidebarMeta, { rules: p.rule_count, watches: watchCount(p) })}</span>
                      </div>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </aside>

        {/* Right Main Area: 2 Independent Tracks (Business Decision Rules vs Watch & Alert Rules) */}
        <div className="min-w-0 space-y-3">
          {activePolicy && (
            <section className="card p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2.5">
                  <ToolTile tool={activePolicy.tool} className="h-9 w-9" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-base font-semibold text-slate-900">{activePolicy.display_name || toolWord(activePolicy.tool)}</h2>
                    </div>
                    <p className="mt-0.5 text-sm text-slate-600">
                      {track === 'decisions' ? G.trackDecisionsHint : G.trackWatchesHint}
                    </p>
                  </div>
                </div>
              </div>

              {/* Clean 2-track switcher */}
              <div className="mt-3 grid gap-2 sm:grid-cols-2" role="group" aria-label={G.trackLabel}>
                <button
                  type="button"
                  aria-pressed={track === 'decisions'}
                  onClick={() => onSelectTrack('decisions')}
                  className={`flex items-center justify-between gap-2 rounded-[5px] border px-3 py-2.5 text-left transition ${
                    track === 'decisions'
                      ? 'border-slate-900 bg-slate-900 text-white'
                      : 'border-border bg-white text-slate-800 hover:border-slate-400'
                  }`}
                >
                  <span className="flex items-center gap-2 text-sm font-semibold">
                    <Shield size={15} aria-hidden="true" />
                    {G.trackDecisions}
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-xs ${
                      track === 'decisions' ? 'bg-white/15 text-white' : 'bg-slate-100 text-slate-600'
                    }`}
                  >
                    {activePolicy.rule_count}
                  </span>
                </button>
                <button
                  type="button"
                  aria-pressed={track === 'watches'}
                  onClick={() => onSelectTrack('watches')}
                  className={`flex items-center justify-between gap-2 rounded-[5px] border px-3 py-2.5 text-left transition ${
                    track === 'watches'
                      ? 'border-slate-900 bg-slate-900 text-white'
                      : 'border-border bg-white text-slate-800 hover:border-slate-400'
                  }`}
                >
                  <span className="flex items-center gap-2 text-sm font-semibold">
                    <Bell size={15} aria-hidden="true" />
                    {G.trackWatches}
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-xs ${
                      track === 'watches' ? 'bg-white/15 text-white' : 'bg-slate-100 text-slate-600'
                    }`}
                  >
                    {watchCount(activePolicy)}
                  </span>
                </button>
              </div>
            </section>
          )}

          {activePolicy && track === 'decisions' && (
            <section className="card overflow-hidden">
              <div className="border-b border-border bg-[#fafafa] px-4 py-3">
                <p className="text-xs font-medium uppercase tracking-[0.04em] text-slate-500">{G.currentBehavior}</p>
                <p className="mt-1 text-sm text-slate-700">{behaviorSummary}</p>
              </div>
              <div className="grid grid-cols-2 divide-x divide-y divide-border sm:grid-cols-4 sm:divide-y-0">
                {(['allow', 'approve', 'quarantine', 'deny'] as const).map((decision) => (
                  <div key={decision} className="min-w-0 px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span className="h-2 w-2 rounded-full" style={{ background: decision === 'allow' ? '#16a34a' : decision === 'approve' ? '#d97706' : decision === 'quarantine' ? '#7c3aed' : '#dc2626' }} />
                      <span className="text-xs text-slate-500">{decisionSummary[decision]}</span>
                    </div>
                    <p className="mt-1 font-mono text-xl font-semibold text-slate-900">{decisionCounts[decision] || 0}</p>
                  </div>
                ))}
              </div>
              <p className="border-t border-border px-4 py-2.5 text-xs text-slate-500">{G.allMatchingHint}</p>
            </section>
          )}

          {track === 'watches' ? (
            <WatchStudio key={selectedTool} tool={selectedTool} isBundle={isBundle} onActiveCount={rememberCount} />
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-[5px] border border-border bg-white px-3 py-2.5">
                <div className="min-w-0">
                  <p className="text-sm font-semibold text-slate-900">{G.trackDecisions}</p>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {view === 'rules' ? G.viewRules : view === 'edit' ? G.editConfiguration : G.subtabReleases}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={G.trackDecisions}>
                  <button type="button" className="btn-primary" disabled={busy || actionInfo?.tool !== selectedTool} onClick={()=>void beginRule(true)}>+ {G.addRuleShort}</button>
                  {[
                    { key: 'rules' as const, label: G.viewRules, badge: rules.length },
                    { key: 'edit' as const, label: G.editConfiguration },
                    ...(admin ? [{ key: 'release' as const, label: G.subtabReleases }] : []),
                  ].map((item) => (
                    <button
                      key={item.key}
                      type="button"
                      aria-pressed={view === item.key}
                      disabled={busy}
                      onClick={() => item.key === 'edit' ? void beginRule(false) : setView(item.key)}
                      className={`inline-flex items-center gap-1.5 rounded-[4px] border px-2.5 py-1.5 text-xs font-medium transition ${
                        view === item.key
                          ? 'border-slate-900 bg-slate-900 text-white'
                          : 'border-border bg-white text-slate-700 hover:border-slate-400 hover:bg-[#fafafa]'
                      }`}
                    >
                      {item.label}
                      {item.badge !== undefined && (
                        <span className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${view === item.key ? 'bg-white/15' : 'bg-slate-100 text-slate-600'}`}>
                          {item.badge}
                        </span>
                      )}
                    </button>
                  ))}
                </div>
              </div>

              {/* 1. ACTIVE RULES (Business-Readable Table + Normal/Advanced Detail View) */}
              {view === 'rules' && (
                <div className="space-y-3">
                  {rules.length > 0 && (
                    <section className="space-y-2" aria-label={P.activeRulesTitle}>
                      {rules.map((r) => {
                        const trig = summarizeRuleTrigger(r, triggerLabels);
                        const isSelected = selectedRule?.id === r.id;
                        return (
                          <article
                            key={r.id}
                            className={`overflow-hidden rounded-[6px] border bg-white transition ${
                              isSelected ? 'border-slate-900 ring-1 ring-slate-900/10' : 'border-border hover:border-slate-400'
                            }`}
                          >
                            <button
                              type="button"
                              aria-expanded={isSelected}
                              onClick={() => setSelectedRuleId((current) => (current === r.id ? '' : r.id))}
                              className="flex w-full items-start justify-between gap-4 px-4 py-3 text-left"
                            >
                              <span className="min-w-0">
                                <span className="flex flex-wrap items-center gap-2 text-xs font-medium uppercase tracking-[0.04em] text-slate-500">
                                  {G.whenLabel}
                                  {trig.isAdvanced && (
                                    <span className="rounded-[4px] border border-amber-300 bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] font-medium normal-case tracking-normal text-amber-900">
                                      {G.advancedBadge}
                                    </span>
                                  )}
                                </span>
                                <span className="mt-1 block text-sm font-semibold text-slate-900">
                                  {trig.isAdvanced ? G.advancedConditionSummary : readableTrigger(trig.text)}
                                </span>
                              </span>
                              <span className="shrink-0"><StatusBadge value={r.decision} /></span>
                            </button>
                            <div className="grid gap-3 border-t border-border bg-[#fafafa] px-4 py-3 text-xs sm:grid-cols-3">
                              <div>
                                <p className="text-slate-500">{G.thenLabel}</p>
                                <p className="mt-0.5 font-medium text-slate-900">{G.decisions[r.decision] || r.decision}</p>
                              </div>
                              {r.decision === 'approve' && <div>
                                <p className="text-slate-500">{G.detailApprover}</p>
                                <p className="mt-0.5 font-medium text-slate-900">
                                  {participants(r)}
                                </p>
                              </div>}
                              <div>
                                <p className="text-slate-500">{G.alsoNotifyLabel}</p>
                                <p className="mt-0.5 font-medium text-slate-900">
                                  {r.notify?.length ? r.notify.map((n) => `#${n}`).join(', ') : G.noNotification}
                                </p>
                              </div>
                            </div>
                          </article>
                        );
                      })}
                    </section>
                  )}

                  {/* Selected Rule Detail: Normal view vs Advanced view */}
                  {selectedRule && activePolicy && (
                    <section id="selected-rule" className="card overflow-hidden">
                      <div className="card-head">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="card-title">{reason(selectedRule.reason_code)}</h3>
                          <StatusBadge value={selectedRule.decision} />
                        </div>
                        <div className="inline-flex rounded-[5px] border border-border bg-white p-0.5">
                          <button
                            type="button"
                            onClick={() => setDetailMode('normal')}
                            className={`inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-1 text-xs font-medium ${
                              detailMode === 'normal' ? 'bg-slate-900 text-white' : 'text-slate-700 hover:bg-slate-100'
                            }`}
                          >
                            <Eye size={13} aria-hidden="true" />
                            {G.viewModeNormal}
                          </button>
                          <button
                            type="button"
                            onClick={() => setDetailMode('advanced')}
                            className={`inline-flex items-center gap-1.5 rounded-[4px] px-2.5 py-1 text-xs font-medium ${
                              detailMode === 'advanced' ? 'bg-slate-900 text-white' : 'text-slate-700 hover:bg-slate-100'
                            }`}
                          >
                            <Code2 size={13} aria-hidden="true" />
                            {G.viewModeAdvanced}
                          </button>
                        </div>
                      </div>

                      {detailMode === 'normal' ? (
                        <dl className="grid gap-4 p-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
                          <div className="space-y-1">
                            <dt className="text-xs font-medium text-slate-500">{G.detailTrigger}</dt>
                            <dd className="text-sm text-slate-900 [overflow-wrap:anywhere]">
                              {(() => {
                                const trigger = summarizeRuleTrigger(selectedRule, triggerLabels);
                                return trigger.isAdvanced ? G.advancedConditionSummary : readableTrigger(trigger.text);
                              })()}
                            </dd>
                            {summarizeRuleTrigger(selectedRule, triggerLabels).usesNumeric && (
                              <p className="text-[11px] text-slate-500">{G.rawUnitNote}</p>
                            )}
                          </div>
                          <div className="space-y-1">
                            <dt className="text-xs font-medium text-slate-500">{G.detailOutcome}</dt>
                            <dd className="text-slate-900">{G.decisions[selectedRule.decision] || selectedRule.decision}</dd>
                          </div>
                          <div className="space-y-1">
                            <dt className="text-xs font-medium text-slate-500">{G.detailApprover}</dt>
                            <dd className="text-slate-900">
                              {participants(selectedRule)}
                            </dd>
                          </div>
                          <div className="space-y-1">
                            <dt className="text-xs font-medium text-slate-500">{G.detailSelfApproval}</dt>
                            <dd className="text-slate-900">
                              {selectedRule.decision !== 'approve'
                                ? '—'
                                : selectedRule.disallow_self_approval || activePolicy.approval?.allow_self_approval === false
                                  ? G.detailSelfDisallowed
                                  : G.detailSelfAllowed}
                            </dd>
                          </div>
                          <div className="space-y-1">
                            <dt className="text-xs font-medium text-slate-500">{G.detailNotify}</dt>
                            <dd className="font-mono text-xs text-slate-900">
                              {selectedRule.notify?.length ? selectedRule.notify.map((n) => `#${n}`).join(', ') : G.noNotifyConfigured}
                            </dd>
                          </div>
                          <div className="space-y-1">
                            <dt className="text-xs font-medium text-slate-500">{G.detailStatus}</dt>
                            <dd className="text-slate-900">
                              {activePolicy.unavailable ? G.statusUnavailable : G.statusActive}
                            </dd>
                          </div>
                        </dl>
                      ) : (
                        <div className="space-y-3 p-4 text-sm">
                          <dl className="grid gap-x-8 gap-y-2.5 sm:grid-cols-2">
                            <div className="flex items-baseline justify-between gap-3 border-b border-slate-100 pb-2">
                              <dt className="text-xs text-slate-500">{G.detailRuleId}</dt>
                              <dd className="font-mono text-xs text-slate-900">{selectedRule.id}</dd>
                            </div>
                            <div className="flex items-baseline justify-between gap-3 border-b border-slate-100 pb-2">
                              <dt className="text-xs text-slate-500">{G.detailReasonCode}</dt>
                              <dd className="font-mono text-xs text-slate-900">{selectedRule.reason_code}</dd>
                            </div>
                            <div className="flex items-baseline justify-between gap-3 border-b border-slate-100 pb-2">
                              <dt className="text-xs text-slate-500">{G.detailPolicyVersion}</dt>
                              <dd><CopyHash value={activePolicy.policy_version} length={18} /></dd>
                            </div>
                            <div className="flex items-baseline justify-between gap-3 border-b border-slate-100 pb-2">
                              <dt className="text-xs text-slate-500">{G.detailSource}</dt>
                              <dd className="font-mono text-xs text-slate-900">
                                {activePolicy.source === 'console'
                                  ? `release ${activePolicy.release_id || ''} (seq ${activePolicy.seq || 0})`
                                  : activePolicy.source || 'file'}
                              </dd>
                            </div>
                          </dl>

                          {selectedRule.require?.length ? (
                            <div>
                              <p className="text-xs font-medium text-slate-500">{G.detailRequire}</p>
                              <pre className="mt-1 rounded-[5px] border border-border bg-[#fafafa] p-3 font-mono text-xs text-slate-900">
                                {JSON.stringify(selectedRule.require, null, 2)}
                              </pre>
                            </div>
                          ) : (
                            <div>
                              <p className="text-xs font-medium text-slate-500">{G.detailCondition}</p>
                              <pre className="mt-1 overflow-x-auto rounded-[5px] border border-border bg-[#fafafa] p-3 font-mono text-xs text-slate-900">
                                {selectedRule.condition || '—'}
                              </pre>
                            </div>
                          )}

                          <div className="flex flex-wrap items-center gap-3">
                            <Link className="btn-link text-xs" to={'/audit?tool=' + encodeURIComponent(activePolicy.tool)}>
                              {G.detailAuditLink} ↗
                            </Link>
                          </div>

                          <Section title={G.detailYamlTitle}>
                            <pre className="max-h-64 overflow-auto rounded-[5px] border border-border bg-[#fafafa] p-3 font-mono text-xs text-slate-800">
                              {activePolicy.yaml}
                            </pre>
                          </Section>
                        </div>
                      )}
                    </section>
                  )}

                  {activePolicy && (
                    <details className="card group overflow-hidden">
                      <summary className="cursor-pointer list-none px-4 py-3 text-sm font-medium text-slate-700 marker:hidden [&::-webkit-details-marker]:hidden">
                        <span className="inline-flex items-center gap-2">
                          <span className="text-xs text-slate-400 transition group-open:rotate-90">▶</span>
                          {G.technicalDetails}
                        </span>
                      </summary>
                      <div className="space-y-3 border-t border-border bg-[#fafafa] p-3">
                        <PolicySource policy={activePolicy} admin={admin} />
                        <BundleSettings policy={activePolicy} />
                      </div>
                    </details>
                  )}
                </div>
              )}

              {/* 2. RELEASES & ROLLBACK (Preserving full real release lifecycle) */}
              {admin && activePolicy && view === 'release' && (
                <Releases
                  key={activePolicy.tool}
                  policy={activePolicy}
                  selected={releaseId}
                  savedId={savedId}
                  onSelect={openRelease}
                  onWrite={writeRelease}
                  onActivated={reload}
                />
              )}

              {/* 3. VISUAL & YAML DRAFT + REAL REPLAY DIFF */}
              {view === 'edit' && (
                <section aria-label={ui.editTitle} className="space-y-3">
                  {!admin && !meta?.demo_mode && <Note kind="info">{G.draftAdminHint}</Note>}
                  {validation && <Note kind={validation.valid ? 'ok' : 'err'}>{validation.message}</Note>}

                  <div className="grid grid-cols-1 gap-3 2xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
                    {/* Draft editor */}
                    <section className="card flex flex-col overflow-hidden">
                      <div className="card-head">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="card-title">{P.draftTitle}</h3>
                          <div className="inline-flex rounded-[5px] border border-border bg-white p-0.5">
                            <button
                              type="button"
                              onClick={() => void onSwitchEditorMode('visual')}
                              className={`inline-flex items-center gap-1 rounded-[4px] px-2.5 py-1 text-xs font-medium ${
                                editorMode === 'visual' ? 'bg-slate-900 text-white' : 'text-slate-700 hover:bg-slate-100'
                              }`}
                            >
                              <SlidersHorizontal size={12} aria-hidden="true" />
                              {G.editorModeVisual}
                            </button>
                            <button
                              type="button"
                              onClick={() => void onSwitchEditorMode('yaml')}
                              className={`inline-flex items-center gap-1 rounded-[4px] px-2.5 py-1 text-xs font-medium ${
                                editorMode === 'yaml' ? 'bg-slate-900 text-white' : 'text-slate-700 hover:bg-slate-100'
                              }`}
                            >
                              <Code2 size={12} aria-hidden="true" />
                              {G.editorModeYaml}
                            </button>
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <button type="button" disabled={busy || missingReviewer >= 0 || !draftYAML.trim()} onClick={() => void onValidate()} className="btn-quiet">
                            {P.validateBtn}
                          </button>
                          {admin && (
                            <button
                              type="button"
                              disabled={busy || staleBase || missingReviewer >= 0 || !draftYAML.trim() || !actionInfo?.can_release || actionInfo.tool !== selectedTool}
                              aria-describedby="save-release-hint"
                              onClick={() => void saveRelease()}
                              className="btn-primary"
                            >
                              {impact ? t.releases.saveDraft : cat('impact')}
                            </button>
                          )}
                        </div>
                      </div>

                      {missingReviewer >= 0 && <div className="border-b border-border px-4 py-2">
                        <button type="button" className="btn-link" onClick={() => focusRule(missingReviewer)}>
                          {fill(cat('missingReviewer'), { n: missingReviewer + 1 })}
                        </button>
                      </div>}
                      {admin && (
                        <p className="border-b border-border bg-white px-4 py-2 text-xs text-slate-600">
                          {textTaken && <strong className="font-medium text-slate-900">{t.releases.textTaken} </strong>}
                          <span id="save-release-hint">{t.releases.saveDraftHint}</span>
                        </p>
                      )}
                      {staleBase && activePolicy && <Note kind="warn">{cat('previewAgain')} <button type="button" className="btn-link" disabled={busy}
                        onClick={() => { syncDraftFromPolicy(activePolicy); setImpact(undefined); }}>{cat('resetDraft')}</button></Note>}
                      {!staleBase && impact?.report && impact.tool === selectedTool && impact.yaml === draftYAML && <div className="space-y-3 border-b border-border p-4">
                        <p className="text-sm font-medium">{impact.scope === 'shared' ? cat('scopeAll') : cat('scopeHere')}</p>
                        <RuleDiff before={impact.base_yaml!} after={draftYAML}/>
                        <ReportView report={impact.report} tenant={impact.tenant_id}/>
                      </div>}

                      {!admin && <div className="border-b border-border p-3 text-xs">{meta?.demo_mode ? cat('demoDraft') : cat('draftOnly')}</div>}
                      {editorMode === 'visual' ? (
                        <div className="max-h-[44rem] overflow-y-auto bg-[#fafafa] p-3">
                          <PolicyEditor
                            directory={directory}
                            rules={editableRules}
                            actionInfo={actionInfo}
                            activePolicy={activePolicy}
                            disabled={busy}
                            onChange={onVisualRulesChange}
                          />
                        </div>
                      ) : (
                        <textarea
                          ref={editor}
                          aria-label={P.draftTitle}
                          value={draftYAML}
                          onChange={(e) => {
                            setDraftYAML(e.target.value);
                            setYamlDirty(true);
                          }}
                          spellCheck={false}
                          rows={16}
                          className="min-h-[24rem] w-full flex-1 resize-none rounded-b-[6px] bg-[#fafafa] p-4 font-mono text-xs leading-relaxed text-slate-900"
                        />
                      )}
                    </section>

                    {/* Real Replay Diff Panel */}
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
                            <option value={selectedTool || 'refund_order'}>
                              {isBundle ? P.noBuiltinCases : `${P.builtinPrefix} ${toolWord(selectedTool || 'refund_order')}`}
                            </option>
                            {uploadedJSONL && <option value="upload">{P.filePrefix} {uploadName}</option>}
                          </select>
                          <label className="btn-quiet cursor-pointer focus-within:outline focus-within:outline-2 focus-within:outline-accent-600">
                            <Upload className="h-4 w-4" aria-hidden="true" />JSONL
                            <input type="file" accept=".jsonl,.json,.txt" className="sr-only" onChange={(e) => void onFileUpload(e.target.files?.[0])} />
                          </label>
                          <button
                            type="button"
                            disabled={busy || missingReviewer >= 0 || !draftYAML.trim() || (isBundle && !uploadedJSONL)}
                            onClick={() => void onReplay()}
                            className="btn-primary"
                          >
                            <Play className="h-4 w-4" aria-hidden="true" />
                            {P.runReplayBtn}
                          </button>
                        </div>
                      </div>

                      {!report || !breakdown ? (
                        <div className="flex min-h-[16rem] flex-1 flex-col items-center justify-center p-6 text-center text-sm text-slate-500">
                          <Art name="records" className="mb-2.5 h-9 w-9" />
                          {P.emptyReplay}
                        </div>
                      ) : (
                        <div className="flex-1 overflow-auto 2xl:max-h-[44rem]">
                          <div className="grid grid-cols-2 gap-2 border-b border-border bg-[#fafafa] p-3 font-mono text-xs sm:grid-cols-3">
                            <div className="rounded border border-border bg-white px-2.5 py-1.5">
                              <span className="block text-[10px] text-slate-500">{P.totalLabel}</span>
                              <strong className="text-sm text-slate-900">{breakdown.total}</strong>
                            </div>
                            <div className="rounded border border-border bg-white px-2.5 py-1.5">
                              <span className="block text-[10px] text-slate-500">{G.replayDecisionChanges}</span>
                              <strong className={`text-sm ${breakdown.decisionChanges > 0 ? 'text-amber-700' : 'text-slate-900'}`}>
                                {breakdown.decisionChanges}
                              </strong>
                            </div>
                            <div className="rounded border border-border bg-white px-2.5 py-1.5">
                              <span className="block text-[10px] text-slate-500">{G.replayApprovalChanges}</span>
                              <strong className="text-sm text-slate-900">{breakdown.approvalChanges}</strong>
                            </div>
                            <div className="rounded border border-border bg-white px-2.5 py-1.5">
                              <span className="block text-[10px] text-slate-500">{G.replayNotifyChanges}</span>
                              <strong className="text-sm text-slate-900">{breakdown.notifyChanges}</strong>
                            </div>
                            <div className="rounded border border-border bg-white px-2.5 py-1.5">
                              <span className="block text-[10px] text-slate-500">{P.changedLabel}</span>
                              <strong className="text-sm text-slate-900">{breakdown.changed}</strong>
                            </div>
                            <div className="rounded border border-border bg-white px-2.5 py-1.5">
                              <span className="block text-[10px] text-slate-500">{P.invalidLabel}</span>
                              <strong className={`text-sm ${breakdown.invalidCount > 0 ? 'text-[#dc2626]' : 'text-slate-900'}`}>
                                {breakdown.invalidCount}
                              </strong>
                            </div>
                          </div>

                          {breakdown.changed === 0 && (
                            <p className="border-b border-border bg-emerald-50/40 px-4 py-2 text-xs text-emerald-800">
                              {fill(G.replayNoDiffHint, { total: breakdown.total })}
                            </p>
                          )}

                          <table className="w-full min-w-[34rem] text-left">
                            <thead className="table-head">
                              <tr>
                                <th>{P.colCase}</th>
                                <th>{P.colBaseline}</th>
                                <th>{P.colDraft}</th>
                              </tr>
                            </thead>
                            <tbody className="table-body">
                              {report.results.map((r) => {
                                const bRoutes = (r.baseline.approval_routes || []).join(', ') || '—';
                                const cRoutes = (r.candidate?.approval_routes || []).join(', ') || '—';
                                const bNotify = (r.baseline.notify_channels || []).join(', ') || '—';
                                const cNotify = (r.candidate?.notify_channels || []).join(', ') || '—';
                                return (
                                  <tr key={r.case} className={r.changed ? 'bg-[#fafafa]' : ''}>
                                    <td>
                                      <span className="inline-flex items-center gap-1.5 text-slate-900" title={r.baseline.reason_code}>
                                        {r.changed && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-accent-600" aria-hidden="true" />}
                                        <span className={r.changed ? 'font-semibold' : ''}>
                                          {reason(r.baseline.reason_code)}
                                          {r.changed && r.candidate ? ` → ${reason(r.candidate.reason_code)}` : ''}
                                        </span>
                                      </span>
                                      <span className="block font-mono text-xs text-slate-500">{r.case}</span>
                                      {r.candidate && bRoutes !== cRoutes && (
                                        <span className="mt-0.5 block font-mono text-[11px] text-amber-800">
                                          {fill(G.replayRouteChanged, { before: bRoutes, after: cRoutes })}
                                        </span>
                                      )}
                                      {r.candidate && bNotify !== cNotify && (
                                        <span className="mt-0.5 block font-mono text-[11px] text-slate-600">
                                          {fill(G.replayNotifyChanged, { before: bNotify, after: cNotify })}
                                        </span>
                                      )}
                                    </td>
                                    <td><StatusBadge value={r.baseline.decision} /></td>
                                    <td>
                                      {r.candidate ? (
                                        <StatusBadge value={r.candidate.decision} />
                                      ) : (
                                        <span className="inline-flex items-center gap-1 text-xs text-slate-400">
                                          <AlertTriangle size={12} aria-hidden="true" />—
                                        </span>
                                      )}
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </section>
                  </div>
                </section>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
