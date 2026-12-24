import { ArrowUpRight, Check, ChevronRight } from 'lucide-react';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { demoLaunch } from '../demoLaunch';

export function Accounts({ onSelect, workspace }: { workspace?: string; onSelect: (id: string, workspace: string) => void }) {
  const { t, roleLabel, workspaceFull } = useI18n();
  const { demo, loading, meta } = useAuth();
  const c = t.console;
  const roles: Record<string, [string, string]> = {
    user_bob: ['Bob', c.lead], user_alice: ['Alice', c.author],
    eng_auditor: [roleLabel('eng_auditor', 'Auditor'), c.read],
    finance_reviewer: [roleLabel('finance_reviewer', 'Finance Reviewer'), c.finance],
    security_reviewer: [roleLabel('security_reviewer', 'Security Reviewer'), c.security],
    platform_admin: [roleLabel('platform_admin', 'Admin'), c.admin],
    com_auditor: [roleLabel('com_auditor', 'Auditor'), c.read],
  };
  const preferred = demoLaunch(location.hash)?.workspace;
  const workspaces = [...(demo?.workspaces || [])].sort((a, b) => Number(b.id === preferred) - Number(a.id === preferred));
  return <div className="accounts">
    {workspaces.filter(ws => !workspace || ws.id === workspace).map(ws => <section key={ws.id}>
      <h3>{workspaceFull(ws.id, ws.label)}</h3>
      {demo?.roles.filter(role => role.workspace === ws.id).sort((a,b) => Number(b.id === 'user_bob') - Number(a.id === 'user_bob')).map(role => {
        const [name, scope] = roles[role.id] || [role.label, role.id];
        const current = role.id === meta?.approver.approver_id;
        const Icon = current ? Check : meta ? ArrowUpRight : ChevronRight;
        return <button type="button" key={role.id} disabled={loading || current} aria-current={current}
          onClick={() => onSelect(role.id, ws.id)}>
          <span className="initials">{role.id.replace(/^(user_|eng_|com_)/, '').slice(0, 2).toUpperCase()}</span>
          <span><b>{name}</b><small>{scope}</small></span><Icon size={15} />
        </button>;
      })}
    </section>)}
  </div>;
}
