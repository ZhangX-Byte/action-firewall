import { useI18n, type Lang } from '.';

// Texts about who decides: delegations, handing over, reminders, and who is signed in.
const en = {
  account: {
    title: 'Signed in as', tenant: 'Tenant', routes: 'May approve', allRoutes: 'every route', noRoutes: 'nothing',
    admin: 'Policy admin', by: 'Signed in by', token: 'A fixed token of the gateway',
  },
  inbox: {
    overdue: 'Overdue', overdueHint: 'Waiting longer than planned. A reminder went out at {time}.',
    forPerson: 'for {person}', handedToYou: 'handed to you', handedTo: 'handed to {person}',
    ownRight: '{route}: as myself', onBehalf: '{route}: for {person}', choose: 'Please choose',
    approveFor: 'Approve for {person}', behalfHint: 'You decide for {person}, who lets you do this until {time}. The approval names both of you.',
    grantedFor: '{person} for {other}', waitsForPerson: 'waits for {person}',
    assigned: 'Only {person}, or whoever stands in for them, can approve {route}. A policy admin can name somebody else. You can still reject.',
    history: '{by} handed this to {to}', reason: 'Reason: {reason}',
  },
  handOver: {
    title: 'Hand over to somebody else', hint: 'From then on only this person can approve the route. The deadline stays the same, and only a policy admin can change it afterwards.',
    route: 'Approval', person: 'To whom', reason: 'Reason', reasonPlaceholder: 'e.g. knows this customer', button: 'Hand over',
    done: '{person} has to approve {route} now.', unverified: 'The gateway cannot check whether {person} exists and may approve this. Make sure that the name is spelled correctly: only a policy admin can correct it.',
  },
  picker: { choose: 'Please choose', type: 'Name as the person signs in', hint: 'Not everybody is in the list. Write the name exactly as in the sign-in, with capital and small letters.', none: 'Nobody else can be chosen.' },
  delegations: {
    nav: 'Delegations', title: 'Delegations', subtitle: 'Let somebody else approve for you while you are away.',
    given: 'You let others decide', received: 'You decide for others', all: 'Everybody in this tenant', showAll: 'Show those of everybody',
    noneGiven: 'You have not asked anybody to stand in for you.', noneReceived: 'Nobody has asked you to stand in.', noneAll: 'There are no delegations.',
    newTitle: 'Ask somebody to stand in for you', route: 'What they may approve', person: 'Who', until: 'Until', reason: 'Reason', reasonPlaceholder: 'e.g. on holiday',
    summary: 'From now until {time}, {person} can approve “{route}” for you. It cannot be passed on, and either of you can end it at any time.',
    limit: 'At most 14 days.', create: 'Start now', noRoute: 'You have no approvals of your own that somebody could do for you.',
    pair: '{delegate} for {delegator}', from: 'since {time}', ends: 'until {time}', active: 'Active', over: 'Over', endedBy: 'ended by {person} at {time}', expired: 'ended at {time}',
    unusable: 'It has no effect now: {person} may no longer approve this.', end: 'End', endConfirm: 'End it now? It cannot be started again.', endYes: 'Yes, end it',
    created: '{person} can decide for you now.', unverified: 'The gateway cannot check whether {person} exists. Make sure that the name is spelled correctly.', ended: 'The delegation has ended.',
    earlier: 'Earlier ones', trail: 'Audit trail', loadErr: 'The delegations could not be loaded.', saveErr: 'That did not work.', openInbox: 'Open Approvals',
  },
  audit: { scope: 'Which events', tenant: 'This tenant', installation: 'The whole installation', installationHint: 'Policy releases and anchors, which belong to no tenant.', loadErr: 'The audit events could not be loaded.' },
  events: {
    'approval.escalated': 'Waited too long, reminder sent', 'approval.reassigned': 'Handed over to somebody else', 'approval.reassignment_refused': 'Handing over refused',
    'delegation.created': 'Delegation created', 'delegation.ended': 'Delegation ended',
    'policy.release_created': 'Policy release created',
    'policy.validated': 'Policy release compared with recent actions',
    'policy.shadow_started': 'Policy release put in shadow',
    'policy.approved': 'Policy release approved',
    'policy.rejected': 'Policy release rejected',
    'policy.activated': 'Policy release put into use',
    'policy.rolled_back': 'Went back to an earlier policy',
    'policy.files_restored': 'Went back to the policy file',
    'policy.base_changed': 'The deployed files have changed',
  } as Record<string, string>,
  escalation: 'If an action waits for {time}, a reminder goes to: {channels}.',
};

export type PeopleTexts = typeof en;

const zh: PeopleTexts = {
  account: {
    title: '当前登录', tenant: '租户', routes: '可审批', allRoutes: '全部路由', noRoutes: '无',
    admin: '策略管理员', by: '登录来源', token: '网关的固定令牌',
  },
  inbox: {
    overdue: '已超时', overdueHint: '等待时间超过了预期，已于 {time} 发出提醒。',
    forPerson: '代 {person}', handedToYou: '已转交给你', handedTo: '已转交给 {person}',
    ownRight: '{route}：以自己的身份', onBehalf: '{route}：代 {person}', choose: '请选择',
    approveFor: '代 {person} 批准', behalfHint: '你将代 {person} 作出决定，对方的委托到 {time} 为止。审批记录会写明你们两人。',
    grantedFor: '{person} 代 {other}', waitsForPerson: '等待 {person}',
    assigned: '“{route}”只能由 {person} 或其代理人批准。策略管理员可以改派他人。你仍然可以驳回。',
    history: '{by} 转交给了 {to}', reason: '原因：{reason}',
  },
  handOver: {
    title: '转交给其他人', hint: '转交后，这条路由只能由此人批准。截止时间不变，之后只有策略管理员能再改派。',
    route: '审批事项', person: '转交给', reason: '原因', reasonPlaceholder: '例如：更了解这位客户', button: '转交',
    done: '“{route}”现在需要由 {person} 批准。', unverified: '网关无法确认 {person} 是否存在、是否有权批准。请核对名字拼写：写错后只有策略管理员能更正。',
  },
  picker: { choose: '请选择', type: '对方登录时使用的名字', hint: '列表并不包含所有人。请按对方登录时的名字填写，注意大小写。', none: '没有其他人可选。' },
  delegations: {
    nav: '代理审批', title: '代理审批', subtitle: '你不在时，可以让别人替你审批。',
    given: '别人替我审批', received: '我替别人审批', all: '本租户的全部代理', showAll: '显示所有人的代理',
    noneGiven: '你还没有委托任何人。', noneReceived: '目前没有人委托你。', noneAll: '没有代理记录。',
    newTitle: '委托别人替我审批', route: '可审批的事项', person: '委托给', until: '截止时间', reason: '原因', reasonPlaceholder: '例如：休假',
    summary: '从现在到 {time}，{person} 可以替你批准“{route}”。对方不能再转委托，你们任何一方都可以随时结束。',
    limit: '最长 14 天。', create: '立即生效', noRoute: '你自己没有可以委托给别人的审批权限。',
    pair: '{delegate} 代 {delegator}', from: '自 {time}', ends: '至 {time}', active: '生效中', over: '已结束', endedBy: '{person} 于 {time} 结束', expired: '已于 {time} 到期',
    unusable: '目前不起作用：{person} 已经没有这项审批权限。', end: '结束', endConfirm: '现在结束吗？结束后不能恢复。', endYes: '确认结束',
    created: '{person} 现在可以替你审批了。', unverified: '网关无法确认 {person} 是否存在，请核对名字拼写。', ended: '代理已结束。',
    earlier: '以往的代理', trail: '审计记录', loadErr: '无法加载代理列表。', saveErr: '操作没有成功。', openInbox: '打开审批',
  },
  audit: { scope: '事件范围', tenant: '本租户', installation: '整个安装', installationHint: '策略发布和审计锚点，不属于任何租户。', loadErr: '无法加载审计事件。' },
  events: {
    'approval.escalated': '等待过久，已发出提醒', 'approval.reassigned': '已转交给其他人', 'approval.reassignment_refused': '转交被拒绝',
    'delegation.created': '建立代理', 'delegation.ended': '结束代理',
    'policy.release_created': '创建策略发布',
    'policy.validated': '已用近期动作对比策略发布',
    'policy.shadow_started': '策略发布进入影子模式',
    'policy.approved': '批准策略发布',
    'policy.rejected': '驳回策略发布',
    'policy.activated': '策略发布已启用',
    'policy.rolled_back': '回退到之前的策略',
    'policy.files_restored': '改回使用策略文件',
    'policy.base_changed': '部署的文件已变更',
  },
  escalation: '动作等待超过 {time} 时，会向以下通道发送一次提醒：{channels}。',
};

const ja: PeopleTexts = {
  account: {
    title: 'サインイン中', tenant: 'テナント', routes: '承認できるもの', allRoutes: 'すべてのルート', noRoutes: 'なし',
    admin: 'ポリシー管理者', by: 'サインイン元', token: 'ゲートウェイの固定トークン',
  },
  inbox: {
    overdue: '期限超過', overdueHint: '予定より長く待っています。{time} にリマインダーを送りました。',
    forPerson: '{person} の代理', handedToYou: 'あなたに引き継ぎ', handedTo: '{person} に引き継ぎ',
    ownRight: '{route}：自分として', onBehalf: '{route}：{person} の代理', choose: '選んでください',
    approveFor: '{person} の代理で承認', behalfHint: '{person} の代理として判断します（{time} まで）。承認には両方の名前が記録されます。',
    grantedFor: '{person}（{other} の代理）', waitsForPerson: '{person} を待っています',
    assigned: '「{route}」を承認できるのは {person} とその代理人だけです。変更できるのはポリシー管理者です。却下は引き続き可能です。',
    history: '{by} が {to} に引き継ぎました', reason: '理由：{reason}',
  },
  handOver: {
    title: '他の人に引き継ぐ', hint: '引き継ぐと、このルートを承認できるのはその人だけになります。期限は変わらず、後から変更できるのはポリシー管理者だけです。',
    route: '承認の区分', person: '引き継ぐ相手', reason: '理由', reasonPlaceholder: '例：この顧客をよく知っている', button: '引き継ぐ',
    done: '「{route}」は {person} の承認が必要になりました。', unverified: '{person} が存在し、承認できるかをゲートウェイは確認できません。名前のつづりを確かめてください。誤りを直せるのはポリシー管理者だけです。',
  },
  picker: { choose: '選んでください', type: '相手がサインインに使う名前', hint: '一覧に全員は含まれていません。サインイン時と同じ名前を、大文字と小文字も含めて正確に入力してください。', none: '選べる人がいません。' },
  delegations: {
    nav: '代理承認', title: '代理承認', subtitle: '不在の間、他の人に承認を任せられます。',
    given: '自分の代理人', received: '自分が代理するもの', all: 'このテナントのすべて', showAll: '全員の分を表示',
    noneGiven: 'まだ誰にも代理を頼んでいません。', noneReceived: '代理を頼まれていません。', noneAll: '代理はありません。',
    newTitle: '代理を頼む', route: '任せる承認', person: '相手', until: '終了日時', reason: '理由', reasonPlaceholder: '例：休暇',
    summary: '今から {time} まで、{person} があなたの代わりに「{route}」を承認できます。さらに別の人へ任せることはできず、どちらからでもいつでも終了できます。',
    limit: '最長 14 日間です。', create: '今すぐ開始', noRoute: '他の人に任せられる自分の承認権限がありません。',
    pair: '{delegate}（{delegator} の代理）', from: '{time} から', ends: '{time} まで', active: '有効', over: '終了', endedBy: '{person} が {time} に終了', expired: '{time} に終了',
    unusable: '現在は効果がありません。{person} にはもうこの承認権限がありません。', end: '終了する', endConfirm: '今すぐ終了しますか？再開はできません。', endYes: '終了する',
    created: '{person} があなたの代わりに判断できるようになりました。', unverified: '{person} が存在するかをゲートウェイは確認できません。名前のつづりを確かめてください。', ended: '代理を終了しました。',
    earlier: '過去の代理', trail: '監査記録', loadErr: '代理の一覧を読み込めませんでした。', saveErr: '処理できませんでした。', openInbox: '承認を開く',
  },
  audit: { scope: 'イベントの範囲', tenant: 'このテナント', installation: 'インストール全体', installationHint: 'どのテナントにも属さない、ポリシーリリースとアンカーです。', loadErr: '監査イベントを読み込めませんでした。' },
  events: {
    'approval.escalated': '待ち時間超過のためリマインダーを送信', 'approval.reassigned': '他の人に引き継ぎ', 'approval.reassignment_refused': '引き継ぎを拒否',
    'delegation.created': '代理を開始', 'delegation.ended': '代理を終了',
    'policy.release_created': 'ポリシーリリースを作成',
    'policy.validated': 'ポリシーリリースを最近のアクションと比較',
    'policy.shadow_started': 'ポリシーリリースのシャドーを開始',
    'policy.approved': 'ポリシーリリースを承認',
    'policy.rejected': 'ポリシーリリースを却下',
    'policy.activated': 'ポリシーリリースを適用',
    'policy.rolled_back': '以前のポリシーに戻した',
    'policy.files_restored': 'ポリシーファイルに戻した',
    'policy.base_changed': '配備されたファイルが変更された',
  },
  escalation: 'アクションが {time} 待つと、次のチャネルにリマインダーを送ります：{channels}。',
};

const ko: PeopleTexts = {
  account: {
    title: '로그인 계정', tenant: '테넌트', routes: '승인 가능', allRoutes: '모든 경로', noRoutes: '없음',
    admin: '정책 관리자', by: '로그인 제공자', token: '게이트웨이의 고정 토큰',
  },
  inbox: {
    overdue: '지연됨', overdueHint: '예정보다 오래 기다리고 있습니다. {time}에 알림을 보냈습니다.',
    forPerson: '{person} 대리', handedToYou: '나에게 넘어옴', handedTo: '{person}에게 넘김',
    ownRight: '{route}: 본인 자격', onBehalf: '{route}: {person} 대리', choose: '선택하세요',
    approveFor: '{person} 대리로 승인', behalfHint: '{person}을(를) 대신해 결정합니다({time}까지). 승인 기록에 두 사람의 이름이 남습니다.',
    grantedFor: '{person} ({other} 대리)', waitsForPerson: '{person} 대기 중',
    assigned: '"{route}"은(는) {person} 또는 그 대리인만 승인할 수 있습니다. 변경은 정책 관리자만 할 수 있습니다. 반려는 여전히 가능합니다.',
    history: '{by}이(가) {to}에게 넘겼습니다', reason: '사유: {reason}',
  },
  handOver: {
    title: '다른 사람에게 넘기기', hint: '넘기면 이 경로는 그 사람만 승인할 수 있습니다. 기한은 그대로이며, 이후에는 정책 관리자만 바꿀 수 있습니다.',
    route: '승인 구분', person: '넘길 사람', reason: '사유', reasonPlaceholder: '예: 이 고객을 잘 알고 있음', button: '넘기기',
    done: '이제 {person}이(가) "{route}"을(를) 승인해야 합니다.', unverified: '{person}이(가) 존재하고 승인할 수 있는지 게이트웨이가 확인할 수 없습니다. 이름 철자를 확인하세요. 잘못된 이름은 정책 관리자만 고칠 수 있습니다.',
  },
  picker: { choose: '선택하세요', type: '상대가 로그인할 때 쓰는 이름', hint: '목록에 모든 사람이 있지는 않습니다. 로그인할 때의 이름을 대소문자까지 정확히 입력하세요.', none: '선택할 수 있는 사람이 없습니다.' },
  delegations: {
    nav: '대리 승인', title: '대리 승인', subtitle: '자리를 비운 동안 다른 사람이 대신 승인하게 합니다.',
    given: '나를 대신하는 사람', received: '내가 대신하는 승인', all: '이 테넌트 전체', showAll: '모든 사람의 대리 표시',
    noneGiven: '아직 아무에게도 대리를 맡기지 않았습니다.', noneReceived: '대리를 부탁받지 않았습니다.', noneAll: '대리가 없습니다.',
    newTitle: '대리 맡기기', route: '맡길 승인', person: '맡길 사람', until: '종료 시각', reason: '사유', reasonPlaceholder: '예: 휴가',
    summary: '지금부터 {time}까지 {person}이(가) 나를 대신해 "{route}"을(를) 승인할 수 있습니다. 다시 다른 사람에게 맡길 수 없으며, 두 사람 모두 언제든 끝낼 수 있습니다.',
    limit: '최대 14일입니다.', create: '지금 시작', noRoute: '다른 사람에게 맡길 수 있는 본인의 승인 권한이 없습니다.',
    pair: '{delegate} ({delegator} 대리)', from: '{time}부터', ends: '{time}까지', active: '사용 중', over: '종료됨', endedBy: '{person}이(가) {time}에 종료', expired: '{time}에 종료',
    unusable: '지금은 효력이 없습니다. {person}에게 더 이상 이 승인 권한이 없습니다.', end: '끝내기', endConfirm: '지금 끝낼까요? 다시 시작할 수 없습니다.', endYes: '끝내기',
    created: '이제 {person}이(가) 대신 결정할 수 있습니다.', unverified: '{person}이(가) 존재하는지 게이트웨이가 확인할 수 없습니다. 이름 철자를 확인하세요.', ended: '대리가 종료되었습니다.',
    earlier: '지난 대리', trail: '감사 기록', loadErr: '대리 목록을 불러오지 못했습니다.', saveErr: '처리하지 못했습니다.', openInbox: '승인 열기',
  },
  audit: { scope: '이벤트 범위', tenant: '이 테넌트', installation: '설치 전체', installationHint: '어느 테넌트에도 속하지 않는 정책 릴리스와 앵커입니다.', loadErr: '감사 이벤트를 불러오지 못했습니다.' },
  events: {
    'approval.escalated': '오래 기다려 알림을 보냄', 'approval.reassigned': '다른 사람에게 넘김', 'approval.reassignment_refused': '넘기기 거부됨',
    'delegation.created': '대리 시작', 'delegation.ended': '대리 종료',
    'policy.release_created': '정책 릴리스 생성',
    'policy.validated': '정책 릴리스를 최근 액션과 비교',
    'policy.shadow_started': '정책 릴리스 섀도 시작',
    'policy.approved': '정책 릴리스 승인',
    'policy.rejected': '정책 릴리스 반려',
    'policy.activated': '정책 릴리스 적용',
    'policy.rolled_back': '이전 정책으로 되돌림',
    'policy.files_restored': '정책 파일로 되돌림',
    'policy.base_changed': '배포된 파일이 변경됨',
  },
  escalation: '액션이 {time} 동안 기다리면 다음 채널로 알림을 보냅니다: {channels}.',
};

export const PEOPLE: Record<Lang, PeopleTexts> = { en, zh, ja, ko };

export function usePeople(): PeopleTexts {
  return PEOPLE[useI18n().lang];
}
