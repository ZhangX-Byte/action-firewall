// Guide chapters share commands and links. The language-specific copy describes
// the operation, not a translated version of the command or an invented result.
export const guides = {
  skill: {
    next: '#skill', docs: 'skill.md',
    examples: (lang, dict) => [
      'action-firewall init --client codex --lang ' + lang,
      '$action-firewall ' + dict.skill.notify.prompt,
      '.action-firewall/plan.json',
    ],
    en: {
      title: 'Draft a rule with the Action Firewall Skill',
      intro: 'Your assistant reschedules meetings. You want a heads-up if it picks a weekend, without holding up the change. Here is how to describe that rule in Codex.',
      steps: [
        ['Install the Skill in Codex', 'Install Action Firewall v1.6.0 or later, then run this command in a terminal. Start a fresh Codex session in your project.'],
        ['Describe the exception', 'Check the draft for three details: the action is a calendar change, the new date is a weekend, and the result is an alert. An approval step would pause the change.'],
        ['Review before saving', 'After you confirm, the CLI saves a local plan at the path below. Check that the calendar integration supplies the new date. Live alerts need a connected gateway and a published watch rule.'],
      ],
      cta: 'Choose another AI tool',
    },
    zh: {
      title: '用 Action Firewall Skill 起草规则',
      intro: '平时让 AI 调整会议时间，改到周末时希望收到提醒，其他时候照常处理。以 Codex 为例，看看这条规则怎么写。',
      steps: [
        ['给 Codex 安装 Skill', '先安装 Action Firewall 1.6.0 或更高版本，在终端运行下面的命令，再用 Codex 打开项目，新建对话。'],
        ['说清楚什么时候提醒你', '看草稿时核对三点：动作是调整日程，判断依据是调整后的日期，处理方式是发提醒。如果选了审批，日程变更会先停下来等人确认。'],
        ['确认保存位置和生效条件', '确认后，命令行工具会把草稿保存在项目的以下位置。日历服务需要提供调整后的日期。接入网关并发布关注规则后，真实请求才能触发提醒。'],
      ],
      cta: '查看其他 AI 工具的安装命令',
    },
    ja: {
      title: 'Action Firewall Skill でルール案を作る',
      intro: 'AI が会議を週末に移すときだけ、予定の変更を止めずに通知を受け取る。Codex での設定例です。',
      steps: [
        ['Codex に Skill を追加する', 'Action Firewall v1.6.0 以降をインストールし、ターミナルで次のコマンドを実行します。プロジェクトを開き、Codex で新しい会話を始めます。'],
        ['通知が必要な条件を伝える', 'ルール案で、対象が予定変更、条件が変更後の日付が土日であること、処理が通知になっているか確認します。承認を選ぶと、予定変更は承認まで保留されます。'],
        ['保存先と適用条件を確認する', '内容を確認すると、CLI がプロジェクト内に下書きを保存します。実際に通知するには、カレンダーから変更後の日付を取得できるようにし、ゲートウェイへの接続と監視ルールの公開を行います。'],
      ],
      cta: 'ほかの AI ツールの設定を見る',
    },
    ko: {
      title: 'Action Firewall Skill로 규칙 초안 만들기',
      intro: 'AI가 회의 날짜를 주말로 옮길 때만 알림을 받고 일정 변경은 그대로 진행하려면 어떻게 할까요? Codex에서 규칙을 만들어 봅니다.',
      steps: [
        ['Codex에 Skill 설치하기', 'Action Firewall v1.6.0 이상을 설치한 다음 터미널에서 아래 명령을 실행하세요. 프로젝트를 열고 Codex에서 새 대화를 시작하세요.'],
        ['알림을 받을 조건 설명하기', '초안에서 일정 변경 작업, 변경 후 날짜가 주말이라는 조건, 알림 전송을 확인하세요. 승인을 선택하면 누군가 승인할 때까지 일정 변경이 보류됩니다.'],
        ['저장 위치와 적용 조건 확인하기', '확인하면 CLI가 프로젝트 안에 초안을 저장합니다. 실제 알림을 받으려면 캘린더에서 변경 후 날짜를 제공하고, 게이트웨이를 연결한 뒤 알림 규칙을 게시해야 합니다.'],
      ],
      cta: '다른 AI 도구의 설치 명령 보기',
    },
  },
  mcp: {
    next: '#connect', docs: 'mcp.md',
    examples: (_, dict, preview) => [
      'action-firewall demo',
      'action-firewall mcp configure codex --demo --apply',
      dict.connect.request + '\n' + JSON.stringify({ target_id: preview.target, arguments: { sql: preview.sql } }, null, 2),
    ],
    en: {
      title: 'Connect Codex over MCP',
      intro: 'Send a test request through Action Firewall and find it in your local Inbox. The demo uses sample orders in memory. No database credentials are required.',
      steps: [
        ['Start the local demo', 'Install the CLI and keep this terminal open. Your client needs a local server. The browser demo runs in its own tab and cannot accept MCP connections.'],
        ['Configure the stdio bridge', 'Close Codex. In another terminal, run the command without --apply to preview the configuration. Run it as shown to save it, then reopen Codex.'],
        ['Check one request', 'Send the prompt below in Codex. A fresh demo should return SUCCEEDED and executed: true. Look for the same action_id under All requests at http://127.0.0.1:8080/inbox. Only requests sent through the gateway are checked.'],
      ],
      cta: 'See all six client configurations',
    },
    zh: {
      title: '通过 MCP 把 Codex 接入 Action Firewall',
      intro: '让 Codex 提交一笔测试请求，再到本机工作台找到它。示例订单保存在内存里，不需要提供数据库账号。',
      steps: [
        ['启动本地演示', '安装命令行工具后，运行下面的命令，保持终端打开。这里需要本机服务，官网的在线演示只在浏览器标签页里运行，无法接收 MCP 请求。'],
        ['配置 stdio 连接', '关闭 Codex，另开一个终端。去掉 --apply 可以先预览配置。确认后运行下面的完整命令，再重新打开 Codex。'],
        ['核对第一笔请求', '在 Codex 里发送下面的内容。刚启动的演示应返回 SUCCEEDED 和 executed: true。在 http://127.0.0.1:8080/inbox 的「全部请求」中核对 action_id。只有经过网关的请求才会接受检查。'],
      ],
      cta: '查看六款客户端的配置方式',
    },
    ja: {
      title: 'MCP 経由で Codex を接続する',
      intro: 'Codex からテスト用のリクエストを送り、ローカルの受信箱で確認します。注文データはメモリ上のサンプルなので、データベースの認証情報は不要です。',
      steps: [
        ['ローカルデモを起動する', 'CLI のインストール後、次のコマンドを実行してターミナルを開いたままにします。ブラウザ版はタブ内で動作するため、MCP で接続できません。'],
        ['stdio 接続を設定する', 'Codex を終了し、別のターミナルで --apply を外して設定を確認します。次のコマンドで保存し、Codex を開き直します。'],
        ['リクエストを照合する', 'Codex に次の内容を送ります。起動直後のデモでは SUCCEEDED と executed: true が返ります。http://127.0.0.1:8080/inbox で全件を表示し、action_id を照合します。チェックの対象はゲートウェイを通るリクエストだけです。'],
      ],
      cta: '6 種類のクライアント設定を見る',
    },
    ko: {
      title: 'MCP로 Codex 연결하기',
      intro: 'Codex에서 테스트 요청 한 건을 보내고 로컬 작업함에서 확인합니다. 데모는 메모리에 저장된 샘플 주문을 사용하므로 데이터베이스 계정이 필요 없습니다.',
      steps: [
        ['로컬 데모 시작하기', 'CLI 설치 후 아래 명령을 실행하고 터미널을 열어 두세요. 브라우저 데모는 탭 안에서만 작동하므로 MCP 연결을 받을 수 없습니다.'],
        ['stdio 연결 설정하기', 'Codex를 닫고 다른 터미널에서 --apply를 빼고 실행하면 설정을 미리 볼 수 있습니다. 아래 명령으로 저장한 후 Codex를 다시 여세요.'],
        ['요청 한 건 확인하기', 'Codex에 아래 내용을 보내세요. 새 데모에서는 SUCCEEDED와 executed: true가 반환됩니다. http://127.0.0.1:8080/inbox 에서 전체 요청을 열고 action_id를 대조하세요. 게이트웨이를 거친 요청만 확인할 수 있습니다.'],
      ],
      cta: '클라이언트 6종의 연결 설정 보기',
    },
  },
  audit: {
    next: 'demo/#/audit', docs: 'operations/audit-anchors.md',
    examples: () => ['refund_order', 'action_id', 'CSV   /   JSONL'],
    en: {
      title: 'Audit an AI refund request',
      intro: 'A customer asks whether their refund went through. Follow a single request from the initial decision to the payment result in the Activity log.',
      steps: [
        ['Find the request', 'Open the demo Activity log. Filter by the tool below, then expand a refund event to check the actor and time. Copy the action ID.'],
        ['Separate approval from payment', 'Search by action ID to see the related events. Approval gives permission to try. Look for the execution result. If it is UNKNOWN, check the payment provider before retrying.'],
        ['Export the evidence', 'Keep the filter active. Export CSV for a spreadsheet or JSONL for processing. In a self-hosted installation, operators can verify audit chains and compare them with external anchors.'],
      ],
      cta: 'Open the demo Activity log',
    },
    zh: {
      title: 'AI 提交的退款，到底退了没有？',
      intro: '客户问退款进度时，先在操作记录里找到这笔申请，再按动作编号查审批和执行结果。财务点了批准，付款系统可能还没返回结果。',
      steps: [
        ['按工具名称找到退款', '打开演示控制台的「操作记录」，在「工具名称」里输入下方标识，点击搜索。展开一笔记录，核对操作人和时间，复制动作编号。'],
        ['用动作编号核对执行结果', '按动作编号搜索，查看同一请求的事件。批准意味着可以尝试执行。如果结果是 UNKNOWN，先到支付系统核对流水，避免重复退款。'],
        ['导出这笔操作的记录', '保留筛选条件，导出 CSV 交给财务核对，或导出 JSONL 供程序处理。自建服务还可以校验审计链，与单独保管的审计锚点比对。'],
      ],
      cta: '打开演示控制台的操作记录',
    },
    ja: {
      title: 'AI が申請した返金の結果を確認する',
      intro: '顧客から返金について問い合わせがあったら、操作履歴で申請を探し、承認と決済結果を順に確認します。',
      steps: [
        ['返金の履歴を探す', 'デモの「操作履歴」で次のツール名を検索します。該当するイベントを開き、担当者と時刻を確認して操作 ID をコピーします。'],
        ['承認と実行結果を照合する', '操作 ID で絞り込むと、同じ申請のイベントを追えます。承認後も決済が完了したとは限りません。UNKNOWN の場合は、再試行する前に決済サービスの記録を確認してください。'],
        ['記録を書き出す', '検索条件を保ったまま、表計算用には CSV、プログラム用には JSONL で出力します。自社運用では監査ログのチェーンを検証し、外部に保管したアンカーと照合できます。'],
      ],
      cta: 'デモの操作履歴を開く',
    },
    ko: {
      title: 'AI가 요청한 환불 결과 확인하기',
      intro: '고객이 환불 진행 상황을 물어보면 작업 기록에서 요청을 찾고 승인 내역과 결제 시스템의 처리 결과를 차례로 확인하세요.',
      steps: [
        ['환불 기록 찾기', '데모의 작업 기록에서 아래 도구 이름을 검색하세요. 환불 이벤트를 열어 사용자와 시간을 확인하고 작업 ID를 복사하세요.'],
        ['승인과 실행 결과 대조하기', '작업 ID를 검색하면 같은 요청에 속한 이벤트를 볼 수 있습니다. 승인 후에도 환불이 완료되지 않았을 수 있습니다. UNKNOWN이면 다시 시도하기 전에 결제 내역을 확인하세요.'],
        ['기록 내보내기', '필터를 유지한 채 스프레드시트용 CSV 또는 프로그램 처리용 JSONL을 내보내세요. 자체 서버에서는 감사 체인을 검증하고 별도로 보관한 앵커와 대조할 수도 있습니다.'],
      ],
      cta: '데모에서 작업 기록 열기',
    },
  },
};

export const labels = {
  en: ['Guides', 'Skill setup', 'MCP connection', 'AI action audit', 'Documentation'],
  zh: ['使用指南', 'Skill 配置', 'MCP 接入', 'AI 操作审计', '技术文档'],
  ja: ['ガイド', 'Skill の設定', 'MCP 接続', 'AI 操作の監査', '技術資料'],
  ko: ['사용 가이드', 'Skill 설정', 'MCP 연결', 'AI 작업 감사', '기술 문서'],
};
