// Guide chapters share commands and links. The language-specific copy describes
// the operation, not a translated version of the command or an invented result.
export const guides = {
  local: {
    next: '#local', docs: 'local-hooks.md',
    anchors: { 3: 'reminder' },
    examples: () => [
      'action-firewall hooks plan --client claude-code --project . --tools file',
      null, // The CLI prints a complete, project-specific command after the preview.
      'action-firewall local',
      'action-firewall hooks status --client claude-code --project .',
    ],
    en: {
      title: 'Record a file edit on your computer',
      intro: 'With Action Firewall installed, choose one project and Claude Code or Codex. File hooks report activity to the personal console. No team account, Docker or MySQL is needed.',
      steps: [
        ['Preview the hook', 'Open the project folder in a terminal. Check the client name in the command: claude-code for Claude Code, codex for Codex. The preview does not change your files.'],
        ['Confirm the project and tools', 'Check the project folder and the file tools in the preview. If they match, run the full command after “To apply, re-run with:”. If you change the options, preview again.'],
        ['Find the first edit', 'Open the one-time link printed in the terminal. Start a new client session in that project and ask for a small edit. In Codex, trust the project and enable codex_hooks if required.'],
        ['Set a reminder', 'Open the edit in Activity records and select “Create reminder for similar”. Check the project, tool and path, then choose “Preview matches” and “Save rule”. The next matching edit appears in Reminders. If no record appears, check the hook in a second terminal.'],
      ],
      cta: 'Choose Claude Code or Codex',
    },
    zh: {
      title: '记录 Claude Code 和 Codex 的文件修改',
      intro: '在项目里启用文件 Hook 后，客户端报告的修改会出现在本机的「操作记录」中。无需团队账号、Docker 或 MySQL。',
      steps: [
        ['预览配置改动', '在终端进入项目目录。核对命令中的客户端名称：Claude Code 用 claude-code，Codex 用 codex。预览不会修改文件。'],
        ['启用记录', '核对项目目录和文件操作类型，运行终端中 “To apply, re-run with:” 后面的完整命令。改过参数就重新预览。'],
        ['查看修改记录', '运行下方命令，打开终端里的一次性链接。在这个项目中新开会话，让助手改一处错别字。Codex 只在受信任的项目中运行 Hook，部分版本需开启 codex_hooks。'],
        ['为下次编辑设置提醒', '在「操作记录」中打开这次修改，选择「为类似操作设置提醒」。核对项目、工具和路径，点击「预览命中」再「保存规则」。下次命中时，在「提醒与告警」里查看。找不到记录时，另开终端检查 Hook 状态。'],
      ],
      cta: '选择 Claude Code 或 Codex',
    },
    ja: {
      title: '手元でファイルの編集を記録する',
      intro: 'Action Firewall のインストール後、プロジェクトと Claude Code または Codex を選びます。ファイル用フックはクライアントの報告を手元に記録します。チームアカウント、Docker、MySQL は不要です。',
      steps: [
        ['設定をプレビューする', 'ターミナルでプロジェクトのディレクトリに移動し、コマンドのクライアント名を確認します。Claude Code は claude-code、Codex は codex です。プレビューではファイルを変更しません。'],
        ['対象を確認する', 'ディレクトリとファイル操作の範囲を確認し、ターミナルの「To apply, re-run with:」に続くコマンドをそのまま実行します。設定を変えたら再度プレビューします。'],
        ['最初の編集を記録する', 'ターミナルに表示されたワンタイムリンクを開きます。プロジェクトで新しいセッションを始め、編集を依頼します。Codex ではプロジェクトを信頼し、必要に応じて codex_hooks を有効にします。'],
        ['次の編集の通知を設定する', '操作記録から編集を開き、「類似操作のリマインダーを作成」を選択。プロジェクト、ツール、パスを確認し、「一致をプレビュー」「ルールを保存」の順に選びます。次の一致は「リマインダー」に表示されます。記録が見つからなければ別のターミナルで状態を確認します。'],
      ],
      cta: 'Claude Code または Codex を選ぶ',
    },
    ko: {
      title: '내 컴퓨터에서 파일 편집 기록하기',
      intro: 'Action Firewall을 설치한 뒤 프로젝트 하나와 Claude Code 또는 Codex를 선택하세요. 파일 훅은 클라이언트가 보고한 작업을 로컬에 기록합니다. 팀 계정, Docker, MySQL은 필요 없습니다.',
      steps: [
        ['설정 미리 보기', '터미널에서 프로젝트 폴더로 이동한 뒤 명령의 클라이언트 이름을 확인하세요. Claude Code는 claude-code, Codex는 codex입니다. 미리 보기에서는 파일을 변경하지 않습니다.'],
        ['프로젝트와 도구 확인', '경로와 파일 작업 범위를 확인하고 터미널의 “To apply, re-run with:” 뒤에 나오는 명령 전체를 실행하세요. 옵션을 바꿨다면 다시 미리 보세요.'],
        ['첫 편집 확인', '터미널에 표시된 일회용 링크를 여세요. 프로젝트에서 새 세션을 열고 파일 수정을 요청하세요. Codex에서는 프로젝트를 신뢰하고 필요하면 codex_hooks를 켜세요.'],
        ['다음 편집 알림 설정', '작업 기록에서 편집 내역을 열고 “비슷한 작업 알림 만들기”를 선택하세요. 프로젝트, 도구, 경로를 확인하고 “일치 미리보기”와 “규칙 저장”을 차례로 누르세요. 다음 일치 항목은 “알림 규칙”에서 확인할 수 있습니다. 기록이 없다면 다른 터미널에서 훅 상태를 확인하세요.'],
      ],
      cta: 'Claude Code 또는 Codex 선택',
    },
  },
  connect: {
    next: '#proxy-setup', docs: 'mcp.md',
    examples: () => [
      'action-firewall mcp discover codex',
      'action-firewall mcp discover codex --probe ledger',
      'action-firewall mcp plan codex --server ledger --tool ledger_write=notify',
      'action-firewall mcp plan codex --server ledger --tool ledger_write=notify --probe',
      'action-firewall mcp connect codex --server ledger --tool ledger_write=notify --apply\naction-firewall mcp status',
      'action-firewall mcp detach codex --server ledger --apply',
    ],
    en: {
      title: 'Set a reminder for an existing MCP tool',
      intro: 'This example shows a reminder when Codex calls ledger_write on the ledger server. Substitute your own client, server and tool names. Calls over other connections won’t trigger this reminder.',
      steps: [
        ['Find the server', 'List server entries without starting any of them. Identify the one you trust.'],
        ['Find the tool name', 'This starts or contacts the server. Use only a trusted server. Under Advertised tools, note the name and contract fingerprint. This example exposes only the selected tool from this server.'],
        ['Preview the route', 'Use observe to record, notify for a local reminder, or deny to block at this proxy. The static plan changes nothing.'],
        ['Review the tool contract', 'The probe starts or contacts the server. Review the tool definition and capabilities. If the contract changes, review the new version before reconnecting.'],
        ['Apply and verify', 'Close the client before applying. Restart it, use the selected tool and look for the call in action-firewall local. A status check alone cannot prove where a call went.'],
        ['Optional: restore the original connection', 'Detach only if you want to undo the change. Mandatory approvals need controlled mode, a gateway, a trusted executor and restricted direct access.'],
      ],
      cta: 'Select another MCP client',
    },
    zh: {
      title: '为已有的 MCP 工具设置提醒',
      intro: '本例在 Codex 调用 ledger 服务的 ledger_write 工具时显示本机提醒。请替换成你自己的客户端、服务名和工具名。通过其他连接发起的调用不会触发这条提醒。',
      steps: [
        ['找到服务', '查看客户端里已有的服务配置。此命令不会启动服务。'],
        ['查找工具名', '此命令会启动或连接服务，请先确认来源可信。在 Advertised tools 中查看名称和 contract 指纹。按本例接入后，这条连接只保留选中的工具。'],
        ['选择处理方式', 'observe 只记录，notify 同时在本机提醒，deny 在当前代理拦截调用。下面的命令只预览，不改配置。'],
        ['核对工具定义', '探测会启动或连接服务，请先确认来源可信。核对工具参数和能力。定义发生变化时，重新检查后再确认。'],
        ['验证一次调用', '关闭客户端后应用配置。重启客户端，在测试环境调用一次选中的工具。运行 action-firewall local，在「操作记录」里查找这次调用。连接状态只能说明配置情况。'],
        ['可选：还原连接', '仅在需要恢复原配置时执行。若需要强制审批，先为 controlled 模式配置网关和可信执行端，并限制直接写入下游服务的权限。'],
      ],
      cta: '选择其他 MCP 客户端',
    },
    ja: {
      title: '既存の MCP サーバーからツールを 1 つ接続する',
      intro: 'Codex のツールにローカル通知を設定します。クライアント、サーバーの ledger、ツールの ledger_write は実際の名前に置き換えてください。この接続を通る呼び出しだけが対象です。',
      steps: [
        ['サーバーを探す', '設定済みのサーバーを起動せずに一覧表示します。信頼できる接続先を選びます。'],
        ['ツール名を調べる', '信頼できるサーバーを起動または接続し、Advertised tools の名前と contract の値を確認します。この例では選んだツールだけがこの接続に残ります。'],
        ['設定をプレビューする', 'observe は記録のみ、notify は手元への通知も行い、deny はプロキシで拒否します。静的プレビューでは設定は変わりません。'],
        ['ツール定義を確認する', 'プローブではサーバーを起動または接続します。ツールの引数と機能を確認します。定義が変わった場合も内容を確認してから再接続します。'],
        ['設定を適用して確認する', 'クライアントを終了して設定を適用します。再起動後にツールを使い、action-firewall local で呼び出しを確認します。接続状態だけでは個々の実行経路は分かりません。'],
        ['必要な場合のみ：接続を元に戻す', '元の設定に戻す場合だけ接続を解除します。承認を必須にするには controlled 用のゲートウェイと信頼できる実行先を用意し、直接の書き込みを制限します。'],
      ],
      cta: '別の MCP クライアントを選ぶ',
    },
    ko: {
      title: '기존 MCP 서버에서 도구 하나 연결하기',
      intro: 'Codex 도구 하나에 로컬 알림을 설정하는 예시입니다. 클라이언트, 서버 ledger, 도구 ledger_write를 실제 이름으로 바꾸세요. 이 연결을 통과하는 호출만 대상입니다.',
      steps: [
        ['서버 찾기', '서버를 시작하지 않고 기존 설정을 조회합니다. 신뢰할 수 있는 서버를 고르세요.'],
        ['도구 이름 찾기', '신뢰할 수 있는 서버를 시작하거나 접속합니다. Advertised tools에서 이름과 contract 값을 확인하세요. 이 예시에서는 선택한 도구만 이 연결에 남습니다.'],
        ['연결 방식 미리 보기', 'observe는 기록하고 notify는 로컬 알림도 보냅니다. deny는 이 프록시에서 요청을 거부합니다. 정적 미리 보기는 설정을 바꾸지 않습니다.'],
        ['도구 정의 확인', '탐색 시 서버를 시작하거나 접속합니다. 도구의 인수와 기능을 확인하세요. 정의가 바뀌면 다시 확인한 뒤 연결하세요.'],
        ['적용 및 확인', '클라이언트를 종료하고 설정을 적용하세요. 다시 시작한 뒤 도구를 사용하고 action-firewall local에서 호출 기록을 확인하세요. 연결 상태만으로 실제 호출 경로를 확인할 수는 없습니다.'],
        ['선택 사항: 연결 복원', '기존 설정으로 되돌릴 때만 실행하세요. 승인을 강제하려면 controlled 모드용 게이트웨이와 신뢰하는 실행기를 구성하고 직접 쓰기 권한을 제한하세요.'],
      ],
      cta: '다른 MCP 클라이언트 선택',
    },
  },
  skill: {
    next: '#skill', docs: 'skill.md',
    examples: (lang, dict) => [
      'action-firewall init --client codex --lang ' + lang,
      '$action-firewall ' + dict.skill.notify.prompt,
      '.action-firewall/plan.json',
    ],
    en: {
      title: 'Draft a rule with the Action Firewall Skill',
      intro: 'This rule adds a console alert when a pull request touches a sensitive directory. The existing merge checks stay in place.',
      steps: [
        ['Install the Skill in Codex', 'Install the current Action Firewall release, run the command below in a terminal and start a fresh Codex session in the project you want to configure.'],
        ['Describe the alert in chat', 'Check that the draft adds no approval step. The repository needs to report whether the change touches a sensitive path. If that information is missing, the draft should say so.'],
        ['Save the draft locally', 'Once you confirm, the CLI saves the draft at the path below. This doesn’t connect the repository, create a data source or publish a rule.'],
      ],
      cta: 'Choose another AI tool',
    },
    zh: {
      title: '用 Action Firewall Skill 起草规则',
      intro: '本例给合并请求加一条提醒：只要改动涉及敏感目录，就在控制台通知你，原有合并条件不变。',
      steps: [
        ['给 Codex 安装 Skill', '安装当前版本的 Action Firewall，在终端运行下面的命令，再用 Codex 打开需要配置的项目并新建对话。'],
        ['在对话中描述提醒条件', '检查草稿里有没有多出审批步骤。判断改动是否涉及敏感目录，需要代码仓库提供检查结果。拿不到这项数据时，草稿会注明还缺什么。'],
        ['保存到项目目录', '确认后，命令行工具会把草稿写到下方路径。这一步不会连接仓库、创建数据接口或发布规则。'],
      ],
      cta: '查看其他 AI 工具的安装命令',
    },
    ja: {
      title: 'Action Firewall Skill でルール案を作る',
      intro: '重要なディレクトリを変更する PR をコンソールで通知する例です。マージの条件は変えません。',
      steps: [
        ['Codex に Skill を追加する', '現在の Action Firewall をインストールし、ターミナルで次のコマンドを実行します。設定するプロジェクトを開き、Codex で新しい会話を始めます。'],
        ['チャットで通知条件を伝える', '承認手順が増えていないか確認します。重要なディレクトリを変更したかどうかはリポジトリ側で判定します。その情報を取得できない場合は、下書きに不足項目として表示されます。'],
        ['手元に下書きを保存する', '確認後、CLI が次の場所に下書きを保存します。リポジトリへの接続やデータ取得用の API の作成、ルールの公開は行いません。'],
      ],
      cta: 'ほかの AI ツールの設定を見る',
    },
    ko: {
      title: 'Action Firewall Skill로 규칙 초안 만들기',
      intro: 'PR에서 중요 디렉터리를 수정했을 때 콘솔에 알림을 표시하는 예시입니다. 기존 병합 조건은 바뀌지 않습니다.',
      steps: [
        ['Codex에 Skill 설치하기', '현재 버전의 Action Firewall을 설치한 다음 터미널에서 아래 명령을 실행하세요. 설정할 프로젝트를 열고 Codex에서 새 대화를 시작하세요.'],
        ['채팅으로 알림 조건 설명하기', '초안에 승인 단계가 추가되지 않았는지 확인하세요. 중요 디렉터리를 수정했는지는 저장소에서 알려 줘야 합니다. 이 정보를 받을 수 없으면 초안에 누락 항목으로 표시됩니다.'],
        ['로컬에 초안 저장하기', '확인하면 CLI가 아래 경로에 초안을 저장합니다. 이 단계에서는 저장소에 연결하거나 데이터 API를 만들거나 규칙을 게시하지 않습니다.'],
      ],
      cta: '다른 AI 도구의 설치 명령 보기',
    },
  },
  mcp: {
    next: '#local-setup', docs: 'mcp.md',
    examples: (_, dict, preview) => [
      'action-firewall demo',
      'action-firewall mcp configure codex --demo --apply',
      dict.connect.request + '\n' + JSON.stringify({ target_id: preview.target, arguments: { sql: preview.sql } }, null, 2),
    ],
    en: {
      title: 'Connect Codex over MCP',
      intro: 'Send a test request through Action Firewall and find it in local demo records. The demo uses sample orders in memory. No database credentials are required.',
      steps: [
        ['Start the local demo', 'Install the CLI and keep this terminal open. Your client needs a local server. The browser demo runs in its own tab and cannot accept MCP connections.'],
        ['Configure the stdio bridge', 'Close Codex. In another terminal, run the command without --apply to preview the configuration. Run it as shown to save it, then reopen Codex.'],
        ['Check one request', 'Send the prompt below in Codex. A fresh demo should return SUCCEEDED and executed: true. Look for the same action_id at http://127.0.0.1:8080/records. Only requests sent through the gateway are checked.'],
      ],
      cta: 'See all six client configurations',
    },
    zh: {
      title: '通过 MCP 把 Codex 接入 Action Firewall',
      intro: '让 Codex 提交一笔测试请求，再到本地演示的「操作记录」里找到它。示例订单保存在内存里，不需要提供数据库账号。',
      steps: [
        ['启动本地演示', '安装命令行工具后，运行下面的命令，保持终端打开。这里需要本机服务，官网的在线演示只在浏览器标签页里运行，无法接收 MCP 请求。'],
        ['配置 stdio 连接', '关闭 Codex，另开一个终端。去掉 --apply 可以先预览配置。确认后运行下面的完整命令，再重新打开 Codex。'],
        ['核对第一笔请求', '在 Codex 里发送下面的内容。刚启动的演示应返回 SUCCEEDED 和 executed: true。在 http://127.0.0.1:8080/records 中核对 action_id。只有经过网关的请求才会接受检查。'],
      ],
      cta: '查看六款客户端的配置方式',
    },
    ja: {
      title: 'MCP 経由で Codex を接続する',
      intro: 'Codex からテスト用のリクエストを送り、ローカルデモの操作記録で確認します。注文データはメモリ上のサンプルなので、データベースの認証情報は不要です。',
      steps: [
        ['ローカルデモを起動する', 'CLI のインストール後、次のコマンドを実行してターミナルを開いたままにします。ブラウザ版はタブ内で動作するため、MCP で接続できません。'],
        ['stdio 接続を設定する', 'Codex を終了し、別のターミナルで --apply を外して設定を確認します。次のコマンドで保存し、Codex を開き直します。'],
        ['リクエストを照合する', 'Codex に次の内容を送ります。起動直後のデモでは SUCCEEDED と executed: true が返ります。http://127.0.0.1:8080/records で action_id を照合します。チェックの対象はゲートウェイを通るリクエストだけです。'],
      ],
      cta: '6 種類のクライアント設定を見る',
    },
    ko: {
      title: 'MCP로 Codex 연결하기',
      intro: 'Codex에서 테스트 요청 한 건을 보내고 로컬 데모 작업 기록에서 확인합니다. 데모는 메모리에 저장된 샘플 주문을 사용하므로 데이터베이스 계정이 필요 없습니다.',
      steps: [
        ['로컬 데모 시작하기', 'CLI 설치 후 아래 명령을 실행하고 터미널을 열어 두세요. 브라우저 데모는 탭 안에서만 작동하므로 MCP 연결을 받을 수 없습니다.'],
        ['stdio 연결 설정하기', 'Codex를 닫고 다른 터미널에서 --apply를 빼고 실행하면 설정을 미리 볼 수 있습니다. 아래 명령으로 저장한 후 Codex를 다시 여세요.'],
        ['요청 한 건 확인하기', 'Codex에 아래 내용을 보내세요. 새 데모에서는 SUCCEEDED와 executed: true가 반환됩니다. http://127.0.0.1:8080/records 에서 action_id를 대조하세요. 게이트웨이를 거친 요청만 확인할 수 있습니다.'],
      ],
      cta: '클라이언트 6종의 연결 설정 보기',
    },
  },
  rules: {
    next: 'demo/#/records?tool_name=refund_order', docs: 'policy-releases.md',
    en: {
      title: 'Create a team rule from a request',
      intro: 'Start with a refund in Records. Compare how recent requests would change without issuing a payment or sending a notification.',
      steps: [
        ['Choose what should change', 'Open the refund. Choose “Notify me about similar requests” to flag a request without changing its outcome. Choose “Set execution rule” if future refunds need approval or must be rejected.'],
        ['Set the condition', 'Choose an available field. Enter your own threshold and check its unit and currency. Customer names, order numbers and free text do not become rule conditions. Choose an eligible reviewer for an approval.'],
        ['Preview impact', 'Compare the complete diff and previous decisions. Execution previews sample up to 500 requests for this action over seven days in this workspace. Check skipped samples and the workspaces affected by publication. Missing data cannot establish safety.'],
        ['Check the first live match', 'Saving an execution rule creates an inactive draft for validation and independent review. A watch administrator publishes alerts separately. After activation, use Records to check the first matching request.'],
      ],
      cta: 'Browse demo refunds',
    },
    zh: {
      title: '从一笔退款记录创建团队规则',
      intro: '在「操作记录」里选一笔退款，先看看新规则会改变哪些处理结果。预览期间不会退款，也不会向团队发消息。',
      steps: [
        ['决定要提醒还是改变处理方式', '只想知道哪些退款符合条件，选「关注类似操作」。需要先审批或拒绝请求，选「设置执行规则」。'],
        ['重新选择条件', '从可用字段中选择金额，自行填写阈值，核对单位和币种。客户姓名、订单号和自由填写的备注不会带入条件。需要审批时，选择有权审批的人或已有审批路径。'],
        ['预览影响', '对照完整差异和历史结果。执行规则的影响最多比较当前工作区近 7 天内该动作的 500 条请求。检查哪些记录被跳过，以及发布会影响哪些工作区。缺少样本时，不能据此判断安全。'],
        ['核对生效后的第一笔请求', '保存执行规则只会生成未生效的草稿，还要校验、独立评审并发布。提醒由有权限的管理员单独发布。生效后，回到「操作记录」查看首笔实际命中。'],
      ],
      cta: '在演示中查看退款记录',
    },
    ja: {
      title: '返金記録からチームのルールを作る',
      intro: '操作記録から返金を 1 件選び、新しいルールで過去の判定がどう変わるか確認します。プレビューで返金や通知の送信は行いません。',
      steps: [
        ['目的を選ぶ', '通知だけなら「同様の操作を通知」、承認や拒否が必要なら「実行ルールを設定」を選びます。'],
        ['条件を設定する', '利用可能な項目を選び、金額の単位と通貨を確認してしきい値を入力します。顧客名、注文番号、自由記入欄の内容は条件に入りません。承認が必要なら権限のある承認者を選びます。'],
        ['影響を確認する', '差分全体と過去の判定を確認します。実行ルールの比較はこのワークスペースで過去 7 日間に受けた同じ操作の最大 500 件が対象です。除外された記録と適用先を確認してください。サンプル不足では安全性を判断できません。'],
        ['適用後の結果を確認する', '保存した実行ルールは下書きです。検証と別の担当者によるレビューを経て公開します。通知は管理者が別途公開します。有効化後、最初に一致したリクエストを操作記録で確認します。'],
      ],
      cta: 'デモで返金記録を見る',
    },
    ko: {
      title: '환불 기록에서 팀 규칙 만들기',
      intro: '작업 기록에서 환불 한 건을 선택해 새 규칙이 이전 결정을 어떻게 바꾸는지 비교하세요. 미리 보기에서는 환불하거나 알림을 보내지 않습니다.',
      steps: [
        ['목적 선택', '결정은 그대로 두고 알림만 받으려면 ‘유사 작업 알림’을, 승인이나 거절이 필요하면 ‘실행 규칙 설정’을 선택하세요.'],
        ['조건 설정', '필드를 선택하고 금액 단위와 통화를 확인한 뒤 기준값을 입력하세요. 고객 이름, 주문 번호, 자유 형식 메모는 조건으로 복사되지 않습니다. 승인이 필요하면 권한이 있는 승인자를 선택하세요.'],
        ['영향 미리보기', '전체 변경 내역과 이전 결정을 비교하세요. 실행 규칙은 현재 워크스페이스에서 최근 7일간 같은 작업에 접수된 최대 500건을 비교합니다. 제외된 기록과 적용 범위를 확인하세요. 표본이 부족하면 안전성을 판단할 수 없습니다.'],
        ['첫 적용 결과 확인', '실행 규칙을 저장하면 비활성 초안이 생성됩니다. 검증과 독립 검토 후 게시하세요. 알림은 알림 관리자가 별도로 게시합니다. 활성화 후 작업 기록에서 처음 일치한 요청을 확인하세요.'],
      ],
      cta: '데모에서 환불 기록 보기',
    },
  },
  review: {
    next: '#handoff', docs: 'workspaces.md',
    en: {
      title: 'Share a local reminder for team review',
      intro: 'Share a checklist for one action. Your team picks its own conditions and reviewers. A team sign-in shortcut does not sync local data, and the browser demo cannot receive this file.',
      steps: [
        ['Review the file', 'Choose “Prepare for team review” on a personal record or reminder. Check the complete file before saving. It contains requested behaviors and categories, not your paths, identifiers, credentials or history.'],
        ['Choose a team action', 'Sign in to the correct workspace. In Actions, open an existing action and check its connection, latest request and support for looking up results. An admission-only gateway leaves execution to the caller.'],
        ['Map one item', 'Choose “Review a personal configuration”. Select the file and an item. Choose fields, thresholds and reviewers from this workspace. Leave missing fields or channels unconfigured. Imported reminders stop at preview.'],
        ['Review before publication', 'For an execution rule, check recent differences and the full release scope. Keep the receipt ID and confirm the inactive draft. Another administrator reviews it before activation. Alerts require a separate watch release.'],
      ],
      cta: 'See the handoff steps',
    },
    zh: {
      title: '提交本机提醒供团队评审',
      intro: '团队收到的是一份配置清单，具体条件和审批人由团队决定。添加团队登录入口不会同步本机记录。在线演示不支持导入清单。',
      steps: [
        ['导出配置清单', '在本机记录或提醒中选择「交给团队评审」。保存前检查文件内容。清单里有处理方式和条件类别，不含路径、标识、凭证或操作历史。'],
        ['选择团队的业务动作', '登录目标工作区，打开「业务动作」，查看接入状态、最近的请求和结果查询方式。如果网关只检查请求，实际操作仍由调用方执行。'],
        ['设置团队规则', '选择「接收个人配置」并打开文件。按团队的实际情况选择字段、限额和审批人。缺少字段或通知渠道时留空。导入的提醒只能预览。'],
        ['保存草稿', '对比新旧规则，确认发布会涉及哪些工作区。保存后记下回执编号。执行规则须由另一位管理员评审，提醒则由告警管理员单独发布。'],
      ],
      cta: '回到团队评审流程',
    },
    ja: {
      title: '個人の通知設定をチームで検討する',
      intro: '1 つの操作のチェックリストを渡し、チーム側で条件と承認者を選び直します。チームへのログインリンクを追加しても個人データは同期されません。ブラウザー版デモではファイルを受け取れません。',
      steps: [
        ['内容を確認する', '個人の記録か通知で「チームレビュー用に準備」を選び、保存前にファイル全体を確認します。希望する処理と条件の種類が含まれます。パス、識別子、認証情報、履歴は含みません。'],
        ['チームのアクションを選ぶ', '正しいワークスペースで既存のアクションを開き、接続状況、最終リクエスト、結果照会の可否を確認します。受付判定のみの場合、実行は呼び出し元が担当します。'],
        ['設定を割り当てる', '「個人設定を確認」からファイルを開き、1 件選びます。チーム側で項目、しきい値、承認者を設定します。項目や通知先がなければ未設定のままにします。通知の取り込みはプレビューのみです。'],
        ['適用範囲を確認する', '実行ルールは履歴の比較と適用先を確認し、受領番号を控えて下書き保存します。別の管理者によるレビュー後に有効化します。通知は権限を持つ管理者が別途公開します。'],
      ],
      cta: 'チームレビューの流れを見る',
    },
    ko: {
      title: '개인 알림을 팀에서 검토하기',
      intro: '작업 하나에 대한 확인 목록을 공유하고 조건과 승인자는 팀에서 다시 선택합니다. 팀 로그인 링크를 추가해도 개인 데이터는 동기화되지 않습니다. 브라우저 데모는 이 파일을 받지 않습니다.',
      steps: [
        ['파일 확인', '개인 기록이나 알림에서 ‘팀 검토 준비’를 선택하고 저장 전에 파일 전체를 확인하세요. 요청한 동작과 조건 유형만 포함되며 경로, 식별자, 인증 정보, 이력은 포함되지 않습니다.'],
        ['팀 작업 선택', '올바른 워크스페이스에서 기존 작업을 열고 연결 상태, 최근 요청, 결과 조회 가능 여부를 확인하세요. 허용 여부만 검사하는 경우 호출자가 실행합니다.'],
        ['항목 연결', '‘개인 설정 검토’에서 파일을 열고 항목 하나를 선택하세요. 팀에서 필드, 기준값, 승인자를 정하세요. 필드나 알림 채널이 없으면 비워 두세요. 가져온 알림은 미리 보기만 가능합니다.'],
        ['범위 검토', '실행 규칙의 최근 결과 차이와 적용 범위를 확인하고 확인증 번호를 남긴 뒤 비활성 초안을 저장하세요. 다른 관리자가 검토한 뒤 활성화합니다. 알림은 알림 관리자가 별도로 게시합니다.'],
      ],
      cta: '팀 검토 과정 보기',
    },
  },
  audit: {
    next: 'demo/#/audit', docs: 'operations/audit-anchors.md',
    examples: () => ['refund_order', 'action_id', 'CSV   /   JSONL'],
    en: {
      title: 'Audit an AI refund request',
      intro: 'Find the refund in Records, then use the Audit trail to follow the request from the initial decision to the payment result.',
      steps: [
        ['Find the request', 'Open the demo Audit trail. Filter by the tool below, then expand a refund event to check the actor and time. Copy the action ID.'],
        ['Separate approval from payment', 'Search by action ID to see the related events. Approval allows an attempt. Look for the execution result. If it is UNKNOWN, check the payment provider’s ledger. Do not resend the refund.'],
        ['Export the evidence', 'Keep the filter active. Export CSV for a spreadsheet or JSONL for processing. In a self-hosted installation, operators can verify audit chains and compare them with external anchors.'],
      ],
      cta: 'Open the demo Audit trail',
    },
    zh: {
      title: '查询退款进度和支付结果',
      intro: '财务批准后，支付系统可能还没完成退款。用同一个动作编号可以查到审批时间、执行结果和相关审计记录。',
      steps: [
        ['按工具名称找到退款', '从「操作记录」进入「审计明细」，在「工具名称」里输入下方标识，点击搜索。展开一笔事件，核对操作人和时间，复制动作编号。'],
        ['核对支付结果', '按动作编号搜索，查看这笔申请的执行结果。若显示 UNKNOWN，请到支付系统核对流水，不要再次提交退款。'],
        ['导出这笔操作的记录', '保留筛选条件，导出 CSV 交给财务核对，或导出 JSONL 供程序处理。自建服务还可以校验审计链，与单独保管的审计锚点比对。'],
      ],
      cta: '打开演示控制台的审计明细',
    },
    ja: {
      title: 'AI が申請した返金の結果を確認する',
      intro: '顧客から返金について問い合わせがあったら、操作履歴で申請を探し、承認と決済結果を順に確認します。',
      steps: [
        ['返金の履歴を探す', 'デモの「監査証跡」で次のツール名を検索します。該当するイベントを開き、担当者と時刻を確認して操作 ID をコピーします。'],
        ['承認と実行結果を照合する', '操作 ID で絞り込むと、同じ申請のイベントを追えます。承認後も決済が完了したとは限りません。UNKNOWN の場合は、再試行する前に決済サービスの記録を確認してください。'],
        ['記録を書き出す', '検索条件を保ったまま、表計算用には CSV、プログラム用には JSONL で出力します。自社運用では監査ログのチェーンを検証し、外部に保管したアンカーと照合できます。'],
      ],
      cta: 'デモの監査証跡を開く',
    },
    ko: {
      title: 'AI가 요청한 환불 결과 확인하기',
      intro: '고객이 환불 진행 상황을 물어보면 작업 기록에서 요청을 찾고 승인 내역과 결제 시스템의 처리 결과를 차례로 확인하세요.',
      steps: [
        ['환불 기록 찾기', '데모의 감사 내역에서 아래 도구 이름을 검색하세요. 환불 이벤트를 열어 사용자와 시간을 확인하고 작업 ID를 복사하세요.'],
        ['승인과 실행 결과 대조하기', '작업 ID를 검색하면 같은 요청에 속한 이벤트를 볼 수 있습니다. 승인 후에도 환불이 완료되지 않았을 수 있습니다. UNKNOWN이면 다시 시도하기 전에 결제 내역을 확인하세요.'],
        ['기록 내보내기', '필터를 유지한 채 스프레드시트용 CSV 또는 프로그램 처리용 JSONL을 내보내세요. 자체 서버에서는 감사 체인을 검증하고 별도로 보관한 앵커와 대조할 수도 있습니다.'],
      ],
      cta: '데모에서 감사 내역 열기',
    },
  },
};

export const labels = {
  en: { guides: 'Guides', local: 'Local activity', connect: 'Existing MCP', skill: 'Skill setup', mcp: 'MCP demo', rules: 'Rules from records', review: 'Team review', audit: 'Audit trail', docs: 'Documentation' },
  zh: { guides: '使用指南', local: '本机记录', connect: '已有 MCP 服务', skill: 'Skill 配置', mcp: 'MCP 演示', rules: '从记录创建规则', review: '团队评审', audit: '审计明细', docs: '技术文档' },
  ja: { guides: 'ガイド', local: 'ローカル記録', connect: '既存の MCP', skill: 'Skill の設定', mcp: 'MCP デモ', rules: '記録からルール作成', review: 'チームレビュー', audit: '監査証跡', docs: '技術資料' },
  ko: { guides: '사용 가이드', local: '로컬 기록', connect: '기존 MCP', skill: 'Skill 설정', mcp: 'MCP 데모', rules: '기록에서 규칙 만들기', review: '팀 검토', audit: '감사 내역', docs: '기술 문서' },
};
