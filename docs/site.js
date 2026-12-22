'use strict';

const $ = selector => document.querySelector(selector);
const LANG_KEY = 'action_firewall_lang';
const HTML_LANG = { en: 'en', zh: 'zh-CN', ja: 'ja', ko: 'ko' };

const i18n = {
  en: {
    docTitle: 'Action Firewall – Policy controls for AI agent actions',
    docDesc: 'Check MCP and REST tool calls against trusted facts and deterministic policies before AI agents move money or change production data. Try the open-source Go binary locally.',
    skip: 'Skip to content',
    nav: {
      playground: 'Playground',
      how: 'How it works',
      blueprints: 'Blueprints',
      quickstart: 'Quickstart',
    },
    hero: {
      release: 'Single-binary demo now available',
      title: 'Control what<br><em>AI agents can do.</em>',
      desc: 'Action Firewall checks MCP and REST tool calls against deterministic rules before agents move money or change production data.',
      tryDemo: 'Try Live Demo',
      watchDemo: 'Watch demo',
      writtenInGo: 'Written in Go',
      openSource: 'Open source',
    },
    playground: {
      eyebrow: 'Interactive playground',
      title: 'One tool call. Four outcomes.',
      lead: 'Change the refund request to see which rule wins. This simulation uses synthetic data and sends no requests to a business API.',
      requestTitle: 'Refund request',
      reset: 'Reset',
      amount: 'Amount',
      threshold: 'Finance review above ¥500',
      owner: 'Order belongs to the caller',
      frequent: '5 prior requests in 10 minutes',
      reason: 'Reason',
      matchedRules: 'Matched rules',
      annotation: 'Results follow the v0.2.1 sample policy for a returned order worth ¥900. Priority runs from <strong>deny</strong> to <strong>quarantine</strong>, <strong>approve</strong>, then <strong>allow</strong>. <a href="./demo/">Open the live console →</a>',
      summaries: {
        allow: 'The caller owns the order and the amount is within the self-service limit.',
        deny: 'The caller does not own this order. A hard denial overrides every other match.',
        approve: 'The amount exceeds ¥500. The request waits for finance approval and a fresh policy check.',
        quarantine: 'Five prior requests in ten minutes trigger a hold. A reviewer must investigate before the request can proceed.',
      },
    },
    how: {
      eyebrow: 'How it works',
      title: 'Between your agent and your API.',
      lead: 'Keep fixed workflows in application code. Use the firewall where an agent interprets messy input and proposes a write that needs independent checks.',
      step1Title: 'Bind the caller',
      step1Desc: 'The transport maps the caller’s token to a tenant and actor. The agent supplies the proposed action and its arguments.',
      step2Title: 'Check trusted facts',
      step2Desc: 'The firewall fetches current facts and evaluates every rule. An approval request returns immediately while a reviewer decides.',
      step3Title: 'Guard the write',
      step3Desc: 'After approval, the firewall checks again. An idempotency key and a version precondition protect the write. A timeout goes to manual review.',
      security: '<strong>Deployment boundary.</strong> Give downstream write credentials only to the firewall and restrict direct API access. Inspect decisions in the redacted JSONL audit log.',
    },
    blueprints: {
      eyebrow: 'Policy blueprints',
      title: 'Start with a real workflow.',
      guide: 'Blueprint guide',
      lead: 'Adapt these YAML examples to your action schema, trusted identity and fact provider before deployment.',
      settlementTitle: 'Cross-system settlement',
      settlementDesc: 'Match partial settlements to a bank receipt and check each system’s available balance.',
      refundTitle: 'Customer refunds',
      refundDesc: 'Verify ownership and prior refunds before an agent acts on a customer dispute.',
      reconcileTitle: 'Reconciliation',
      reconcileDesc: 'Write exact matches back to the ledger and isolate discrepancies for review.',
      opsTitle: 'Production data fixes',
      opsDesc: 'Require a valid work order, limit affected rows and route production writes for approval.',
    },
    quickstart: {
      eyebrow: 'Quickstart',
      title: 'Run it locally.',
      lead: 'Try the embedded web console on macOS or Linux. The standalone demo keeps state in memory and runs without Docker or MySQL.',
      tabInstall: 'Install',
      tabUninstall: 'Uninstall',
      copy: 'Copy',
      copied: 'Copied',
      copiedStatus: 'Commands copied',
      selected: 'Selected',
      selectedStatus: 'Commands selected. Use your device’s copy command.',
      installDesc: 'Open <a href="http://127.0.0.1:8080" target="_blank" rel="noopener noreferrer">127.0.0.1:8080</a> and choose <strong>Enter Demo Mode</strong>. Press Ctrl+C to stop. <a href="https://github.com/ZhangX-Byte/action-firewall/blob/main/scripts/install.sh">Inspect installer</a>',
      dockerDesc: 'Compose starts the firewall, demo backend and MySQL 8.4. Visit <a href="http://127.0.0.1:8080" target="_blank" rel="noopener noreferrer">127.0.0.1:8080</a>. Stop the stack with <code>docker compose down</code>.',
      uninstallDesc: 'Stop the demo first. This removes the standalone binary and keeps configuration, audit logs and MySQL data. <a href="https://github.com/ZhangX-Byte/action-firewall#uninstall-the-standalone-binary">Custom paths</a>',
      annotation: 'Both setups are for local evaluation. For production, use <code>action-firewall serve</code> with MySQL and your own credentials.',
      binaries: 'Binaries & checksums',
      readDocs: 'Read the docs',
    },
    footer: {
      issues: 'Issues',
    },
  },
  zh: {
    docTitle: 'Action Firewall – AI 智能体高危动作的确定性策略防火墙',
    docDesc: '在 AI 智能体发起资金划转或变更生产数据前，基于权威业务事实与确定性策略校验每次 MCP / REST 工具调用。开源 Go 单二进制，一键本地体验。',
    skip: '跳到正文',
    nav: {
      playground: '交互演练',
      how: '工作原理',
      blueprints: '策略蓝图',
      quickstart: '快速上手',
    },
    hero: {
      release: '单二进制零依赖体验版已发布',
      title: '管住 AI 智能体的<br><em>高危写操作。</em>',
      desc: '在智能体动用资金或修改生产数据前，Action Firewall 对每一次 MCP 与 REST 工具调用执行权威事实核查与确定性策略拦截。',
      tryDemo: '在线体验控制台',
      watchDemo: '观看演示视频',
      writtenInGo: '纯 Go 实现',
      openSource: '开源项目',
    },
    playground: {
      eyebrow: '交互演练',
      title: '一次工具调用，四种裁决结果。',
      lead: '拖动金额或切换条件，实时观察哪条规则最终胜出。该演练仅使用合成数据，不向任何真实业务接口发送请求。',
      requestTitle: '退款请求参数',
      reset: '重置',
      amount: '退款金额',
      threshold: '超过 ¥500 触发财务审批',
      owner: '订单归属当前调用人',
      frequent: '10 分钟内已有 5 次同工具调用',
      reason: '裁决原因',
      matchedRules: '命中规则',
      annotation: '裁决依据 v0.2.1 示例策略（已退货订单总额 ¥900）。规则优先级严格为 <strong>deny</strong> &gt; <strong>quarantine</strong> &gt; <strong>approve</strong> &gt; <strong>allow</strong>。<a href="./demo/">进入实时控制台 →</a>',
      summaries: {
        allow: '订单归属校验通过，且退款金额在自助放行额度以内，直接放行。',
        deny: '调用人并非该订单归属者。硬性 DENY 规则一票否决，覆盖所有其他命中规则。',
        approve: '金额超过 ¥500 阈值，动作挂起等待财务审批；审批通过后将重新拉取事实并二次评估策略。',
        quarantine: '10 分钟内累计触发 5 次同类高频调用，系统自动隔离冻结，需人工复核后方可继续。',
      },
    },
    how: {
      eyebrow: '工作原理',
      title: '横亘在智能体与业务 API 之间的策略闸门。',
      lead: '固定确定性流程请继续写在业务代码中；当智能体需要解析非结构化输入并提议高危写操作时，用防火墙补齐独立校验与审批闭环。',
      step1Title: '绑定可信调用身份',
      step1Desc: '传输层将鉴权凭证映射为不可伪造的租户与操作人身份；智能体仅提供待审核的不可信动作与参数。',
      step2Title: '拉取权威事实并裁决',
      step2Desc: '防火墙主动查询权威业务事实并评估全部 CEL 策略。命中审批时立即异步返回挂起状态，不阻塞连接。',
      step3Title: '安全受控地执行写入',
      step3Desc: '审批通过后强制复核当前事实，通过幂等键与版本乐观锁（If-Match）护航写入；下游超时则落入人工核销队列。',
      security: '<strong>部署边界建议：</strong>仅向 Action Firewall 授予下游业务写凭证，并限制智能体直连业务 API。所有裁决均落盘脱敏 JSONL 审计底稿以供复查。',
    },
    blueprints: {
      eyebrow: '策略蓝图',
      title: '从真实生产场景起步。',
      guide: '查看蓝图文档',
      lead: '上线前，请结合你的动作 Schema、可信身份映射与权威 Fact Provider 按需调整以下 YAML 蓝图。',
      settlementTitle: '跨系统部分结算',
      settlementDesc: '基于银行回单号校验部分核销金额，分别核对新老系统可用余额，防止超额冲销。',
      refundTitle: '客服退款风控',
      refundDesc: '在智能体处理客诉退款前，强校验订单归属、历史退款记录与金额审批阈值。',
      reconcileTitle: '财务对账回写',
      reconcileDesc: '精确匹配项自动回写账本，存在差异或异常的记录自动隔离交由人工复核。',
      opsTitle: '生产数据订正',
      opsDesc: '强制校验有效工单、限制受影响行数，并对生产环境写入路由审批。',
    },
    quickstart: {
      eyebrow: '快速上手',
      title: '本地一键启动体验。',
      lead: '在 macOS 或 Linux 上直接运行内嵌 Web 控制台。独立 Demo 使用内存存储，无需安装 Docker 或 MySQL。',
      tabInstall: '一键安装',
      tabUninstall: '卸载清理',
      copy: '复制',
      copied: '已复制',
      copiedStatus: '命令已复制到剪贴板',
      selected: '已选中',
      selectedStatus: '命令已选中，请使用快捷键复制。',
      installDesc: '打开 <a href="http://127.0.0.1:8080" target="_blank" rel="noopener noreferrer">127.0.0.1:8080</a> 即可直接进入本地演练台。按 Ctrl+C 停止服务。<a href="https://github.com/ZhangX-Byte/action-firewall/blob/main/scripts/install.sh">查看安装脚本</a>',
      dockerDesc: 'Compose 将一键拉起防火墙、演示下游与 MySQL 8.4。访问 <a href="http://127.0.0.1:8080" target="_blank" rel="noopener noreferrer">127.0.0.1:8080</a>，停止请执行 <code>docker compose down</code>。',
      uninstallDesc: '请先停止正在运行的 Demo。该脚本仅移除单二进制程序，不会删除配置文件、审计日志与 MySQL 数据。<a href="https://github.com/ZhangX-Byte/action-firewall#uninstall-the-standalone-binary">自定义路径说明</a>',
      annotation: '以上两种方式均面向本地评估体验。生产部署请使用 <code>action-firewall serve</code>，并配置独立的 MySQL 8.0+ 与私有密钥。',
      binaries: '预编译二进制与校验和',
      readDocs: '阅读完整文档',
    },
    footer: {
      issues: '问题反馈',
    },
  },
  ja: {
    docTitle: 'Action Firewall – AI エージェントの高リスク操作を制御する決定論的ポリシーファイアウォール',
    docDesc: 'AI エージェントが資金移動や本番データ変更を行う前に、権威ある事実と決定論的ポリシーで MCP / REST ツール呼び出しを検証。オープンソースの単一 Go バイナリでローカル体験できます。',
    skip: '本文へスキップ',
    nav: {
      playground: 'プレイグラウンド',
      how: '仕組み',
      blueprints: 'ブループリント',
      quickstart: 'クイックスタート',
    },
    hero: {
      release: '単一バイナリ体験版を公開中',
      title: 'AI エージェントの<br><em>実行権限を制御する。</em>',
      desc: 'エージェントが資金を動かしたり本番データを書き換える前に、Action Firewall が MCP と REST のツール呼び出しを決定論的ルールで検証します。',
      tryDemo: 'ライブデモを試す',
      watchDemo: 'デモ動画を見る',
      writtenInGo: 'Go 実装',
      openSource: 'オープンソース',
    },
    playground: {
      eyebrow: 'インタラクティブ体験',
      title: '1 回のツール呼び出し。4 つの判定結果。',
      lead: '返金リクエストの条件を変更して、どのルールが優先されるか確認できます。合成データのみで動作し、外部 API へは一切送信しません。',
      requestTitle: '返金リクエスト',
      reset: 'リセット',
      amount: '金額',
      threshold: '¥500 超は経理承認が必要',
      owner: '注文が呼び出し元本人に属する',
      frequent: '直近 10 分間に 5 回の先行リクエストあり',
      reason: '理由コード',
      matchedRules: '一致ルール',
      annotation: 'v0.2.1 サンプルポリシー（返品済み注文 ¥900）に基づく評価です。優先順位は <strong>deny</strong> &gt; <strong>quarantine</strong> &gt; <strong>approve</strong> &gt; <strong>allow</strong> です。<a href="./demo/">ライブコンソールを開く →</a>',
      summaries: {
        allow: '呼び出し元が注文の所有者であり、金額も自動承認の上限以内です。',
        deny: '呼び出し元はこの注文の所有者ではありません。ハード DENY が他のすべての一致より優先されます。',
        approve: '金額が ¥500 を超えています。経理承認を待機し、承認後に最新ファクトで再評価されます。',
        quarantine: '10 分間で 5 回の先行リクエストが検知されたため隔離されました。続行前にレビューが必要です。',
      },
    },
    how: {
      eyebrow: '仕組み',
      title: 'エージェントと業務 API の間に立つ制御レイヤー。',
      lead: '固定ワークフローは通常のアプリコードに残してください。エージェントが曖昧な入力を解釈して高リスクな書き込みを提案する箇所にこそ、独立した検証と承認を組み込みます。',
      step1Title: '信頼できる呼び出し元を紐付け',
      step1Desc: 'トランスポート層でトークンをテナントと操作者にマップします。エージェントは未検証のアクション提案と引数のみを渡します。',
      step2Title: '権威ファクトを取得しポリシー評価',
      step2Desc: 'ファイアウォールが最新の業務事実を取得して全 CEL ルールを評価します。承認が必要な場合は接続を待たせず即座に保留状態を返します。',
      step3Title: '安全な書き込み実行を保護',
      step3Desc: '承認後に最新事実を再確認し、べき等キーとバージョン前提条件（If-Match）で書き込みを保護します。タイムアウト時は手動確認へ回します。',
      security: '<strong>推奨デプロイ境界：</strong>下流への書き込み認証情報は Action Firewall のみに付与し、エージェントから業務 API への直接アクセスを制限してください。すべての判定は秘匿済み JSONL 監査ログに記録されます。',
    },
    blueprints: {
      eyebrow: 'ポリシーブループリント',
      title: '実務のワークフローから始める。',
      guide: 'ブループリント一覧',
      lead: '本番導入前に、自社のアクションスキーマ・認証マッピング・権威 Fact Provider に合わせてこれらの YAML サンプルを調整してください。',
      settlementTitle: 'クロスシステム部分決済',
      settlementDesc: '銀行振込明細に対して部分消込額を照合し、新旧各システムの利用可能残高を検証します。',
      refundTitle: 'カスタマー返金',
      refundDesc: 'エージェントが返金対応を行う前に、注文所有権・過去の返金履歴・金額上限を検証します。',
      reconcileTitle: '台帳突合・書き戻し',
      reconcileDesc: '完全一致レコードのみ台帳へ自動書き戻し、差異がある案件は隔離して人手レビューへ回します。',
      opsTitle: '本番データ訂正',
      opsDesc: '有効な作業チケットを必須とし、影響行数を制限したうえで本番書き込みを承認フローへルーティングします。',
    },
    quickstart: {
      eyebrow: 'クイックスタート',
      title: 'ローカルですぐに起動。',
      lead: 'macOS / Linux 上で内蔵 Web コンソールをそのまま試せます。スタンドアロンデモはインメモリ動作のため Docker も MySQL も不要です。',
      tabInstall: 'インストール',
      tabUninstall: 'アンインストール',
      copy: 'コピー',
      copied: 'コピー済み',
      copiedStatus: 'コマンドをコピーしました',
      selected: '選択済み',
      selectedStatus: 'コマンドを選択しました。ショートカットでコピーしてください。',
      installDesc: '<a href="http://127.0.0.1:8080" target="_blank" rel="noopener noreferrer">127.0.0.1:8080</a> を開いてそのまま体験できます。停止は Ctrl+C。<a href="https://github.com/ZhangX-Byte/action-firewall/blob/main/scripts/install.sh">インストーラーを確認</a>',
      dockerDesc: 'Compose でファイアウォール・デモ下流サービス・MySQL 8.4 をまとめて起動します。<a href="http://127.0.0.1:8080" target="_blank" rel="noopener noreferrer">127.0.0.1:8080</a> にアクセスし、停止は <code>docker compose down</code>。',
      uninstallDesc: '先にデモを停止してください。単一バイナリのみを削除し、設定・監査ログ・MySQL データは保持されます。<a href="https://github.com/ZhangX-Byte/action-firewall#uninstall-the-standalone-binary">カスタムパス手順</a>',
      annotation: '上記はいずれもローカル検証用です。本番運用では MySQL と独自シークレットを設定し、<code>action-firewall serve</code> を使用してください。',
      binaries: 'バイナリ & チェックサム',
      readDocs: 'ドキュメントを読む',
    },
    footer: {
      issues: 'Issues',
    },
  },
  ko: {
    docTitle: 'Action Firewall – AI 에이전트 고위험 작업을 통제하는 결정론적 정책 방화벽',
    docDesc: 'AI 에이전트가 자금을 이동하거나 운영 데이터를 변경하기 전에, 권위 사실과 결정론적 정책으로 MCP / REST 도구 호출을 검증합니다. 오픈소스 단일 Go 바이너리로 로컬에서 바로 체험하세요.',
    skip: '본문으로 건너뛰기',
    nav: {
      playground: '플레이그라운드',
      how: '작동 원리',
      blueprints: '블루프린트',
      quickstart: '빠른 시작',
    },
    hero: {
      release: '단일 바이너리 체험판 공개',
      title: 'AI 에이전트의<br><em>쓰기 권한을 통제하세요.</em>',
      desc: '에이전트가 자금을 이체하거나 운영 데이터를 수정하기 전에, Action Firewall이 모든 MCP 및 REST 도구 호출을 결정론적 규칙으로 검증합니다.',
      tryDemo: '라이브 데모 체험',
      watchDemo: '데모 영상 보기',
      writtenInGo: 'Go로 구현',
      openSource: '오픈소스',
    },
    playground: {
      eyebrow: '인터랙티브 플레이그라운드',
      title: '한 번의 도구 호출. 네 가지 판정.',
      lead: '환불 요청 조건을 바꿔 어떤 규칙이 최종 승리하는지 확인해 보세요. 합성 데이터만 사용하며 실제 비즈니스 API로 요청을 보내지 않습니다.',
      requestTitle: '환불 요청',
      reset: '초기화',
      amount: '금액',
      threshold: '¥500 초과 시 재무 승인 필요',
      owner: '주문이 현재 호출자 소유임',
      frequent: '최근 10분 내 선행 요청 5회 존재',
      reason: '사유 코드',
      matchedRules: '일치 규칙',
      annotation: '반품 완료된 ¥900 주문에 대한 v0.2.1 샘플 정책 기준입니다. 우선순위는 <strong>deny</strong> &gt; <strong>quarantine</strong> &gt; <strong>approve</strong> &gt; <strong>allow</strong> 순입니다. <a href="./demo/">라이브 콘솔 열기 →</a>',
      summaries: {
        allow: '호출자가 주문 소유자이며 요청 금액이 자동 승인 한도 이내입니다.',
        deny: '호출자가 이 주문의 소유자가 아닙니다. 하드 DENY가 다른 모든 일치 규칙을 덮어씁니다.',
        approve: '금액이 ¥500를 초과했습니다. 재무 승인을 대기하며, 승인 후 최신 사실로 재평가됩니다.',
        quarantine: '10분 내 5회 연속 요청으로 격리되었습니다. 계속 진행하려면 담당자 검토가 필요합니다.',
      },
    },
    how: {
      eyebrow: '작동 원리',
      title: '에이전트와 비즈니스 API 사이의 정책 관문.',
      lead: '고정된 워크플로는 애플리케이션 코드에 그대로 두세요. 에이전트가 비정형 입력을 해석해 독립 검증이 필요한 쓰기 작업을 제안할 때 방화벽을 적용합니다.',
      step1Title: '신뢰할 수 있는 호출자 바인딩',
      step1Desc: '전송 계층이 인증 토큰을 테넌트와 실행 주체로 매핑합니다. 에이전트는 검증되지 않은 액션 제안과 인자만 전달합니다.',
      step2Title: '권위 사실 조회 및 정책 평가',
      step2Desc: '방화벽이 최신 비즈니스 사실을 조회하고 모든 CEL 규칙을 평가합니다. 승인이 필요하면 연결을 점유하지 않고 즉시 보류 상태를 반환합니다.',
      step3Title: '안전하게 쓰기 실행 보호',
      step3Desc: '승인 후 최신 사실로 다시 검증하며, 멱등키와 버전 전제조건(If-Match)으로 쓰기를 보호합니다. 타임아웃은 수동 검토로 전환됩니다.',
      security: '<strong>배포 경계 권장:</strong> 다운스트림 쓰기 자격 증명은 Action Firewall에만 부여하고 에이전트의 직접 API 접근을 차단하세요. 모든 판정은 마스킹된 JSONL 감사 로그에 기록됩니다.',
    },
    blueprints: {
      eyebrow: '정책 블루프린트',
      title: '실제 업무 워크플로에서 시작하세요.',
      guide: '블루프린트 가이드',
      lead: '운영 배포 전에 자사 액션 스키마, 신뢰 신원 매핑 및 권위 Fact Provider에 맞게 아래 YAML 예제를 조정하세요.',
      settlementTitle: '크로스 시스템 부분 정산',
      settlementDesc: '은행 입금 영수증에 맞춰 부분 정산 금액을 대조하고 각 시스템의 가용 잔액을 검증합니다.',
      refundTitle: '고객 환불',
      refundDesc: '에이전트가 고객 분쟁을 처리하기 전에 주문 소유권과 이전 환불 이력을 검증합니다.',
      reconcileTitle: '원장 대사 반영',
      reconcileDesc: '정확히 일치하는 항목만 원장에 자동 반영하고, 불일치 건은 격리해 담당자 검토로 보냅니다.',
      opsTitle: '운영 데이터 보정',
      opsDesc: '유효한 작업 티켓을 필수로 요구하고 영향 행 수를 제한하며, 운영 DB 쓰기를 승인으로 라우팅합니다.',
    },
    quickstart: {
      eyebrow: '빠른 시작',
      title: '로컬에서 바로 실행하세요.',
      lead: 'macOS 또는 Linux에서 내장 웹 콘솔을 즉시 체험할 수 있습니다. 단독 데모는 인메모리 저장소를 사용해 Docker나 MySQL 없이 실행됩니다.',
      tabInstall: '설치',
      tabUninstall: '제거',
      copy: '복사',
      copied: '복사됨',
      copiedStatus: '명령어가 복사되었습니다',
      selected: '선택됨',
      selectedStatus: '명령어가 선택되었습니다. 기기의 복사 단축키를 사용하세요.',
      installDesc: '<a href="http://127.0.0.1:8080" target="_blank" rel="noopener noreferrer">127.0.0.1:8080</a>을 열어 바로 체험할 수 있습니다. 중지는 Ctrl+C. <a href="https://github.com/ZhangX-Byte/action-firewall/blob/main/scripts/install.sh">설치 스크립트 보기</a>',
      dockerDesc: 'Compose가 방화벽, 데모 백엔드 및 MySQL 8.4를 함께 실행합니다. <a href="http://127.0.0.1:8080" target="_blank" rel="noopener noreferrer">127.0.0.1:8080</a>에 접속하고, 중지는 <code>docker compose down</code>.',
      uninstallDesc: '먼저 데모를 중지하세요. 단독 바이너리만 제거하며 설정, 감사 로그 및 MySQL 데이터는 유지됩니다. <a href="https://github.com/ZhangX-Byte/action-firewall#uninstall-the-standalone-binary">사용자 지정 경로</a>',
      annotation: '두 방식 모두 로컬 평가용입니다. 운영 환경에서는 MySQL과 별도 자격 증명을 설정해 <code>action-firewall serve</code>를 사용하세요.',
      binaries: '바이너리 및 체크섬',
      readDocs: '문서 읽기',
    },
    footer: {
      issues: '이슈 제보',
    },
  },
};

function parseLang(raw) {
  if (!raw) return null;
  const v = raw.trim().toLowerCase();
  if (v === 'zh' || v.startsWith('zh-')) return 'zh';
  if (v === 'ja' || v.startsWith('ja-')) return 'ja';
  if (v === 'ko' || v.startsWith('ko-')) return 'ko';
  if (v === 'en' || v.startsWith('en-')) return 'en';
  return null;
}

function detectInitialLang() {
  try {
    const searchLang = parseLang(new URLSearchParams(window.location.search).get('lang'));
    if (searchLang) {
      window.localStorage.setItem(LANG_KEY, searchLang);
      return searchLang;
    }
    const hash = window.location.hash || '';
    const q = hash.indexOf('?');
    if (q !== -1) {
      const hashLang = parseLang(new URLSearchParams(hash.slice(q + 1)).get('lang'));
      if (hashLang) {
        window.localStorage.setItem(LANG_KEY, hashLang);
        return hashLang;
      }
    }
  } catch { /* ignore URL/storage restrictions */ }
  try {
    const stored = parseLang(window.localStorage.getItem(LANG_KEY));
    if (stored) return stored;
  } catch { /* ignore storage restrictions */ }
  try {
    const candidates = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language];
    for (const item of candidates) {
      const navLang = parseLang(item);
      if (navLang) return navLang;
    }
  } catch { /* ignore */ }
  return 'en';
}

function lookup(dict, path) {
  return path.split('.').reduce((acc, part) => (acc && acc[part] !== undefined ? acc[part] : undefined), dict);
}

let currentLang = detectInitialLang();

const menu = $('#menu');
const toggle = $('#menu-toggle');

function setMenu(open) {
  menu.classList.toggle('open', open);
  toggle.setAttribute('aria-expanded', String(open));
}
toggle.addEventListener('click', () => setMenu(!menu.classList.contains('open')));
document.addEventListener('click', event => {
  if (!toggle.contains(event.target)) setMenu(false);
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && menu.classList.contains('open')) {
    setMenu(false);
    toggle.focus();
  }
});

const sections = [...document.querySelectorAll('main section')];
const links = [...menu.querySelectorAll('a')];
function highlightSection() {
  const current = sections.filter(section => section.getBoundingClientRect().top <= 140).pop();
  const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
  for (const link of links) {
    if (link.hash === '#' + (atEnd ? 'quickstart' : current?.id)) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
  }
}
document.addEventListener('scroll', highlightSection, {passive: true});
highlightSection();

// v0.2.1 eval snapshots. With the other facts fixed and the amount in [1, 900],
// only the finance threshold, ownership and frequency can change the result.
const results = [
  ["allow", "SELF_SERVICE_REFUND", ["refund-small-amount"]],
  ["approve", "AMOUNT_REQUIRES_APPROVAL", ["refund-amount-approval"]],
  ["deny", "OWNER_MISMATCH", ["refund-owner-check", "refund-small-amount"]],
  ["deny", "OWNER_MISMATCH", ["refund-owner-check", "refund-amount-approval"]],
  ["quarantine", "FREQUENCY_LIMIT", ["refund-frequency-limit"]],
  ["quarantine", "FREQUENCY_LIMIT", ["refund-frequency-limit", "refund-amount-approval"]],
  ["deny", "OWNER_MISMATCH", ["refund-owner-check", "refund-frequency-limit"]],
  ["deny", "OWNER_MISMATCH", ["refund-owner-check", "refund-frequency-limit", "refund-amount-approval"]],
];
const amount = $('#amount');
const owner = $('#owner');
const frequent = $('#frequent');

function evaluate(force) {
  const mask = (amount.valueAsNumber > 500 ? 1 : 0) + (owner.checked ? 0 : 2) + (frequent.checked ? 4 : 0);
  const [decision, reason, rules] = results[mask];
  amount.style.setProperty('--progress', (amount.valueAsNumber - 1) / 899 * 100 + '%');
  $('#value').value = '¥' + amount.value;
  amount.setAttribute('aria-valuetext', amount.value + ' CNY');
  if (!force && $('.result').dataset.mask === String(mask)) return;
  $('.result').dataset.mask = mask;
  $('.result').dataset.decision = decision;
  $('#verdict-icon').setAttribute('href', '#' + decision);
  $('#verdict').textContent = decision[0].toUpperCase() + decision.slice(1);
  $('#explain').textContent = i18n[currentLang].playground.summaries[decision];
  $('#reason').textContent = reason;
  $('#rules').textContent = rules.join('\n');
}

function example(decision) {
  amount.value = decision === 'approve' ? 600 : 499;
  owner.checked = decision !== 'deny';
  frequent.checked = decision === 'quarantine';
  evaluate(true);
}

for (const el of [amount, owner, frequent]) el.addEventListener('input', () => evaluate(false));
for (const link of document.querySelectorAll('.signal')) {
  link.addEventListener('click', () => example(link.dataset.decision));
}
$('#reset').addEventListener('click', () => example('allow'));

const modes = document.querySelectorAll('[data-command]');
const copy = $('#copy');
let feedbackTimer;
function clearFeedback() {
  clearTimeout(feedbackTimer);
  $('#copy-status').textContent = '';
  $('#copy span').textContent = i18n[currentLang].quickstart.copy;
  $('#copy use').setAttribute('href', '#copy-icon');
}
function selectCommand(selected) {
  clearFeedback();
  for (const mode of modes) {
    mode.setAttribute('aria-pressed', String(mode === selected));
    document.getElementById(mode.dataset.command).hidden = mode !== selected;
  }
}
for (const mode of modes) mode.addEventListener('click', () => selectCommand(mode));
selectCommand(modes[0]);
copy.addEventListener('click', async () => {
  const code = $('.command:not([hidden]) pre code');
  const q = i18n[currentLang].quickstart;
  clearFeedback();
  try {
    await navigator.clipboard.writeText(code.textContent);
    if (code.closest('.command').hidden) return;
    $('#copy use').setAttribute('href', '#allow');
    $('#copy span').textContent = q.copied;
    $('#copy-status').textContent = q.copiedStatus;
  } catch {
    const range = document.createRange();
    range.selectNodeContents(code);
    window.getSelection().removeAllRanges();
    window.getSelection().addRange(range);
    $('#copy span').textContent = q.selected;
    $('#copy-status').textContent = q.selectedStatus;
  }
  feedbackTimer = setTimeout(clearFeedback, 2300);
});

const langSelect = $('#lang-select');

function applyLang(lang) {
  currentLang = i18n[lang] ? lang : 'en';
  const dict = i18n[currentLang];
  document.documentElement.lang = HTML_LANG[currentLang] || 'en';
  document.title = dict.docTitle;
  const desc = $('meta[name="description"]');
  if (desc) desc.setAttribute('content', dict.docDesc);

  for (const el of document.querySelectorAll('[data-i18n]')) {
    const val = lookup(dict, el.dataset.i18n);
    if (typeof val === 'string') el.textContent = val;
  }
  for (const el of document.querySelectorAll('[data-i18n-html]')) {
    const val = lookup(dict, el.dataset.i18nHtml);
    if (typeof val === 'string') el.innerHTML = val;
  }
  if (langSelect) langSelect.value = currentLang;
  clearFeedback();
  evaluate(true);
}

if (langSelect) {
  langSelect.addEventListener('change', () => {
    const next = parseLang(langSelect.value) || 'en';
    try {
      window.localStorage.setItem(LANG_KEY, next);
    } catch { /* ignore storage restrictions */ }
    applyLang(next);
  });
}

applyLang(currentLang);
