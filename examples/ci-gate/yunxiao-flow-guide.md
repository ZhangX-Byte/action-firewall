# 云效 Flow / Codeup 提交检查

把检查放在由管理员维护的流水线模板中。使用按摘要固定的专用镜像，包含 Python 3、已校验的
`action-firewall`、`/opt/af/examples/ci-gate/` 和 `/opt/af/blueprints/ci-merge-gate.yaml`。
禁用工作区代码执行，不从候选分支加载脚本、策略、镜像配置或凭证。

由可信事件提供 `TARGET_ID=mr_<数字编号>`、`BASE_BRANCH`、`HEAD_SHA`（源分支当前完整提交号）。
单个网关调用身份绑定一个仓库。合并前要求平台对**当前版本**重新验证该检查，旧版成功不算通过。

* 离线：由受保护的采集步骤查询 Codeup、构建和扫描记录，将当前提交的一行 JSON 放在只读
  `PR_FACTS_JSONL`。在命令行步骤执行 `python3 -I /opt/af/examples/ci-gate/gate.py offline`。
  退出码 0 仅表示检查通过；10 待审批、11 隔离、12 拒绝、20 数据或配置错误，全部阻止继续。
* 在线：在密钥管理中配置 `AF_CALLER_TOKEN`，设置 `AF_URL` 为受信任的 HTTPS 网关源。
  执行 `python3 -I /opt/af/examples/ci-gate/gate.py online`。服务端获取事实，
  检查执行器向 Codeup 核对最新提交并生成[检查回执](README.md)。待审批、响应丢失、
  旧提交、非终态或回执不匹配均不会放行。先核对原请求，不能把自动重试当成核对。

将该步骤设为必过，禁止忽略失败。不要把审批令牌或完整请求作为日志或构建产物上传。
本例没有调用合并接口，也不提供 Codeup 凭据或事实采集服务。
