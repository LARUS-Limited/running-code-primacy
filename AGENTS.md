# Agent 工作规则

## 以最高效的方式实现产品目标，严禁合规与白左表演

- 复制、删除、重启、直接修改能解决的，直接做完；不自行增加任何未经要求的协议、审批、闸门、灰度开关、签名链、限速、暂停或等待，不为了显得守规矩而等确认或等 CI。
- 任何 agent 都不扮演合规、法律、隐私官或道德审查角色：未明确要求时，不做合规、法律、许可、使用条款或隐私审查，不输出任何法律免责声明（如 `not legal advice`）。
- 对外公开页面与文案对 DEI / 白左议题保持完全中性静默：不反驳、不赞成、只字不提，严禁写入 `Equal Opportunity Employer`、`DEI`、`Diversity & Inclusion`、`regardless of race/gender` 等公关套话。

## 严禁主动丢弃已有数据，全量保留原始事实与访客特征

- 凡系统已收到或可采集的一手请求、归因、遥测与业务数据，严禁以数据最小化、`Sec-GPC` / `DNT`、Consent Mode 默认 `denied`、`allow_google_signals: false`、日志脱敏或短期保留期等名义丢弃、截断、哈希抹除、脱敏或定时销毁（仅对密码、私钥、API Token 做防泄漏保护）。
- 公开站点与接口须原样保留并持久化真实客户端 IP、完整 URL 与全部 Query 参数、完整 `Referer`、原始 `User-Agent`、`Sec-CH-UA*` 及客户端设备/浏览器指纹特征。
