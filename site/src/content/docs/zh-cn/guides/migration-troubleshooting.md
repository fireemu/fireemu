---
title: 从 Firebase Local Emulator Suite 迁移时排查问题
description: 根据切换到 Fireemu 后首个失败的请求，查找生产环境的限制和处理方法。
---

| 现象 | 原因 | 本地处理方法 |
| --- | --- | --- |
| Firestore 返回 `FAILED_PRECONDITION` | 查询需要复合索引。 | 运行 `fireemu exec --write-missing-indexes -- npm test`，检查生成的索引后再用 strict 测试。 |
| Firestore 返回 `PERMISSION_DENIED`，或 Storage 提示存储桶未设置（400） | 缺少规则时会拒绝客户端请求。 | 在 `firebase.json` 中配置 `firestore.rules` 和 `storage.rules`。仅在需要管理权限的初始化操作中使用 Admin SDK。 |
| Pub/Sub REST 使用 `Bearer owner` 时返回 401 | strict 默认不信任这一凭据。 | 为 Terraform 等本地客户端设置 `pubsub.authentication.localBearerToken = "owner"`。 |
| Functions 测试偶尔失败 | 不同函数的后台触发器可以并发执行。 | 用 `functions.eventConcurrency = "serial"` 排查执行顺序问题，用 `"scaled"` 重现多实例争用。 |
| Auth 拒绝未签名的自定义令牌或测试用 IdP 断言 | `productionExact` 要求验证签名。 | 按需为前者设置 `auth.allowUnsignedCustomTokens = true`，为后者设置 `auth.idpAssertions = "fixture"`。fixture 模式不能与 `auth.idpSigners` 同时使用。请移除该配置，或保留签名验证并提供与签名者匹配的 JWK。 |
| RTDB 的 `PATCH` 带上 `X-Firebase-ETag` 时返回 400 | 生产环境不允许在部分更新中使用此请求头。 | 通过 GET 读取 ETag，然后用带 `If-Match` 的 `PUT` 替换整个节点。 |

先检查项目，再用两种[配置模式](../profiles/)运行相同测试。strict 失败时查看诊断报告。除非另有说明，上表使用 `fireemu.toml` 语法。

```sh
fireemu doctor
fireemu exec --profile strict --dump-on-failure ./fireemu-diag.json -- npm test
fireemu exec --profile emulator -- npm test
```
