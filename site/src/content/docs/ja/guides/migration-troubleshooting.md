---
title: Firebase Local Emulator Suiteからの移行時のトラブルシューティング
description: Fireemuへの移行後に最初に失敗したリクエストから、本番での制約と対処法を調べます。
---

| 症状 | 原因 | ローカルでの対処 |
| --- | --- | --- |
| Firestoreの`FAILED_PRECONDITION` | クエリに複合インデックスが必要です。 | `fireemu exec --write-missing-indexes -- npm test`を実行し、生成された定義を確認してstrictで再実行します。 |
| Firestoreの`PERMISSION_DENIED`、またはStorageのバケット未設定エラー（400） | ルールがないとクライアントのアクセスは拒否されます。 | `firebase.json`に`firestore.rules`と`storage.rules`を指定します。管理権限が必要な初期データの投入にはAdmin SDKを使います。 |
| Pub/Sub RESTで`Bearer owner`が401 | strictの初期設定ではローカル用の認証情報を受け付けません。 | Terraformなどには`pubsub.authentication.localBearerToken = "owner"`を設定します。 |
| Functionsのテストが時々失敗する | 異なる関数のバックグラウンド処理も並行して動きます。 | `functions.eventConcurrency = "serial"`で実行順の影響を調べ、`"scaled"`で複数インスタンスの競合を再現します。 |
| Authが未署名のカスタムトークンやテスト用IdPアサーションを拒否する | `productionExact`は署名を検証します。 | 前者には`auth.allowUnsignedCustomTokens = true`、後者には`auth.idpAssertions = "fixture"`を必要な場合だけ設定します。fixtureモードと`auth.idpSigners`は併用できません。`auth.idpSigners`を削除するか、署名検証を有効にしたまま署名者に対応するJWKを指定してください。 |
| RTDBで`PATCH`に`X-Firebase-ETag`を付けると400 | 本番は部分更新でこのヘッダーを受け付けません。 | GETでETagを取得し、`If-Match`付きの`PUT`でノード全体を置き換えます。 |

まずプロジェクトを診断し、同じテストを両方の[プロファイル](../profiles/)で実行します。strictで失敗した場合は診断レポートを確認します。上表の設定例は特記がない限り`fireemu.toml`用です。

```sh
fireemu doctor
fireemu exec --profile strict --dump-on-failure ./fireemu-diag.json -- npm test
fireemu exec --profile emulator -- npm test
```
