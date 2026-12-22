---
title: パフォーマンス
description: 公式のFirestoreエミュレータと同じ条件で計測した起動時間・メモリ使用量・スループットの結果と、変更前後の比較方法です。
---

Fireemuと公式のFirestoreエミュレータに対し、同じGitHub ActionsのLinuxランナー上で連続して同一のSDKワークロードを実行し、計測しています。実行中はすべての操作結果の正当性もあわせて検証しています。

## 結果

**トップページに掲載中の比較結果**：2026年12月22日に`ubuntu-24.04`ランナー3台で各6組のペア計測（`standard`ティア）を行いました。既定の`strict`プロファイルで動作させたFireemu `1.0.0`（`64cf63ae3`）と、`firebase-tools` `15.37.0`（`cloud-firestore-emulator-v1.22.0.jar`）を比較しています。[計測データ](https://github.com/fireemu/fireemu/blob/main/site/src/data/benchmarks/latest.json)と[ワークフローの実行結果](https://github.com/fireemu/fireemu/actions/runs/51136367112)を参照してください。

| 指標 | 公式エミュレータ（`15.37.0`） | Fireemu（`1.0.0`、`strict`） | 比較 |
|---|---:|---:|---:|
| Firestore SDKが利用可能になるまでの起動時間 | 2,898.4 ms | 129.6 ms | 22.38倍高速 |
| 空データベース時の待機メモリ（PSS） | 388.65 MiB | 7.73 MiB | 約1/50.44 |
| 試行中のピークメモリ（cgroup） | 846.75 MiB | 53.94 MiB | 約1/14.77 |
| 20種類のFirestoreワークロードにおけるスループット | — | — | 1.18倍〜13.37倍高い |
| バイナリサイズ（`linux-x64`静的バイナリ vs Firestore JAR単体・JVM/CLI除く） | 130.37 MiB | 8.95 MiB | 約1/14.56 |

**過去の比較結果（`emulator`プロファイル）**：コミット`f3b942c`での`standard`ティア1回分の計測結果です。比較対象は`firebase-tools` 15.28.2に含まれるFirestoreエミュレータ（JDK 21.0.8）で、5組のペア計測から比率を算出しています。絶対値は実行環境によって変動します。

| 指標 | 公式エミュレータ | Fireemu | 比較 |
|---|---:|---:|---:|
| Firestore SDKが利用可能になるまでの起動時間 | 3,043 ms | 140 ms | 21.6倍高速 |
| 空データベース時の待機メモリ（PSS） | 390 MiB | 11 MiB | 約1/34 |
| 試行中のピークメモリ（cgroup） | 849 MiB | 79 MiB | 約1/10.7 |
| 22種類のFirestoreワークロードにおけるスループット | — | — | 1.1倍〜5.2倍高い |

95%信頼区間は、起動時間の比率が[21.4, 21.8]、ピークメモリの比率（公式エミュレータ ÷ Fireemu）が[10.2, 11.1]です。

ワークフロー定義は[benchmark.yml](https://github.com/fireemu/fireemu/blob/main/.github/workflows/benchmark.yml)、ベンチマーク本体は[`tools/bench/`](https://github.com/fireemu/fireemu/tree/main/tools/bench)にあります。

## テストスイートへの見積もり方

ここでの数値は、ワークフロー全体のうちエミュレータの起動と常駐メモリにかかる部分の見積もりにだけ使ってください。検証済みの計測結果とご自身のプロセス数を当てはめて確認できます。

| 項目 | ベースライン | 候補 |
|---|---:|---:|
| SDK利用可能までの起動時間（秒） | 計測値（ms） / 1000 | 計測値（ms） / 1000 |
| ロード後の待機時PSS（エンジン1つあたりMiB） | 計測値（bytes） / 1048576 | 計測値（bytes） / 1048576 |
| ジョブ内の新規起動回数 | 実測回数 | 実測回数 |
| 観測されたプラトー時の同時エンジン数 | 実測数 | 実測数 |

- **逐次的な起動の場合**：1回あたりの起動時間（秒） × 観測した新規起動回数。
- **安定した同時実行のプラトーの場合**：エンジン1つあたりの待機時PSS（MiB） × 観測した同時エンジン数。

起動時間とメモリの寄与は、依存パッケージの導入・ビルド・SDK初期化・テストの実行とは別に報告してください。CIジョブ全体の短縮効果を確認するには、ジョブ全体の所要時間を実測してください。

## コントリビューター向け：変更の比較

Fireemu本体を変更する際は、Linux環境でベースラインと候補の2つのFireemuバイナリを直接比較できます。両バイナリに同じプロファイル・フィクスチャ・サービス・SDKを使い、ペアごとに新規プロセスで計測します。マニフェストにはバイナリの絶対パス、SHA-256ダイジェスト、バージョン、ハーネスのハッシュが記録され、実行中のバイナリ差し替え・不正な結果・後片付けの失敗があれば比較は無効になります。

```sh
python3 tools/bench/bench.py --fireemu /path/to/candidate/fireemu --baseline-fireemu /path/to/baseline/fireemu --sdk-root conformance --tier standard --profile emulator --out .bench-candidate
python3 tools/bench/report.py .bench-candidate
```

既定の公式エミュレータ比較はレポートスキーマv2、Fireemuバイナリ同士の比較はスキーマv3（`baseline-fireemu`/`candidate-fireemu`ラベルおよび`baseline_*`/`candidate_*`フィールド）を使います。性能改善を判断するには新規プロセスでのペア計測を5組以上行ってください。同一バイナリ同士の比較は良い基準になり、信頼区間に1を含む場合は改善とは言えません。

### フィクスチャの形状

`--fixture-shape tiny`はスカラー項目のみのドキュメント、`--fixture-shape wide-map`は32個のネストしたマップ項目を持つドキュメントを使います（既定フィクスチャは従来のペイロード）。いずれの形状でもクエリのオラクル項目とSDK読み戻し検証が行われるため、比較は同じ形状同士で行ってください。

### 混在サービス

`--mixed-services`は分離フェーズと重複フェーズの両方で、Auth・Storage・Firestoreを読み込みます。固定シード・並列度2で各クラス8件の検証済み操作、64 KiBのStorageアップロード/読み戻し/削除、およびAuth設定・Hub・Firestore読み取りプローブを実行し、クラス別にレイテンシとスループットを集計します。

- 混在試行ではクライアント境界でStorageと他サービスの重複が観測されることが条件です（サーバー内部の同時実行までは証明しません）。
- Storageの操作レイテンシにはアップロード・読み戻し・削除が含まれ、キュー待ち・実行時間・ロック待ちは分離されません。
- 16ハンドラー / 2 Globスロットの上限が計測のベースラインです。
- キャンセル時のパーミット回復にはランタイムのテストが必要で、RSS/PSSはロード済みのエンジン全体のものです。
- 公式エミュレータと比較する場合は、固定したStorageエミュレータを`pnpm -C conformance exec firebase setup:emulators:storage`で事前に取得してください。
- 起動準備チェックでは起動済み全サービスを確認します。Functionsランナーは混在計測の対象外です。
