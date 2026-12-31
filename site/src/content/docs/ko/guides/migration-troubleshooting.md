---
title: Firebase Local Emulator Suite에서 이전할 때 문제 해결
description: Fireemu로 전환한 뒤 처음 실패한 요청을 기준으로 프로덕션 제약과 해결 방법을 찾습니다.
---

| 증상 | 원인 | 로컬에서 할 일 |
| --- | --- | --- |
| Firestore에서 `FAILED_PRECONDITION` 발생 | 쿼리에 복합 색인이 필요합니다. | `fireemu exec --write-missing-indexes -- npm test`을 실행하고 생성된 색인을 검토한 다음 strict로 다시 실행합니다. |
| Firestore에서 `PERMISSION_DENIED` 발생 또는 Storage 버킷 미설정 오류(400) | 규칙이 없으면 클라이언트 요청이 거부됩니다. | `firebase.json`에 `firestore.rules`와 `storage.rules`를 지정합니다. 관리자 권한이 필요한 초기 설정에만 Admin SDK를 사용합니다. |
| Pub/Sub REST에서 `Bearer owner` 사용 시 401 | strict는 기본적으로 이 로컬 인증 정보를 신뢰하지 않습니다. | Terraform 등 로컬 클라이언트에는 `pubsub.authentication.localBearerToken = "owner"`을 설정합니다. |
| Functions 테스트가 간헐적으로 실패함 | 서로 다른 함수의 백그라운드 트리거도 동시에 실행됩니다. | `functions.eventConcurrency = "serial"`로 실행 순서의 영향을 확인하고 `"scaled"`로 여러 인스턴스의 경합을 재현합니다. |
| Auth가 서명되지 않은 커스텀 토큰이나 테스트용 IdP 어설션을 거부함 | `productionExact`은 서명을 확인합니다. | 필요에 따라 전자에는 `auth.allowUnsignedCustomTokens = true`을, 후자에는 `auth.idpAssertions = "fixture"`를 설정합니다. fixture 모드와 `auth.idpSigners`는 함께 사용할 수 없습니다. 이 설정을 삭제하거나 서명 검증을 유지하고 서명자와 일치하는 JWK를 제공하세요. |
| RTDB에서 `PATCH`에 `X-Firebase-ETag`을 추가하면 400 발생 | 프로덕션은 부분 업데이트에 이 헤더를 허용하지 않습니다. | GET으로 ETag를 읽고 `If-Match`가 포함된 `PUT`으로 노드 전체를 교체합니다. |

프로젝트를 진단한 뒤 두 [프로필](../profiles/)에서 같은 테스트를 실행합니다. strict에서 실패하면 진단 보고서를 확인합니다. 별도 표시가 없으면 위 설정은 `fireemu.toml` 문법을 따릅니다.

```sh
fireemu doctor
fireemu exec --profile strict --dump-on-failure ./fireemu-diag.json -- npm test
fireemu exec --profile emulator -- npm test
```
