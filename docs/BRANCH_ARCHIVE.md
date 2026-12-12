# 완료된 작업 브랜치 보관 기록

## 정리 상태 (2026-12-12)

완료된 `codex/*` 작업 브랜치 25개의 마지막 커밋과 전체 이력을 로컬 보관 태그 및 Git bundle로 보존하고 검증했습니다. **GitHub의 보관 태그 생성과 브랜치 삭제는 아직 실행하지 않았습니다.** PC의 Git 로그인이 없어 원격 쓰기 인증이 필요합니다. 현재 연결된 GitHub 도구는 문서 커밋을 지원하지만 태그 생성과 브랜치 삭제 기능은 제공하지 않습니다.

점검 기준 `master`는 [`c05518e83bd0abfe655b057f76d918748f711585`](https://github.com/JJH07/ReaderWriter/commit/c05518e83bd0abfe655b057f76d918748f711585)이며 열린 PR은 없었습니다. 원격 정리 시 개발 기준 브랜치 `master`는 유지합니다. 아래 목록은 삭제 완료 목록이 아니라 보관을 마친 정리 대상 목록입니다.

원격 정리는 각 브랜치의 마지막 커밋을 `archive/2026-12-12/` 접두사의 태그로 보존하면서 해당 작업 브랜치를 삭제하는 방식입니다. 태그 생성과 브랜치 삭제를 하나의 원자적 갱신으로 처리하고, 대상 브랜치가 아래 커밋에서 바뀌거나 보관 태그가 이미 있으면 중단하도록 준비했습니다. 기존 커밋을 다시 쓰거나 `master`에 과거 브랜치를 병합하지 않습니다.

일부 작업은 별도 검증 후 다른 커밋으로 `master`에 반영되어 브랜치 끝 커밋 자체는 `master`의 조상이 아닙니다. 보관 태그는 그 이력까지 유지합니다. 특히 `*-baseline`은 수정 전 실패 재현용이고, 초기 정비 브랜치에는 이후 철회한 변경도 있으므로 보관 내용을 현재 제품 사양으로 해석하지 않습니다. 현재 동작과 검증 기준은 `master`의 [수정 내역](REVIEW_FIXES.md)과 [검증 문서](TESTING.md)를 따릅니다.

제품 파일 `ssu_ofm.c`, `ssu_vim.c`, `Makefile`과 테스트·CI 설정은 이번 정리에서 변경하지 않았습니다. 빌드·실행에 필요한 저장소 파일은 기존 세 개 그대로입니다.

## 로컬 보관 목록

로컬 태그 이름은 각 브랜치 이름 앞에 `archive/2026-12-12/`를 붙인 값입니다. 아래 커밋 링크로 원래 이력을 확인할 수 있습니다.

| 작업 브랜치 | 로컬 보관 태그 | 마지막 커밋 |
| --- | --- | --- |
| `codex/daemon-ready-fd` | `archive/2026-12-12/codex/daemon-ready-fd` | [`2a62b61a32d76d7d9f92910fbc478778dbbb3df5`](https://github.com/JJH07/ReaderWriter/commit/2a62b61a32d76d7d9f92910fbc478778dbbb3df5) |
| `codex/daemon-ready-fd-baseline` | `archive/2026-12-12/codex/daemon-ready-fd-baseline` | [`5898ff9ce66890b03c09cf4b13a0c4564e61add2`](https://github.com/JJH07/ReaderWriter/commit/5898ff9ce66890b03c09cf4b13a0c4564e61add2) |
| `codex/diff-error-coverage` | `archive/2026-12-12/codex/diff-error-coverage` | [`6ff4b7017d2b60380fdc0a028d6e591c5ca7d8f0`](https://github.com/JJH07/ReaderWriter/commit/6ff4b7017d2b60380fdc0a028d6e591c5ca7d8f0) |
| `codex/duplicate-daemon-coverage` | `archive/2026-12-12/codex/duplicate-daemon-coverage` | [`1967c596c22c6b32f16265456087d9f5e7d53420`](https://github.com/JJH07/ReaderWriter/commit/1967c596c22c6b32f16265456087d9f5e7d53420) |
| `codex/failed-editor-coverage` | `archive/2026-12-12/codex/failed-editor-coverage` | [`416afe8ef2a830bf4dac70b6168125c68f67970a`](https://github.com/JJH07/ReaderWriter/commit/416afe8ef2a830bf4dac70b6168125c68f67970a) |
| `codex/fifo-open-type` | `archive/2026-12-12/codex/fifo-open-type` | [`455d4a6f190595ec4a96c204d849cad178288010`](https://github.com/JJH07/ReaderWriter/commit/455d4a6f190595ec4a96c204d849cad178288010) |
| `codex/fifo-open-type-baseline` | `archive/2026-12-12/codex/fifo-open-type-baseline` | [`9305bf1696a3dd43137fdfa2cec0a151f8d2e7c9`](https://github.com/JJH07/ReaderWriter/commit/9305bf1696a3dd43137fdfa2cec0a151f8d2e7c9) |
| `codex/fix-full-queue-rejection` | `archive/2026-12-12/codex/fix-full-queue-rejection` | [`409f83375ed461538e8a490d4545616a177ec2b5`](https://github.com/JJH07/ReaderWriter/commit/409f83375ed461538e8a490d4545616a177ec2b5) |
| `codex/fix-stale-request-notice` | `archive/2026-12-12/codex/fix-stale-request-notice` | [`500c667ba7cbf41d3367a3b43223ca8ef9421b32`](https://github.com/JJH07/ReaderWriter/commit/500c667ba7cbf41d3367a3b43223ca8ef9421b32) |
| `codex/ignored-sigchld` | `archive/2026-12-12/codex/ignored-sigchld` | [`9157cae5c04f7ea7df5b27bea272d65107b1bb64`](https://github.com/JJH07/ReaderWriter/commit/9157cae5c04f7ea7df5b27bea272d65107b1bb64) |
| `codex/ignored-sigchld-baseline` | `archive/2026-12-12/codex/ignored-sigchld-baseline` | [`ec283797e95c6781d1f2b65267771d4cc78bfdf1`](https://github.com/JJH07/ReaderWriter/commit/ec283797e95c6781d1f2b65267771d4cc78bfdf1) |
| `codex/long-log-backup` | `archive/2026-12-12/codex/long-log-backup` | [`fceeafeabbfd66b071e5b81488241a6765ea9357`](https://github.com/JJH07/ReaderWriter/commit/fceeafeabbfd66b071e5b81488241a6765ea9357) |
| `codex/long-log-backup-baseline` | `archive/2026-12-12/codex/long-log-backup-baseline` | [`61a90830509b677104000eb224436de329915ee2`](https://github.com/JJH07/ReaderWriter/commit/61a90830509b677104000eb224436de329915ee2) |
| `codex/orphan-editor-coverage` | `archive/2026-12-12/codex/orphan-editor-coverage` | [`e5ba6fb3d747f77faf0f7c647de995933285deda`](https://github.com/JJH07/ReaderWriter/commit/e5ba6fb3d747f77faf0f7c647de995933285deda) |
| `codex/output-order-regression-baseline` | `archive/2026-12-12/codex/output-order-regression-baseline` | [`8a08972c73b18333bceead4f80720a55c45c590d`](https://github.com/JJH07/ReaderWriter/commit/8a08972c73b18333bceead4f80720a55c45c590d) |
| `codex/readerwriter-reliability` | `archive/2026-12-12/codex/readerwriter-reliability` | [`e2d47ea92fb6f4a6c15d5d9f3bcdde1ff6cad566`](https://github.com/JJH07/ReaderWriter/commit/e2d47ea92fb6f4a6c15d5d9f3bcdde1ff6cad566) |
| `codex/restore-original-contract` | `archive/2026-12-12/codex/restore-original-contract` | [`f8b29649908a44b6de3f131834bc3a340e2e37cc`](https://github.com/JJH07/ReaderWriter/commit/f8b29649908a44b6de3f131834bc3a340e2e37cc) |
| `codex/restore-original-output-order` | `archive/2026-12-12/codex/restore-original-output-order` | [`aecff7bf5fa82b2421f52ed6af19dc0ff4256075`](https://github.com/JJH07/ReaderWriter/commit/aecff7bf5fa82b2421f52ed6af19dc0ff4256075) |
| `codex/snapshot-failure-coverage` | `archive/2026-12-12/codex/snapshot-failure-coverage` | [`590a9bba45439af4332adc0c3be2cf88a6d7f886`](https://github.com/JJH07/ReaderWriter/commit/590a9bba45439af4332adc0c3be2cf88a6d7f886) |
| `codex/stale-daemon-pid` | `archive/2026-12-12/codex/stale-daemon-pid` | [`98d28a2f93f1c6030f66f489203208314b0e246b`](https://github.com/JJH07/ReaderWriter/commit/98d28a2f93f1c6030f66f489203208314b0e246b) |
| `codex/stale-daemon-pid-baseline` | `archive/2026-12-12/codex/stale-daemon-pid-baseline` | [`d3244fb32dc64afda9bb8b425f8e1f23f75028eb`](https://github.com/JJH07/ReaderWriter/commit/d3244fb32dc64afda9bb8b425f8e1f23f75028eb) |
| `codex/startup-log-failure` | `archive/2026-12-12/codex/startup-log-failure` | [`18e30ecd64972e359f6def7ea44c42f5c5c116c7`](https://github.com/JJH07/ReaderWriter/commit/18e30ecd64972e359f6def7ea44c42f5c5c116c7) |
| `codex/startup-log-failure-baseline` | `archive/2026-12-12/codex/startup-log-failure-baseline` | [`727dc97b33bcb94b3d5b721ab820e4c68415cd07`](https://github.com/JJH07/ReaderWriter/commit/727dc97b33bcb94b3d5b721ab820e4c68415cd07) |
| `codex/zombie-daemon-wait` | `archive/2026-12-12/codex/zombie-daemon-wait` | [`ebc1c94546118a1e90c38207ec198f9d5cc102cc`](https://github.com/JJH07/ReaderWriter/commit/ebc1c94546118a1e90c38207ec198f9d5cc102cc) |
| `codex/zombie-daemon-wait-baseline` | `archive/2026-12-12/codex/zombie-daemon-wait-baseline` | [`b482f7a2e6cf9e2a73ecd85e47f29e0972265474`](https://github.com/JJH07/ReaderWriter/commit/b482f7a2e6cf9e2a73ecd85e47f29e0972265474) |

## 보관본에서 복원

예를 들어 보관 태그가 있는 로컬 저장소에서는 다음과 같이 브랜치를 다시 만들 수 있습니다. 다른 항목도 위 표의 이름으로 바꾸면 됩니다.

```sh
git switch -c codex/duplicate-daemon-coverage archive/2026-12-12/codex/duplicate-daemon-coverage
```

로컬 백업 파일 `readerwriter-branches-2026-12-12.bundle`에는 25개 태그의 전체 이력이 포함되어 있으며, `git bundle verify`를 통과했습니다. GitHub에 태그를 게시한 이후에는 다른 저장소에서도 아래 명령으로 해당 태그를 가져올 수 있습니다.

```sh
git fetch origin tag archive/2026-12-12/codex/duplicate-daemon-coverage
```

