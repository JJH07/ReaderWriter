# 완료된 작업 브랜치 보관 기록

2026-12-12에 완료된 `codex/*` 브랜치 25개의 마지막 커밋을 [GitHub 태그](https://github.com/JJH07/ReaderWriter/tags)로 보관하고 해당 브랜치를 삭제했습니다. 정리 직후 원격 브랜치는 `master` 하나였으며, 보관 태그 25개가 모두 기존 브랜치와 같은 커밋을 가리키는지 확인했습니다.

아래 번호는 [수정 내역](REVIEW_FIXES.md)의 후속 검토 번호입니다. 각 링크는 해당 브랜치의 보관 시점 커밋을 엽니다.

| 작업 | 수정·검증 브랜치 | 수정 전 재현 브랜치 |
| --- | --- | --- |
| 초기 정비 | [`codex/readerwriter-reliability`](https://github.com/JJH07/ReaderWriter/commit/e2d47ea92fb6f4a6c15d5d9f3bcdde1ff6cad566) | — |
| 원본 명세 복원 | [`codex/restore-original-contract`](https://github.com/JJH07/ReaderWriter/commit/f8b29649908a44b6de3f131834bc3a340e2e37cc) | — |
| 1. 종료된 요청자의 통지 정리 | [`codex/fix-stale-request-notice`](https://github.com/JJH07/ReaderWriter/commit/500c667ba7cbf41d3367a3b43223ca8ef9421b32) | — |
| 2. 큐가 가득 찬 경우의 파일명 검사 | [`codex/fix-full-queue-rejection`](https://github.com/JJH07/ReaderWriter/commit/409f83375ed461538e8a490d4545616a177ec2b5) | — |
| 3. 리다이렉션 출력 순서 | [`codex/restore-original-output-order`](https://github.com/JJH07/ReaderWriter/commit/aecff7bf5fa82b2421f52ed6af19dc0ff4256075) | [`codex/output-order-regression-baseline`](https://github.com/JJH07/ReaderWriter/commit/8a08972c73b18333bceead4f80720a55c45c590d) |
| 4. 표준 스트림이 닫힌 상태의 데몬 시작 | [`codex/daemon-ready-fd`](https://github.com/JJH07/ReaderWriter/commit/2a62b61a32d76d7d9f92910fbc478778dbbb3df5) | [`codex/daemon-ready-fd-baseline`](https://github.com/JJH07/ReaderWriter/commit/5898ff9ce66890b03c09cf4b13a0c4564e61add2) |
| 5. 긴 경로의 로그 복사본 | [`codex/long-log-backup`](https://github.com/JJH07/ReaderWriter/commit/fceeafeabbfd66b071e5b81488241a6765ea9357) | [`codex/long-log-backup-baseline`](https://github.com/JJH07/ReaderWriter/commit/61a90830509b677104000eb224436de329915ee2) |
| 6. 종료된 데몬 PID 제외 | [`codex/stale-daemon-pid`](https://github.com/JJH07/ReaderWriter/commit/98d28a2f93f1c6030f66f489203208314b0e246b) | [`codex/stale-daemon-pid-baseline`](https://github.com/JJH07/ReaderWriter/commit/d3244fb32dc64afda9bb8b425f8e1f23f75028eb) |
| 7. 초기 로그 쓰기 실패 | [`codex/startup-log-failure`](https://github.com/JJH07/ReaderWriter/commit/18e30ecd64972e359f6def7ea44c42f5c5c116c7) | [`codex/startup-log-failure-baseline`](https://github.com/JJH07/ReaderWriter/commit/727dc97b33bcb94b3d5b721ab820e4c68415cd07) |
| 8. 좀비 데몬 감지 | [`codex/zombie-daemon-wait`](https://github.com/JJH07/ReaderWriter/commit/ebc1c94546118a1e90c38207ec198f9d5cc102cc) | [`codex/zombie-daemon-wait-baseline`](https://github.com/JJH07/ReaderWriter/commit/b482f7a2e6cf9e2a73ecd85e47f29e0972265474) |
| 9. 상속된 `SIGCHLD` 설정 처리 | [`codex/ignored-sigchld`](https://github.com/JJH07/ReaderWriter/commit/9157cae5c04f7ea7df5b27bea272d65107b1bb64) | [`codex/ignored-sigchld-baseline`](https://github.com/JJH07/ReaderWriter/commit/ec283797e95c6781d1f2b65267771d4cc78bfdf1) |
| 10. 열린 FIFO의 유형 검사 | [`codex/fifo-open-type`](https://github.com/JJH07/ReaderWriter/commit/455d4a6f190595ec4a96c204d849cad178288010) | [`codex/fifo-open-type-baseline`](https://github.com/JJH07/ReaderWriter/commit/9305bf1696a3dd43137fdfa2cec0a151f8d2e7c9) |
| 11. 편집 래퍼 종료 검증 | [`codex/orphan-editor-coverage`](https://github.com/JJH07/ReaderWriter/commit/e5ba6fb3d747f77faf0f7c647de995933285deda) | — |
| 12. 편집기 실패 검증 | [`codex/failed-editor-coverage`](https://github.com/JJH07/ReaderWriter/commit/416afe8ef2a830bf4dac70b6168125c68f67970a) | — |
| 13. 편집 전 복사 실패 검증 | [`codex/snapshot-failure-coverage`](https://github.com/JJH07/ReaderWriter/commit/590a9bba45439af4332adc0c3be2cf88a6d7f886) | — |
| 14. diff 오류 검증 | [`codex/diff-error-coverage`](https://github.com/JJH07/ReaderWriter/commit/6ff4b7017d2b60380fdc0a028d6e591c5ca7d8f0) | — |
| 15. 중복 데몬 시작 검증 | [`codex/duplicate-daemon-coverage`](https://github.com/JJH07/ReaderWriter/commit/1967c596c22c6b32f16265456087d9f5e7d53420) | — |

일부 수정은 검증 후 별도 커밋으로 `master`에 반영했습니다. `-baseline` 브랜치는 수정 전 오류를 재현할 때 사용했고, 초기 정비에는 이후 철회한 변경도 포함되어 있습니다. 현재 실행 방법과 입출력 명세는 [README](../README.md)를 참고하세요.

## 브랜치 복원하기

태그 이름은 `archive/2026-12-12/` 뒤에 표의 브랜치 이름을 붙인 값입니다. 예를 들어 이 저장소를 복제한 뒤 다음 명령을 실행하면 중복 데몬 검증 브랜치를 로컬에 복원할 수 있습니다.

```sh
git fetch origin tag archive/2026-12-12/codex/duplicate-daemon-coverage
git switch -c codex/duplicate-daemon-coverage archive/2026-12-12/codex/duplicate-daemon-coverage
```

별도 백업 파일 `readerwriter-branches-2026-12-12.bundle`이 있으면 첫 명령의 `origin`을 해당 파일 경로로 바꿔도 됩니다. 이 파일에서 25개 태그를 모두 복원해 원래 커밋과 대조했습니다.
