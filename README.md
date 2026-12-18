# ReaderWriter

Linux에서 FIFO와 시그널로 파일 편집 순서를 관리하는 C 프로그램입니다. `ssu_ofm`이 편집 권한을 관리하고 `ssu_vim`이 파일을 읽거나 Vim으로 편집합니다.

## 유지해야 하는 원본 계약

기준은 원본 커밋 [`a2dbeb7`](https://github.com/JJH07/ReaderWriter/tree/a2dbeb73c1d2b5e7a58cf536b27dd4c40497d3e0)입니다.

1. 기존 동작과 입출력 명세를 변경하지 않습니다.
2. 사용자 기능을 추가하거나 제거하지 않습니다.
3. 빌드와 작동에 필요한 저장소 파일은 **`ssu_ofm.c`, `ssu_vim.c`, `Makefile` 세 개**입니다. 별도 공통 소스·헤더가 없습니다.

문서, 테스트, GitHub Actions는 개발·검증 자료이며 빌드와 실행에 필요하지 않습니다.

## 빌드와 실행

Linux, C 컴파일러, GNU Make, `ps`, `/bin/cat`, `/usr/bin/vim`, `/usr/bin/diff`, `/bin/cp`를 사용합니다.

```sh
make
printf 'hello\n' > sample.txt
./ssu_ofm sample.txt
./ssu_vim sample.txt -r
./ssu_vim sample.txt -w -t -s -d
./ssu_vim sample.txt -rw
```

데몬은 기본적으로 백그라운드에서 실행됩니다. 같은 작업 디렉터리에서 실행하고 파일명 문자열도 동일하게 지정합니다. 예를 들어 `sample.txt`와 `./sample.txt`를 자동으로 같은 요청으로 바꾸지 않습니다. 원본처럼 `ps -C ssu_ofm`으로 데몬을 찾으므로 실행 중인 관리 데몬 하나를 전제로 사용합니다.

### 데몬 종료

데몬은 기존 로그에 시작 기록을 덧붙입니다. 재시작하면 첫 기록에는 이전 PID가 남으므로 **가장 최근의 초기화 기록**을 확인하세요. `-p DIR`로 시작했다면 아래 로그 경로를 `./DIR/ssu_log.txt`로 바꿉니다.

```sh
grep -E '^(\[[0-9: -]+\] )?<<Daemon Process Initialized with pid : [1-9][0-9]*>>$' ./ssu_log.txt | tail -n 1
ps -C ssu_ofm -o pid,stat,args
```

로그의 PID가 현재 실행 중인 `ssu_ofm`과 일치하고 `STAT`이 `Z`로 시작하지 않는지 확인합니다. `readlink /proc/PID/cwd`로 작업 디렉터리까지 확인한 뒤 `kill PID`로 종료합니다. 두 명령의 `PID`는 확인한 숫자로 바꾸세요. 일치하는 프로세스가 없으면 종료 명령을 실행하지 않습니다.

편집 중에 데몬을 재시작하더라도 이미 열린 Vim에서는 계속 저장할 수 있습니다. 같은 작업 디렉터리의 `tmp`를 그대로 두면 새로 요청한 편집은 기존 편집이 끝날 때까지 기다립니다. 이전 데몬에서 권한을 기다리던 요청은 종료 코드 1로 끝나므로 다시 실행하세요. 이전 데몬이 종료된 뒤 끝난 편집의 완료 기록은 새 데몬의 로그에 추가되지 않습니다.

## 실행 옵션

```text
ssu_ofm FILE [-l] [-t] [-n N] [-p DIR] [-id]
ssu_vim FILE <-r|-w|-rw> [-t] [-s] [-d]
```

| 프로그램 | 옵션 | 원래 동작 |
| --- | --- | --- |
| ssu_ofm | `-l` | 편집 완료 시 로그 복사본 생성 |
| ssu_ofm | `-t` | 로그에 시간 표시 |
| ssu_ofm | `-n N` | 대기 큐 크기 지정. 기본 16, 별도 1024 제한 없음 |
| ssu_ofm | `-p DIR` | `./DIR/ssu_log.txt`에 기록 |
| ssu_ofm | `-id` | 요청 사용자의 이름·UID·GID 기록 |
| ssu_vim | `-r` | `/bin/cat`으로 읽기 |
| ssu_vim | `-w` | 권한을 기다린 후 `/usr/bin/vim`으로 편집 |
| ssu_vim | `-rw` | 읽은 후 수정 여부를 물어 `yes` 입력 시 편집 |
| ssu_vim | `-t` | 수정 시각과 변경 여부 표시 |
| ssu_vim | `-s` | 변경됐을 때 편집 전후 파일 크기 표시 |
| ssu_vim | `-d` | 변경됐을 때 원래 형식의 `diff` 결과 표시 |

클라이언트의 모드 옵션은 파일명 바로 뒤에 둡니다. `-rw`는 `yes` 이외의 답변이나 입력 종료 시 편집을 취소합니다. `-w`와 `-rw`는 데몬이 필요하며, `-rw`에서 취소할 계획이어도 데몬 확인을 먼저 합니다. `-r`에는 데몬이 필요하지 않습니다.

파일 정보 조회(`lstat`)에 실패하면 `-r`과 `-rw` 모두 종료 코드 1로 끝납니다. 조회에 성공한 뒤 `cat`이 파일을 읽지 못하면 원본처럼 오류가 표준 오류에 표시되고, `-r`은 0으로 끝나며 `-rw`는 수정 여부를 묻습니다. 따라서 `-r`의 종료 코드 0만으로 파일 내용이 출력됐다고 판단할 수 없습니다.

`-p DIR`의 `DIR`은 로그 경로 버퍼 기준으로 최대 497바이트입니다. 한글처럼 여러 바이트로 인코딩되는 문자가 있으면 글자 수와 바이트 수가 다릅니다. 한도를 넘으면 해당 디렉터리를 만들기 전에 실행을 거부합니다. 각 디렉터리 이름에는 파일시스템의 길이 제한도 적용됩니다.

한도를 넘긴 경로에서 상위 디렉터리가 없거나 상위 경로가 일반 파일이면 `mkdir` 오류가 먼저 표시됩니다. 경로에 다른 문제가 없고 길이만 초과하면 `Invalid Daemon Option`이 표시됩니다. 두 경우 모두 종료 코드는 1입니다.

편집 권한 대기에는 시간 제한이 없습니다. 큐가 가득 찼을 때도 요청을 버리지 않고 기다립니다. `-n 0`은 대기 큐 없이 현재 편집이 끝나기를 기다립니다. 변경 여부는 원본처럼 초 단위 `st_mtime`으로 판정합니다. 같은 초 안에서 변경한 내용은 변경으로 판정되지 않을 수 있습니다.

대기 중 일반 파일이 같은 경로의 다른 일반 파일로 교체되면 권한을 받은 시점의 파일을 편집합니다. 이때 경로가 사라졌거나 FIFO처럼 일반 파일이 아닌 대상으로 바뀌었다면 Vim을 열지 않고 종료 코드 1로 끝내며 다음 사용자에게 편집 순서를 넘깁니다.

`-f`, `--socket`, `--timeout`, `--help` 옵션과 `EDITOR`에 따른 편집기 선택은 제공하지 않습니다. 편집기는 원래의 `/usr/bin/vim`이며 `diff -u`로 출력 형식을 변경하지 않습니다.

## 출력과 생성 파일

원래의 주요 출력 문구를 유지합니다.

출력 버퍼링도 원본 방식으로 유지합니다. 터미널에서는 시간 정보가 먼저 보이지만, `./ssu_vim sample.txt -r -t > out.txt`처럼 리다이렉션하면 파일 내용 뒤에 시간 정보가 기록됩니다. 편집 결과를 리다이렉션할 때는 자식 프로세스인 Vim·diff의 출력이 부모의 보고 문구보다 먼저 기록될 수 있습니다. 출력 문구를 재정렬하는 별도 옵션은 없습니다.

```text
Daemon Process Initialization
Would you like to modify 'sample.txt'? (yes/no) :
Waiting for Token...
##[Modification Time]##
There was modification.
##[File Size]##
Before modification : 9(bytes)
After modification : 16(bytes)
##[Compare with Previous File]##
```

| 경로 | 용도 |
| --- | --- |
| `./tmp/fifo` | 파일명 전달 FIFO. 제어에는 `SIGUSR1`, `SIGUSR2` 사용 |
| `./ssu_log.txt` | 기본 로그 |
| `./DIR/ssu_log.txt` | `-p DIR` 사용 시 로그 |
| `[YYYY-MM-DD HH:MM:SS]` | `-l` 로그 복사본. `-p` 지정 시 해당 디렉터리에 생성 |
| `tempXXXXXX` 패턴 | 편집 전 비교용 임시 파일. 실제 이름을 생성하고 사용 후 삭제 |

로그 복사본 이름은 초 단위이므로 같은 초의 복사본은 원본처럼 덮어씁니다. 취소한 실행은 임시 파일을 삭제하지 않습니다.

데몬은 시작할 때 로그를 쓰지 못하면 초기화에 실패합니다. 실행 중 로그 파일이 크기 한도에 도달하면 편집은 계속되지만 로그에 일부 기록이 빠질 수 있습니다. 완료 기록을 쓰지 못하면 해당 편집의 `-l` 백업을 건너뜁니다. 경로 문제로 백업에 실패해도 다음 편집은 진행합니다. 문제가 해소되면 이후 기록과 백업은 다시 생성되며, 누락된 기록이나 백업을 소급해서 만들지는 않습니다.

실행 중 로그가 한 줄의 중간에서 끊기면 이미 기록된 내용은 남기고, 쓰기가 복구됐을 때 다음 기록을 새 줄에서 시작합니다. `-l`은 같은 폴더의 임시 파일에 복사를 마친 뒤 날짜 이름으로 바꿉니다. 복사 도중 오류가 나면 같은 초에 만든 기존 백업을 보존합니다.

데몬을 시작한 프로그램이 `SIGCHLD`를 무시해도 `-l`은 별도 설정 없이 [백업 프로그램의 종료 상태를 확인합니다](docs/REVIEW_FIXES.md#백업-프로그램의-종료-상태-확인).

## 검토 자료

- [수정 내역과 호환성 기준](docs/REVIEW_FIXES.md)
- [완료된 작업 브랜치 보관 기록](docs/BRANCH_ARCHIVE.md)
- [내부 처리 구조](docs/ARCHITECTURE.md)
- [검증 방법과 범위](docs/TESTING.md)
- [수정 규칙](CONTRIBUTING.md)
- [Linux CI](https://github.com/JJH07/ReaderWriter/actions/workflows/ci.yml)
