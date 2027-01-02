# Libsystem

**GalapagOS의 바탕입니다. `dyld`, `libSystem`, `libobjc`, `libc++` 를 공개된 소스로 짓습니다.**

[English](../../README.md) · **한국어**

> Libsystem은 독립 구현인 GalapagOS의 한 부분입니다. Apple Inc.와 제휴하거나 Apple의 승인이나 후원을
> 받지 않았습니다. [상표](#상표)를 보십시오.

## 무엇인가

macOS용 프로그램이 모두 딛고 서는 것을 Linux에서 공개된 소스만으로 짓습니다. 동적 링커, C 라이브러리를
비롯한 `libSystem` 의 구성원, Objective-C 런타임, C++ 라이브러리, 그리고 글 한 줄을 쓰는 첫
프로그램입니다. Mac, Xcode, SDK를 쓰지 않습니다.

Apple의 소스는 이 레포에 없습니다. [GalapagOS](https://github.com/OpenGalapagOS/GalapagOS)가 고정한
판으로 받고, 몇 안 되는 변경은 `patches/` 에 있습니다. Apple이 공개하지 않은 것은 여기 `include/` 와
`lib/` 에 새로 씁니다.

## 상태

x86_64용과 arm64용으로 끝까지 지어집니다. 라이브러리가 모두 만들어지고, 없는 기호가 없으며, `tools/check.py` 의
검사를 통과합니다(2026-12-30, Ubuntu 24.04, LLVM 20.1.2). Linux의 시험대에서는 두 프로세서
모두 libSystem이 시작되고, 문자열, 메모리, 정렬, 수학, 해시, Objective-C, C++의 함수가 맞는 답을
냅니다(`tests/built/`). 프로그램을 띄워 본 적은 없습니다. 이 코드가 온
[DSX](https://github.com/thisisthepy/desktop-subsystem-for-everything)의 커널이 프로그램을 돌릴 수 있어야
합니다.

## 짓는 법

```sh
uv run --no-project python build.py check    # LIBSYSTEM_PROCESSORS=arm64면 그것만 짓습니다
bash scripts/test.sh                        # 네트워크 없이 도는 시험입니다
```

x86_64 Linux에 [uv](https://docs.astral.sh/uv/), git, clang과 lld와 LLVM 20, Linux용 C 컴파일러, bison,
flex, m4, unifdef, perl, awk, patch, rpcgen이 필요합니다. `check` 에는 ARM용 Linux C 컴파일러
(`gcc-aarch64-linux-gnu`)와 `qemu-aarch64`(`qemu-user`)도 필요합니다. 단계마다 하는 일과 파일이 놓이는 자리는
`build.py` 의 첫머리에 있습니다. 라이브러리 하나가 실패해도 나머지는 계속 짓고, 컴파일되지 않은 파일과
없는 기호는 프로세서마다의 폴더에 있는 `out/summary.txt` 에 모두 적습니다.

| 자리 | 하는 일 |
|---|---|
| `build.py` | 받고, 짓고, 검사합니다 |
| `revision` | 판을 가져오는 GalapagOS의 commit과, `libxpc`, `launchd`, `launchctl` 을 가져오는 launchd의 commit입니다 |
| `patches/` | Apple의 소스에 대는 변경입니다. 소스마다 폴더 하나입니다 |
| `include/`, `lib/` | Apple이 공개하지 않은 것을 새로 쓴 헤더와 작은 라이브러리입니다 |
| `tools/` | 짓는 도구입니다. 파일마다 하는 일은 영어 README의 표에 있습니다 |
| `undefined.txt` | 정의하는 곳이 없어도 되는 기호와 그 까닭입니다 |
| `hello/` | 첫 프로그램입니다 |

## macOS와 다른 점

- **ARM:** 파일은 arm64이고, macOS의 것은 포인터에 서명하는 arm64e입니다. Apple이 만들지 않은 ARM 프로세서에서도
  돌도록 ARMv8.2까지만 씁니다. `fenv_t` 의 모양은 LLVM이 macOS용으로 쓰는 것을 따랐습니다. Apple이 공개한 Libm에는
  없습니다.
- **암호:** `libcommonCrypto`는 Apple이 공개한 코드입니다. 그 아래의 Apple 라이브러리는 나누어 줄 수
  없어서, `libcorecrypto`를 C로 쓴 OpenSSL의 코드 위에 새로 썼습니다. 프로세서의 명령은 AES에만 씁니다.
  두 기기가 함께 만드는 열쇠(`CCCKG…`)는 오류로 거절합니다. 둘이 주고받는 내용이 공개되어 있지 않습니다.
- **난수:** `arc4random(3)` 이 매번 커널에 묻습니다. macOS는 프로세스 안에 생성기를 둡니다.
- **서비스:** `launchd` 와, `notify(3)` 의 알림을 나르는 `notifyd`, 내용이 있는 알림을 나르는 `distnoted`, 프로그램의 설정을 맡는 `cfprefsd`,
  `os_log(3)` 와 `syslog(3)` 의 기록을 적는 `logd`, 복사한 것을 맡는 `pboard` 는 바탕과 함께 지어집니다.
  시험대에서는 돌았지만 시스템에서 켜 보지는 못했습니다. 샌드박스의 규칙과 권한 표시(entitlement), 알림을
  받고 켜지는 서비스(`LaunchEvents`)는 없습니다.
- **호스트 이름**은 `/etc/hosts` 에서만 찾습니다.
- **dyld의 환경 변수**(`DYLD_INSERT_LIBRARIES` 등)를 어디까지 받아들일지는 macOS에서 공개되지 않은 커널
  확장이 정합니다. 여기서는 커널의 코드 서명 상태로 정합니다. macOS와 늘 같다는 것은 추정입니다.

## 기여

일은 `develop` 브랜치에서 하고, `main` 은 PR로 받습니다. PR은 `develop` 에 열어 주십시오. commit 하나에
변경 하나를 담고, 동작이 바뀌면 시험을 함께 넣습니다.

## 라이선스

여기서 쓴 것은 [Apache-2.0](../../LICENSE)입니다. 패치는 고치는 파일의 라이선스를 따릅니다. 블록
런타임의 것은 Runtime Library Exception이 붙은 Apache-2.0이고, 나머지는 모두
[Apple Public Source License 2.0](../../patches/APPLE_LICENSE)입니다. 받아 오는 소스는 저마다의 라이선스를 지킵니다.

## 상표

Apple과 macOS는 미국과 그 밖의 나라에 등록된 Apple Inc.의 상표입니다. 여기서는 Libsystem이 무엇과
호환되는지 말하는 데만 씁니다.
