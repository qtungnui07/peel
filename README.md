# 🧅 peel

[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/qtungnui07/peel)](https://github.com/qtungnui07/peel/releases)

**Tự động bóc lớp obfuscation & phân tích mã độc tĩnh** — không AI, không thực thi sample, không gọi mạng ngoài.

Đưa cho nó file "mã hóa" kiểu `real-sample.sh` (gzexe → script → marker → gzip → ELF obfuscate), nó tự bóc từng lớp, decode chuỗi obfuscation, rồi chấm điểm nguy hiểm bằng rule engine tĩnh:

```
$ peel check "real-sample.sh"
━━━ real-sample.sh (6584.5 KB, 4f49d872…) ━━━
  ↑ real-sample.sh: gzexe stub → gzip @byte 955
    → giải gzip @955 được 6765409 byte
  ↑ (gzip @955): marker __ARCHIVE_BELOW__ → 6755170 byte phía sau
  ↑ (marker): gzip → giải nén được 20092392 byte
  ↑ ELF nhúng @0x130ea48 (109472 byte)
  → 🚨 MALICIOUS (score=31)
     ⚠️ HIGH  B01 Chữ ký obfuscator binary (TUSI-Obfuscator)
     ⚠️ HIGH  P07 Persistence Magisk/KernelSU/APatch (Android) x9
     ⚠️ HIGH  E02 Webhook WeCom (WeChat Work) x2
     ⚠️ HIGH  E09 Gửi file vào webhook nhóm x2
```

Kết quả trên là **sample malware thật** đã được phân tích tay trước đó — peel tự tìm ra y hệt: chuỗi 3 tầng nén, URL WeChat webhook giấu bằng octal, binary TUSI-Obfuscator từ Telegram, persistence Magisk — trong ~23 giây, trên máy thường.

---

## Sơ đồ tư duy

```mermaid
mindmap
  root((peel<br/>dò mã độc tĩnh))
    Bóc lớp
      gzexe stub
      gzip · bzip2
      zip · tar
      marker ARCHIVE_BELOW
      base64 blob
      chuỗi octal · hex
      PowerShell -enc
      ELF/PE nhúng cuối file
      7z · xz · rar (ghi chú)
    Phân tích
      82 rules · 10 nhóm
        destructive (rm -rf, dd...)
        ransomware (vssadmin...)
        webshell (eval $_POST)
        persistence (cron, Magisk...)
        exfiltration (webhook Discord/WeChat/Telegram)
        Android banking/OTP (accessibility, overlay)
        execution (reverse shell, LOLBins)
        credential (shadow, SSH key, cookie)
        recon · evasion (fingerprint, anti-debug)
        miner (xmrig, stratum)
      strings ASCII + UTF-16
      entropy khối > 7.5/8
      metadata ELF/PE
    Chấm điểm
      critical 10 · high 5
      medium 2 · low 1
      MALICIOUS (≥15 hoặc có critical)
      SUSPICIOUS (≥8)
      REVIEW (≥3)
      CLEAN
    Kết quả
      report.md (người đọc)
      report.json (máy xử lý)
      layers/ (artifact từng lớp)
      endpoints + chuỗi đã decode
    An toàn
      tĩnh 100% — không thực thi
      không gọi mạng ngoài
      không AI — luật giải thích được
      caps depth · size · budget · hits
      dedupe theo SHA256
```

## Mục lục

1. [Triết lý thiết kế](#1-triết-lý-thiết-kế)
2. [Kiến trúc](#2-kiến-trúc)
3. [Cấu trúc thư mục](#3-cấu-trúc-thư-mục)
4. [Cách dùng](#4-cách-dùng)
5. [Unwrapper hỗ trợ những gì](#5-unwrapper-hỗ-trợ-những-gì)
6. [Rule engine](#6-rule-engine)
7. [Chấm điểm & verdict](#7-chấm-điểm--verdict)
8. [Đã kiểm chứng](#8-đã-kiểm-chứng)
9. [Giới hạn & cảnh báo](#9-giới-hạn--cảnh-báo)
## Mục lục

- [Cập nhật v0.1.1](#cập-nhật-v011)
- [Triết lý thiết kế](#1-triết-lý-thiết-kế)
- [Kiến trúc](#2-kiến-trúc)
- [Cấu trúc thư mục](#3-cấu-trúc-thư-mục)
- [Cách dùng](#4-cách-dùng)
- [Unwrapper hỗ trợ những gì](#5-unwrapper-hỗ-trợ-những-gì)
- [Rule engine & thêm rule mới](#6-rule-engine--thêm-rule-mới)
- [Chấm điểm & verdict](#7-chấm-điểm--verdict)
- [Đã kiểm chứng](#8-đã-kiểm-chứng)
- [Giới hạn & cảnh báo](#9-giới-hạn--cảnh-báo)

---

## Cập nhật v0.1.1

### Giải nén 7z / xz / RAR

| Format | Thư viện Go | Trạng thái |
|---|---|---|
| **7z** | `bodgit/sevenzip` | Giải nén + phân tích đệ quy từng entry |
| **xz** | `mholt/archiver` (`ulikunitz/xz`) | Giải nén + phân tích nội dung |
| **RAR** | `mholt/archiver` (`nwaples/rardecode`) | Giải nén + phân tích đệ quy từng entry |

Nếu giải nén thất bại (file hỏng, đặt mật khẩu...) peel vẫn cắt artifact ra để xem tay và ghi chú trong report.

### Quét song song thư mục

```bash
peel check ./downloads -workers 8   # 8 goroutine song song
peel check ./downloads              # mặc định = số CPU logic
```

Khi check thư mục nhiều file, peel dùng worker pool goroutine và đồng bộ output qua mutex. File đơn vẫn chạy tuần tự.

### Rule YAML — không cần build lại

82 rule mặc định được tách ra `rules/*.yaml` và embed vào binary. Có thể thêm hoặc ghi đè rule bằng YAML mà không cần đụng code Go:

```yaml
# ~/.peel/rules/my-company.yaml
rules:
  - id: E99
    name: "Webhook nội bộ công ty"
    category: exfiltration
    severity: high
    pattern: 'my-corp-webhook\.example\.com'
    desc: "Exfil sang endpoint nội bộ"
```

Thứ tự tải rule (sau ghi đè trước theo `id`):
1. `rules/*.yaml` embed trong binary
2. `~/.peel/rules/*.yaml`
3. `-rules-dir /path` (truyền nhiều lần được)

Xem danh sách rule đang dùng:
```bash
peel rules
peel rules -rules-dir ./my-rules/
```

---

## 1. Triết lý thiết kế

- **Tĩnh 100%** — sample chỉ được ĐỌC. Không `exec`, không chạy emulator, không gọi mạng. An toàn tuyệt đối khi phân tích.
- **Không AI** — mọi kết luận đến từ rule có thể giải thích được: từng finding đều chỉ ra rule + bằng chứng gốc.
- **Không dependency ngoài** — chỉ stdlib Go: `compress/gzip`, `archive/zip`, `archive/tar`, `debug/elf`, `debug/pe`, `regexp`. Build ra 1 binary ~4MB.
- **Chống nổ tài nguyên**: cap depth, cap kích thước artifact, ngân sách byte tổng, cap hit/magic, dedupe theo SHA256 (nội dung trùng chỉ quét đúng 1 lần), pipeline in-memory.
- **Phụ thuộc tối thiểu** — chỉ 3 dependency bên ngoài cho các tính năng mới (yaml.v3, archiver/v3, bodgit/sevenzip); tất cả còn lại vẫn là stdlib Go.
- **Chống nổ tài nguyên**: cap depth, cap kích thước artifact, ngân sách byte tổng, cap hit/magic/file, dedupe theo SHA256 (nội dung trùng chỉ quét đúng 1 lần), pipeline in-memory.
- **Rule mở rộng được** — thêm rule mới qua file YAML, không cần build lại binary.

## 2. Kiến trúc

```
                    ┌────────────────────────────────────────────────┐
  sample ──► main ──►│ Process(label, data, depth)  [in-memory]       │
                    │                                                │
                    │  1. tryHeadFormats                             │
                    │     gzip / bzip2 / zip / tar / 7z / xz / rar   │
                    │        └─ decode → Process(depth+1)            │
                    │                                                │
                    │  2. looksText?                                 │
                    │     ├─ YES → processText                       │
                    │     │    scanRulesText (40+ regex rules)       │
                    │     │    scanRulesText (82 rule từ YAML)       │
                    │     │    decodeTextLayers: octal/hex/base64/   │
                    │     │    PowerShell -enc → scan lại decoded    │
                    │     │    gzexe stub → gunzip @offset           │
                    │     │    __ARCHIVE_BELOW__ → cắt + Process     │
                    │     └─ NO → processBinary                      │
                    │          extractStrings (ASCII + UTF-16LE)     │
                    │          scanRulesStrings + endpoints          │
                    │          entropyScan (khối nén/mã hóa)         │
                    │          describeELF / describePE (metadata)   │
                    │                                                │
                    │  3. scanEmbedded — dữ liệu nhúng phía sau      │
                    │     gzip/zip/elf(validated)/pe/magic khác      │
                    │     7z/xz/rar: thử decode trước, fallback carve│
                    │        └─ carve → Process(depth+1)             │
                    └────────────────┬───────────────────────────────┘
                                     │
                    Result{Layers, Findings, Endpoints, Decoded}
                          └─► Finalize (score + verdict)
                                └─► report.md + report.json + layers/
```

Ba biện pháp chống "quét nổ" (đã va phải thật với sample 20MB):

1. **Dedupe nội dung**: `Processed[sha256]` — carve đệ quy sinh ra slice trùng cha → không quét lại.
2. **Validate trước carve**: ELF nhúng phải parse được header (`elf.NewFile`) mới được tách — magic giả trong binary 20MB không tạo artifact rác.
3. **Caps**: depth ≤ 10, mỗi artifact ≤ `-max-size` (200MB), tổng trích xuất ≤ 1GB, tối đa 12 hit/magic/file, 20 blob base64/file.

Quét thư mục:
  files[] ──► job channel ──► [worker goroutine] × N ──► analyzeOne
                                                    └─► output mutex (serialize print)
```

Ba biện pháp chống "quét nổ" (đã va phải thật với sample 20MB):
- Dedupe nội dung: `Processed[sha256]` — carve đệ quy sinh ra slice trùng cha → không quét lại.
- Validate trước carve: ELF nhúng phải parse được header (`elf.NewFile`) mới được tách — magic giả trong binary 20MB không tạo artifact rác.
- Caps: depth ≤ 10, mỗi artifact ≤ `-max-size` (200MB), tổng trích xuất ≤ 1GB, tối đa 12 hit/magic/file, 20 blob base64/file.

## 3. Cấu trúc thư mục

```
peel/
├── main.go         # CLI: peel check <file|dir> — đọc sample vào RAM, in kết quả
├── types.go        # Result/Finding/Layer, gộp finding, chấm điểm + verdict
├── rules.go        # BẢNG RULE (~45 signature): destructive/persistence/
│                   #   exfiltration/execution/credential/recon/evasion/miner
├── peel.go         # UNWRAPPER: gzexe, gzip/bzip2/zip/tar, marker,
│                   #   base64/octal/hex/PS-enc, ELF/PE/archive nhúng,
│                   #   chống nổ (dedupe + validate + caps)
├── analyzer.go     # scanRulesText/Strings, decode layers, strings extract,
│                   #   entropy (Shannon/block), ELF/PE metadata
├── report.go       # renderMarkdown + JSON writer
├── go.mod
└── peel.exe        # binary đã build (Windows)
```

Kết quả mỗi lần check:

├── main.go           # CLI: peel check/rules, parallel scan, flags
├── types.go          # Result/Finding/Layer, gộp finding, chấm điểm + verdict
├── rules.go          # Khởi tạo rule engine (initRules)
├── rules_loader.go   # YAML loader (embed FS + ~/.peel/rules/ + -rules-dir)
├── peel.go           # Unwrapper: gzexe, gzip/bzip2/zip/tar/7z/xz/rar,
│                     #   marker, base64/octal/hex/PS-enc, ELF/PE nhúng
├── analyzer.go       # scanRulesText/Strings, decode layers, strings, entropy, ELF/PE
├── report.go         # renderMarkdown + JSON writer
├── peel_test.go      # Unit tests
├── go.mod
├── go.sum
└── rules/            # 82 rule mặc định (embed vào binary)
    ├── destructive.yaml
    ├── persistence.yaml
    ├── exfiltration.yaml
    ├── execution.yaml
    ├── credential.yaml
    └── other.yaml
```

**Thêm rule mới (không cần build lại):**
```
~/.peel/rules/
└── my-custom.yaml    # rule của bạn — tự động load khi peel khởi động
```

Kết quả mỗi lần check:
```
peel-results/
└── <tên-file>-<sha256-8 ký tự>/
    ├── report.md       # báo cáo cho người đọc
    ├── report.json     # cho script/tool khác xử lý tiếp
    └── layers/         # từng lớp đã bóc + strings.txt của binary
        ├── layer1-gzip-1.txt
        ├── layer3-gzip-3.elf
        ├── layer3-strings-4.txt
        └── ...
```

## 4. Cách dùng

```bash
# một file
peel check "suspicious.sh"

# cả thư mục (mỗi file một báo cáo riêng)
peel check ./downloads -o results

# tinh chỉnh
peel check suspicious.bin -max-depth 10 -max-size 200MB -q

# cả thư mục (mặc định: quét song song = số CPU)
peel check ./downloads -o results

# chỉ định số worker song song
peel check ./downloads -workers 4

# tinh chỉnh
peel check suspicious.bin -max-depth 10 -max-size 200MB -q

# thêm rule custom (không cần build lại)
peel check malware.sh -rules-dir ./my-rules/

# xem tất cả rule đang được tải
peel rules
peel rules -rules-dir ./my-rules/

# build
go build -o peel .                 # Linux/macOS
go build -o peel.exe .             # Windows
GOOS=linux GOARCH=amd64 go build -o peel-linux .        # VPS/PC Linux
GOOS=linux GOARCH=arm64 go build -o peel-linux-arm64 .  # ARM server/Termux
go test ./...                      # unit test parser
```

Câu lệnh không thực thi sample, không cần root/admin. Chạy trên file to hơn RAM giới hạn (64MB) sẽ chỉ phân tích phần đầu và ghi chú rõ trong report.

## 5. Unwrapper hỗ trợ những gì

| Kỹ thuật giấu | peel xử lý |
|---|---|
| **gzexe** (script tự giải nén: `skip=46` + gzip) | tìm stub → gunzip từ đúng byte offset |
| gzip / bzip2 / zip / tar | giải nén stdlib, zip chống zip-slip |
| `gzexe` (script tự giải nén: `skip=46` + gzip) | tìm stub → gunzip từ đúng byte offset |
| gzip / bzip2 | giải nén stdlib |
| zip / tar | giải nén stdlib, zip chống zip-slip |
| **7z** | `bodgit/sevenzip` — giải nén + phân tích đệ quy từng entry |
| **xz** | `mholt/archiver` (`ulikunitz/xz`) — giải nén + phân tích nội dung |
| **RAR** | `mholt/archiver` (`nwaples/rardecode`) — giải nén + phân tích đệ quy từng entry |
| `__ARCHIVE_BELOW__` marker | cắt phần sau marker → xử lý tiếp |
| base64 blob (≥120 ký tự, wrap `\n` OK) | decode → validate (magic/text) → quét → đệ quy |
| chuỗi octal `\0150\0164...` (printf `%b`) | decode từng run → quét — bắt được URL webhook giấu |
| chuỗi hex `\x41\x42...` | decode → quét |
| PowerShell `-enc` (base64 UTF-16LE) | decode → quét |
| ELF/PE/zip nhúng sau file | tìm magic → **validate** → carve → phân tích như layer riêng |
| 7z / xz / rar | cắt ra + ghi chú (stdlib không decode được — xem tay) |
| UPX / OLLVM / TUSI-Obfuscator | nhận diện chữ ký → đánh dấu evasion |

## 6. Rule engine

82 rule trong `rules.go` (+2 heuristic ngoài regex), mỗi rule = regex + category + severity + mô tả. Nhóm chính:
| ELF/PE/zip nhúng sau file | tìm magic → validate → carve → phân tích như layer riêng |
| UPX / OLLVM / TUSI-Obfuscator | nhận diện chữ ký → đánh dấu evasion |

## 6. Rule engine & thêm rule mới

82 rule trong `rules/*.yaml`, mỗi rule = pattern regex + category + severity + mô tả. Nhóm chính:

| Nhóm | Ví dụ rule |
|---|---|
| **destructive** (critical) | `rm -rf /`, `mkfs`, `dd of=/dev/sd*`, `dd ... by-name/boot` (brick Android), `blkdiscard/wipefs/shred`, `flash_erase/nandwrite`, fork bomb, `format C:`, `cipher /w` |
| **ransomware** (critical/high) | `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit recoveryenabled no`, đuôi `.locked/.encrypted`, `README_FOR_DECRYPT` |
| **webshell** (critical) | `eval($_POST[...])`, `system($_GET[...])`, c99/r57/WSO |
| **persistence** (high) | cron, systemd/rc.local, Registry Run, schtasks, `.bashrc`, `authorized_keys`, **`/data/adb/modules` (Magisk/APatch)**, Device Admin (chặn gỡ + lock máy), LaunchAgents |
| **exfiltration** (high) | Discord webhook, **WeCom (`qyapi.weixin.qq.com`)**, Telegram bot, **Telegram bot token format**, `curl -F @file`, `wget --post-file`, transfer.sh, `env | curl` |
| **Android banking/OTP** (high) | Accessibility abuse, `NotificationListenerService` (đọc OTP), overlay/MediaProjection, `sendTextMessage` (forward SMS), **liệt kê app ngân hàng VN** (Vietcombank/VPBank/Techcombank...), USSD forward cuộc gọi (`**21*`), DexClassLoader |
| **execution** (high) | `curl|sh`, PowerShell `-enc/-nop/hidden`, LOLBins (certutil/bitsadmin/mshta), `base64 -d | sh`, python `eval(decode)`, **reverse shell (`nc -e`, `/dev/tcp`, socat)**, API injection Windows, `ptrace` |
| **persistence** (high) | cron, systemd/rc.local, Registry Run, schtasks, `.bashrc`, `authorized_keys`, `/data/adb/modules` (Magisk/APatch), Device Admin (chặn gỡ + lock máy), LaunchAgents |
| **exfiltration** (high) | Discord webhook, WeCom (`qyapi.weixin.qq.com`), Telegram bot, Telegram bot token format, `curl -F @file`, `wget --post-file`, transfer.sh |
| **Android banking/OTP** (high) | Accessibility abuse, `NotificationListenerService` (đọc OTP), overlay/MediaProjection, `sendTextMessage` (forward SMS), liệt kê app ngân hàng VN (Vietcombank/VPBank/Techcombank...), USSD forward cuộc gọi (`**21*`), DexClassLoader |
| **execution** (high) | Reverse shell (`nc -e`, `bash /dev/tcp`, socat), LOLBins (certutil/bitsadmin/mshta), PowerShell IEX/-enc/-hidden |
| **credential** (high) | `/etc/shadow`, SSH key, cookie trình duyệt, mimikatz/lsass, keylogger, clipboard hook |
| **recon / evasion** (medium) | whoami/uname/getprop, IMEI/IMSI, danh bạ, base64 decode, octal/hex obfuscation, anti-debug (`TracerPid`), check VM/sandbox, xóa history/event log, beacon check IP |
| **miner** (high) | stratum+tcp, xmrig, cryptonight |
| **info** (low) | dùng curl/wget, chmod +x, địa chỉ ví BTC/ETH |

Ngoài regex còn 2 phát hiện heuristic: **entropy block > 7.5/8** (payload nén/mã hóa) và **độ dài chuỗi decode bất thường**.
Ngoài regex còn 2 phát hiện heuristic: entropy block > 7.5/8 (payload nén/mã hóa) và độ dài chuỗi decode bất thường.

### Cách thêm rule mới (không cần build lại)

Tạo file `.yaml` trong `~/.peel/rules/` hoặc thư mục tùy chọn với format:

```yaml
# ~/.peel/rules/my-company.yaml
rules:
  - id: E99
    name: "Webhook nội bộ"
    category: exfiltration
    severity: high
    pattern: 'my-corp-webhook\.example\.com'
    desc: "Exfil sang endpoint nội bộ — nghi ngờ insider threat."

  - id: D99
    name: "Phá hoại tùy chỉnh"
    category: destructive
    severity: critical
    pattern: 'rm\s+-rf\s+/data/important'
    desc: "Xóa thư mục dữ liệu quan trọng."
```

```bash
peel check suspicious.sh -rules-dir ~/.peel/rules/
# hoặc đặt vào ~/.peel/rules/ để tự động load mỗi lần
```

**Muốn import YARA?** Chuyển pattern YARA thành regex trong file YAML — cùng format, không cần rebuild.

## 7. Chấm điểm & verdict

Trọng số mỗi rule (tính 1 lần dù xuất hiện nhiều lần): critical=10, high=5, medium=2, low=1.

| Verdict | Điều kiện |
|---|---|
| 🚨 **MALICIOUS** | có ≥1 critical, **hoặc** score ≥ 15 |
| 🚨 MALICIOUS | có ≥1 critical, hoặc score ≥ 15 |
| ⚠️ SUSPICIOUS | score ≥ 8 |
| 🤔 REVIEW | score ≥ 3 |
| ✅ CLEAN | còn lại |

Cố ý để `curl|sh`, `whoami`... chỉ đạt medium/low để **giảm false positive với installer hợp lệ** — script cài đặt bình thường thường dừng ở REVIEW.

## 8. Đã kiểm chứng

**Sample thật** (`real-sample.sh` — Magisk module giả, đã phân tích tay trước đó):

| Mục | Kết quả |
|---|---|
| Chuỗi bóc | gzexe @955 → payload.sh → `__ARCHIVE_BELOW__` → gzip → **ELF 20MB** → 2 ELF nhúng bên trong — khớp 100% phân tích tay |
| Decode octal | bắt được chuỗi `WECOM_ENC` → rule V02 |
| Webhook WeChat | rule E02/E09 khớp URL `qyapi.weixin.qq.com` |
| Obfuscator | B01 bắt đúng `TUSI-Obfuscator ... t.me/KLEE_TUSI` |
| Verdict | 🚨 MALICIOUS (31) — khớp kết luận thủ công |
| Thời gian | 22.8s (sau khi fix 2 bug hiệu năng, xem dưới) |

**Synthetic**:

| Sample | Verdict kỳ vọng | Kết quả |
|---|---|---|
| README.txt vô hại | CLEAN | ✅ CLEAN (0) |
| evil.sh (rm -rf /, dd, mkfs, webhook, shadow, cron) | MALICIOUS | 🚨 MALICIOUS (60) — đủ 3 critical |
| hidden.sh (payload base64 → shadow + Discord webhook) | MALICIOUS | 🚨 MALICIOUS (23) — decode trúng |
| android-spy.smali (accessibility + SMS + ngân hàng VN + telegram token) | MALICIOUS | 🚨 MALICIOUS (20) — K01/K04/K05/E10 |
| ransom.bat (vssadmin + wevtutil + .locked + ví BTC) | MALICIOUS | 🚨 MALICIOUS (18) — D20 x3 critical |
| shell.php (eval($_POST) + c99shell) | MALICIOUS | 🚨 MALICIOUS (15) — W01 x2 critical |
| installer.sh hợp lệ (apt/curl/whoami) | REVIEW thấp | 🤔 REVIEW (3) — không FP lên cao |

**Malware-lab mô phỏng** (tự chế để test end-to-end, gồm file tái tạo cấu trúc 3 tầng của sample thật):

| Sample | Kỹ thuật | Verdict peel |
|---|---|---|
| brick-fake.sh (4.7MB) | tái tạo real-sample: gzexe → script (octal webhook) → `__ARCHIVE_BELOW__` → gzip → ELF 8.5MB nhúng | bóc đủ 3 tầng + 1 ELF; ⚠️ SUSPICIOUS (13) — đúng vì ELF nhúng là binary vô hại, chỉ có webhook+su đáng ngờ |
| double-encoded.sh | payload gzip → base64, 1 dòng nhìn vô hại | decode trọn: 🚨 MALICIOUS (33) — reverse shell×2, `/etc/shadow`, SSH key, upload |
| ransom.ps1 | PowerShell ransomware: shadow copy + Run key + `-enc -hidden` | 🚨 MALICIOUS (22) — D20×3 critical |
| backdoor-installer.sh | trộm SSH key + persistence 3 lớp | 🚨 MALICIOUS (36) — 7 findings |
| reverse-shell.sh | `nc -e` + `/dev/tcp` + socat | 🚨 MALICIOUS (10) — X06×3 critical |
| nginx-setup.sh | installer hợp lệ | 🤔 REVIEW (6) — FP thấp |

**Bug hiệu năng đã bắt và sửa trong quá trình test thật** (giá trị của việc test trên sample thật):

1. `replaceAll` tự viết với replacement chứa ký tự cần tìm (`"|" → "\\|"`) → **vòng lặp vô hạn nhân chuỗi** trong render report — 10 phút CPU. Fix: `strings.ReplaceAll` chuẩn.
2. Carve ELF nhúng không validate header → magic giả trong binary 20MB tạo artifact rác → cây quét nổ. Fix: `elf.NewFile` validate + dedupe theo SHA256 + cap hits.

## 9. Giới hạn & cảnh báo

- **Tĩnh thuần** — malware cần C2 online mới lộ hành vi (DGA, handshake mã hóa) sẽ không thấy; peel là lớp triage nhanh, không thay thế sandbox động.
- 7z/xz/rar/UPX unpacked — stdlib Go không có decoder; tool cắt artifact + ghi chú để xử lý tay.
- Phân tích binary là **strings-based** — code obfuscate kỹ (mã hóa chuỗi runtime) có thể qua mắt regex; chữ ký obfuscator/entropy là mạng lưới phụ.
- Rule pattern cố tình thận trọng để giảm FP → có thể miss biến thể lạ. Muốn tăng nhạy: thêm rule vào `rules.go` (mảng Go, 5 dòng/rule).
- **Không chạy peel trong thư mục có quyền thực thi tự động** — các artifact layers/ là *mã độc thật đã bóc ra*, đừng double-click. Giữ nguyên tắc: xem bằng text editor, không mở bằng OS mặc định.

---

*peel — ra đời từ việc phải phân tích tay một file "brick" 3 tầng nén; giờ máy làm hộ phần cơ bắp, người chỉ đọc verdict.*
Cố ý để curl\|sh, whoami... chỉ đạt medium/low để giảm false positive với installer hợp lệ — script cài đặt bình thường thường dừng ở REVIEW.

## 8. Đã kiểm chứng

Sample thật (`real-sample.sh` — Magisk module giả, đã phân tích tay trước đó):
- Chuỗi bóc: gzexe @955 → payload.sh → `__ARCHIVE_BELOW__` → gzip → ELF 20MB → 2 ELF nhúng bên trong — khớp 100% phân tích tay
- Decode octal: bắt được chuỗi `WECOM_ENC` → rule V02
- Webhook WeChat: rule E02/E09 khớp URL `qyapi.weixin.qq.com`
- Obfuscator: B01 bắt đúng `TUSI-Obfuscator ... t.me/KLEE_TUSI`
- Verdict: 🚨 MALICIOUS (31) — khớp kết luận thủ công
- Thời gian: 22.8s (sau khi fix 2 bug hiệu năng, xem dưới)

Synthetic:
- `README.txt` vô hại | Expected: CLEAN | Result: ✅ CLEAN (0)
- `evil.sh` (rm -rf /, dd, mkfs, webhook, shadow, cron) | Expected: MALICIOUS | Result: 🚨 MALICIOUS (60) — đủ 3 critical
- `hidden.sh` (payload base64 → shadow + Discord webhook) | Expected: MALICIOUS | Result: 🚨 MALICIOUS (23) — decode trúng
- `android-spy.smali` (accessibility + SMS + ngân hàng VN + telegram token) | Expected: MALICIOUS | Result: 🚨 MALICIOUS (20) — K01/K04/K05/E10
- `ransom.bat` (vssadmin + wevtutil + .locked + ví BTC) | Expected: MALICIOUS | Result: 🚨 MALICIOUS (18) — D20 x3 critical
- `shell.php` (eval($_POST) + c99shell) | Expected: MALICIOUS | Result: 🚨 MALICIOUS (15) — W01 x2 critical
- `installer.sh` hợp lệ (apt/curl/whoami) | Expected: REVIEW thấp | Result: 🤔 REVIEW (3) — không FP lên cao

## 9. Giới hạn & cảnh báo

- Tĩnh thuần — malware cần C2 online mới lộ hành vi (DGA, handshake mã hóa) sẽ không thấy; peel là lớp triage nhanh, không thay thế sandbox động.
- RAR có mật khẩu — `nwaples/rardecode` không hỗ trợ RAR mã hóa, peel sẽ fallback sang carve.
- Phân tích binary là strings-based — code obfuscate kỹ (mã hóa chuỗi runtime) có thể qua mắt regex; chữ ký obfuscator/entropy là mạng lưới phụ.
- Rule pattern cố tình thận trọng để giảm FP → có thể miss biến thể lạ. Muốn tăng nhạy: thêm rule vào `~/.peel/rules/` (YAML, 6 dòng/rule, không cần build lại).
- Không chạy peel trong thư mục có quyền thực thi tự động — các artifact `layers/` là mã độc thật đã bóc ra, đừng double-click. Giữ nguyên tắc: xem bằng text editor, không mở bằng OS mặc định.

---

peel — ra đời từ việc phải phân tích tay một file "brick" 3 tầng nén; giờ máy làm hộ phần cơ bắp, người chỉ đọc verdict.
