package main

import "regexp"

// Bảng rule tĩnh — "não" của peel. Không AI: từng rule là một signature
// regex + mức độ. Gom nhóm theo MITRE-style: destructive (phá hoại),
// persistence (trụ lại), exfiltration (đánh cắp dữ liệu), execution
// (tải & chạy), credential (trộm thông tin đăng nhập), recon (dò máy),
// evasion (né phân tích), miner (đào coin), info (thông tin chung).
var Rules = []Rule{
	// ─── DESTRUCTIVE: phá hoại dữ liệu/thiết bị ───
	{ID: "D01", Name: "rm -rf đè lên /, ~, .. hoặc *", Category: "destructive", Severity: "critical",
		Pattern: `rm\s+(-\S+\s+)*-[a-zA-Z]*[rRf][a-zA-Z]*\s+(/(\s|$)|~(\s|$)|\.\.(\s|$)|\*|/\*(\s|$)|\$HOME(\s|$))`,
		Desc:    "Xóa đệ quy thư mục gốc/home — mất dữ liệu toàn bộ."},
	{ID: "D02", Name: "Định dạng filesystem (mkfs)", Category: "destructive", Severity: "critical",
		Pattern: `mkfs(\.[a-z0-9]+)?\s`, Desc: "Tạo lại filesystem = xóa sạch phân vùng."},
	{ID: "D03", Name: "dd ghi trực tiếp thiết bị lưu trữ", Category: "destructive", Severity: "critical",
		Pattern: `dd\s+[^|;&\n]*\bof=/dev/(sd|hd|nvme|mmcblk|block/|disk/|mapper/)`,
		Desc:    "Ghi raw vào đĩa/phân vùng — phá hủy dữ liệu ở mức block."},
	{ID: "D04", Name: "Ghi đè thiết bị block bằng redirect", Category: "destructive", Severity: "critical",
		Pattern: `>\s*/dev/(sd[a-z]|hd[a-z]|nvme[0-9]|mmcblk[0-9])`, Desc: "Đổ dữ liệu đè lên thiết bị đĩa."},
	{ID: "D05", Name: "Xóa dữ liệu cấp block (blkdiscard/wipefs/shred)", Category: "destructive", Severity: "critical",
		Pattern: `blkdiscard|wipefs\s|shred\s+/dev`, Desc: "Secure-erase/xóa vĩnh viễn vùng lưu trữ."},
	{ID: "D06", Name: "Ghi flash NAND/NOR", Category: "destructive", Severity: "critical",
		Pattern: `flash_erase|nandwrite|flashcp`, Desc: "Flash thẳng bộ nhớ NAND/NOR — brick thiết bị nhúng."},
	{ID: "D07", Name: "Flash phân vùng Android theo by-name", Category: "destructive", Severity: "critical",
		Pattern: `dd\s+[^|;&\n]*of=[^|;&\n]*by-name/(boot|recovery|system|userdata|modem|efs|persist|logo|preloader)`,
		Desc:    "Ghi đè phân vùng boot/recovery/system — brick Android."},
	{ID: "D08", Name: "fastboot flash/oem", Category: "destructive", Severity: "critical",
		Pattern: `fastboot\s+(flash|oem|flashall)`, Desc: "Flash firmware từ fastboot."},
	{ID: "D09", Name: "Phá hoại kiểu Windows (del/format/cipher)", Category: "destructive", Severity: "critical",
		Pattern: `(?i)del\s+/[fsq][^\n]*[a-z]:\\|rmdir\s+/s\s+/q|cipher\s+/w|format\s+[a-z]:\s`,
		Desc:    "Xóa/format ổ đĩa Windows."},
	{ID: "D11", Name: "Fork bomb", Category: "destructive", Severity: "critical",
		Pattern: `\:\(\)\{\s*:\|:&\s*\};:`, Desc: "Sinh tiến trình vô hạn làm treo máy."},
	{ID: "D14", Name: "Ghi bộ nhớ kernel (/dev/mem)", Category: "destructive", Severity: "critical",
		Pattern: `>\s*/dev/(mem|kmem)`, Desc: "Ghi thẳng RAM kernel — rootkit/panic."},
	{ID: "D12", Name: "Tắt máy/khởi động lại ép", Category: "destructive", Severity: "medium",
		Pattern: `shutdown\s+(-h|-r|/r|/s|now)|reboot\s+-f|init\s+[06]\b|halt\s+-f`, Desc: "Ngắt hoạt động hệ thống."},
	{ID: "D16", Name: "chmod 777 lên /", Category: "destructive", Severity: "medium",
		Pattern: `chmod\s+(-R\s+)?777\s+/`, Desc: "Mở quyền ghi toàn hệ thống."},

	// ─── PERSISTENCE: trụ lại sau khi khởi động ───
	{ID: "P01", Name: "Cài cron job", Category: "persistence", Severity: "high",
		Pattern: `crontab\s+-|/etc/cron\.|/var/spool/cron|/etc/crontab`, Desc: "Chạy lại mã định kỳ."},
	{ID: "P02", Name: "Cài service/init (systemd, rc.local)", Category: "persistence", Severity: "high",
		Pattern: `systemctl\s+enable|/etc/systemd/system/[^\n]*\.service|/etc/rc\.local|/etc/init\.d/|update-rc\.d|chkconfig\s+--add`,
		Desc:    "Đăng ký khởi động cùng hệ thống."},
	{ID: "P03", Name: "Registry Run key (Windows)", Category: "persistence", Severity: "high",
		Pattern: `(?i)reg\s+add[^\n]*\\Run|CurrentVersion\\Run`, Desc: "Tự chạy khi user đăng nhập."},
	{ID: "P04", Name: "schtasks tạo task", Category: "persistence", Severity: "high",
		Pattern: `schtasks\s+/create`, Desc: "Lịch task Windows."},
	{ID: "P05", Name: "Ghi vào shell profile", Category: "persistence", Severity: "high",
		Pattern: `(>>|>|tee\s+-a)\s*[^;\n]*\.(bashrc|profile|zshrc|bash_profile)|/etc/profile\.d/`,
		Desc:    "Chèn lệnh vào file khởi động shell."},
	{ID: "P06", Name: "Chèn SSH authorized_keys", Category: "persistence", Severity: "high",
		Pattern: `authorized_keys`, Desc: "Cấp SSH cho attacker bằng key."},
	{ID: "P07", Name: "Persistence Magisk/KernelSU/APatch (Android)", Category: "persistence", Severity: "high",
		Pattern: `/data/adb/modules|/data/adb/service\.d`, Desc: "Cài module root tự chạy khi boot — thấy ở sample thực tế."},
	{ID: "P08", Name: "macOS LaunchAgents", Category: "persistence", Severity: "high",
		Pattern: `LaunchAgents|launchctl\s+load`, Desc: "Tự chạy trên macOS."},
	{ID: "P09", Name: "Ghi đè /etc/passwd", Category: "persistence", Severity: "medium",
		Pattern: `/etc/passwd[^\n]*(>>|>|tee)`, Desc: "Thêm account trái phép."},

	// ─── EXFILTRATION: đánh cắp & đẩy dữ liệu ra ngoài ───
	{ID: "E01", Name: "Discord webhook", Category: "exfiltration", Severity: "high",
		Pattern: `discord(app)?\.com/api/webhooks/`, Desc: "Kênh trộm dữ liệu phổ biến."},
	{ID: "E02", Name: "Webhook WeCom (WeChat Work)", Category: "exfiltration", Severity: "high",
		Pattern: `qyapi\.weixin\.qq\.com`, Desc: "Kênh exfil sang Trung Quốc — thấy ở sample thực tế."},
	{ID: "E03", Name: "Telegram bot API", Category: "exfiltration", Severity: "high",
		Pattern: `api\.telegram\.org/bot`, Desc: "Kênh C2/exfil qua Telegram."},
	{ID: "E04", Name: "curl upload file (multipart/-T)", Category: "exfiltration", Severity: "high",
		Pattern: `curl\s+[^|;&\n]*(-F\s+|--form|--upload-file|-T\s+)[^|;&\n]*@`,
		Desc:    "Upload file cục bộ lên server ngoài."},
	{ID: "E05", Name: "wget --post-file", Category: "exfiltration", Severity: "high",
		Pattern: `wget\s+[^|;&\n]*--post-file`, Desc: "Đẩy file qua POST."},
	{ID: "E06", Name: "Dịch vụ upload ẩn danh", Category: "exfiltration", Severity: "high",
		Pattern: `transfer\.sh|file\.io|anonfiles\.com|0x0\.st|termbin|pastebin\.com/api`, Desc: "Nơi nhận dữ liệu trộm."},
	{ID: "E07", Name: "Nén dữ liệu rồi đẩy qua mạng", Category: "exfiltration", Severity: "high",
		Pattern: `(tar|zip|7z)\s+[^|;&\n]*\|\s*(curl|wget|nc\s)`, Desc: "Đóng gói thư mục rồi gửi đi."},
	{ID: "E08", Name: "Đẩy biến môi trường ra ngoài", Category: "exfiltration", Severity: "high",
		Pattern: `(env|printenv)\s*\|\s*(curl|wget|nc\b)`, Desc: "Trộm secret/credential trong env."},
	{ID: "E09", Name: "Gửi file vào webhook nhóm", Category: "exfiltration", Severity: "high",
		Pattern: `webhook/send\?key=|upload_media`, Desc: "Upload media qua webhook bot — thấy ở sample thực tế."},

	// ─── EXECUTION: tải & thực thi ───
	{ID: "X01", Name: "curl/wget | sh (tải chạy ngay)", Category: "execution", Severity: "medium",
		Pattern: `(curl|wget)\s+[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b`, Desc: "Chuỗi tải-và-chạy — cũng gặp trong installer hợp lệ."},
	{ID: "X02", Name: "PowerShell đánh obfuscation (IEX/-enc/hidden)", Category: "execution", Severity: "high",
		Pattern: `(?i)invoke-expression|iex\s*\(\s*(new-object|invoke-webrequest|iwr\b)|powershell[^\n]*-enc(odedcommand)?\s|powershell[^\n]*-w\s+hidden|powershell[^\n]*-nop\b`,
		Desc:    "Kỹ thuật thực thi che giấu của Windows."},
	{ID: "X03", Name: "LOLBins tải & chạy (certutil/bitsadmin/mshta)", Category: "execution", Severity: "high",
		Pattern: `certutil\s+(-urlcache|-decode)|bitsadmin\s+/transfer|mshta\s+http|regsvr32[^\n]*http|rundll32[^\n]*javascript`,
		Desc:    "Dùng binary hệ thống để tải/thực thi lén."},
	{ID: "X04", Name: "Giải mã rồi thực thi (base64|openssl → sh)", Category: "execution", Severity: "high",
		Pattern: `base64\s+(-d|--decode)[^|;\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|openssl\s+enc\s+[^|;\n]*\|\s*sh\b`,
		Desc:    "Payload mã hóa chạy trực tiếp."},
	{ID: "X05", Name: "Python eval/exec bọc decode", Category: "execution", Severity: "high",
		Pattern: `eval\s*\(\s*(__import__|compile|base64)|exec\s*\(\s*(base64|compile\(|__import__)`, Desc: "Chạy code sinh động."},
	{ID: "X06", Name: "Reverse shell (nc -e / bash /dev/tcp / socat)", Category: "execution", Severity: "critical",
		Pattern: `nc\s+-e\s|bash\s+-i\s+>&|socat\s+[^|;&\n]*EXEC:`, Desc: "Mở shell về máy attacker — cờ đỏ số 1 của triage."},
	{ID: "X07", Name: "chmod +x rồi chạy ngay", Category: "execution", Severity: "medium",
		Pattern: `chmod\s+\+x\s+[^;&\n]*&&\s*\./`, Desc: "Chuỗi cấp quyền-thực thi."},
	{ID: "X08", Name: "python -c import socket/subprocess", Category: "execution", Severity: "medium",
		Pattern: `python[23]?\s+-c\s+['"]?import\s+(socket|os\.system|subprocess)`, Desc: "One-liner hệ thống."},
	{ID: "X10", Name: "node -e spawn process", Category: "execution", Severity: "medium",
		Pattern: `node\s+-e\s+['"]?require\(['"]child_process`, Desc: "Node spawn lệnh hệ thống."},
	{ID: "X12", Name: "su -c / sudo chay", Category: "execution", Severity: "medium",
		Pattern: `su\s+-c\b`, Desc: "Chạy lệnh với quyền root — sample thực tế dùng để tự su."},

	// ─── CREDENTIAL: trộm thông tin đăng nhập ───
	{ID: "C01", Name: "Đọc /etc/shadow", Category: "credential", Severity: "high",
		Pattern: `/etc/shadow`, Desc: "File hash mật khẩu Linux."},
	{ID: "C02", Name: "SSH private key", Category: "credential", Severity: "high",
		Pattern: `id_rsa|id_ed25519|\.ssh/id_`, Desc: "Trộm key SSH."},
	{ID: "C03", Name: "Cookie/password trình duyệt", Category: "credential", Severity: "high",
		Pattern: `(?i)cookies\.sqlite|login\s+data|web\s+data|%appdata%[^;\n]*(chrome|firefox|opera|edge)`,
		Desc:    "Trộm phiên đăng nhập."},
	{ID: "C04", Name: "Dump credential Windows (mimikatz/lsass)", Category: "credential", Severity: "high",
		Pattern: `(?i)mimikatz|lsass\.dmp|secretsdump|procdump\s+(-ma|-mm)\s+lsass`, Desc: "Trích xuất mật khẩu Windows."},
	{ID: "C05", Name: "Keylogger API", Category: "credential", Severity: "high",
		Pattern: `(?i)GetAsyncKeyState|SetWindowsHookEx\s*\(\s*WH_KEYBOARD`, Desc: "Ghi phím người dùng."},

	// ─── RECON: dò thăm máy ───
	{ID: "R01", Name: "Thu thập thông tin hệ thống", Category: "recon", Severity: "medium",
		Pattern: `whoami\b|uname\s+-a|systeminfo|getprop\s+ro\.|dumpsys\s+window|ip\s+addr\b|ifconfig\b|netstat\s+-an|wmic\s+\w+\s+get`,
		Desc:    "Xác định thiết bị/phiên bản để chọn attack tiếp theo."},
	{ID: "R02", Name: "Dò cấu hình phần cứng", Category: "recon", Severity: "medium",
		Pattern: `cat\s+/proc/(cpuinfo|meminfo)|lscpu\b|nproc\b`, Desc: "Xem CPU/RAM (chọn miner/phần mềm phù hợp)."},

	// ─── EVASION: né phân tích ───
	{ID: "V01", Name: "Giải mã nội tuyến (base64/openssl)", Category: "evasion", Severity: "medium",
		Pattern: `base64\s+(-d|--decode)|openssl\s+enc\s+(-d|-aes)`, Desc: "Payload giấu trong mã hóa."},
	{ID: "V02", Name: "Chuỗi octal obfuscation", Category: "evasion", Severity: "medium",
		Pattern: `\\0[0-7]{3}(\s*\\0[0-7]{3}){2,}`, Desc: "Giấu chuỗi bằng escape bát phân - kỹ thuật của sample thực tế."},
	{ID: "V05", Name: "Chuỗi hex escape obfuscation", Category: "evasion", Severity: "medium",
		Pattern: `\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){2,}`, Desc: "Giấu chuỗi bằng escape hex."},
	{ID: "V03", Name: "Chống debug/analysis", Category: "evasion", Severity: "high",
		Pattern: `ptrace\s*\(\s*PTRACE_TRACEME|TracerPid|IsDebuggerPresent|CheckRemoteDebuggerPresent`, Desc: "Tự hủy khi bị soi."},
	{ID: "V04", Name: "Xóa dấu vết shell", Category: "evasion", Severity: "medium",
		Pattern: `unset\s+HISTFILE|history\s+-c|\.bash_history`, Desc: "Che hoạt động."},
	{ID: "V07", Name: "Beacon check IP ngoài", Category: "evasion", Severity: "medium",
		Pattern: `curl\s+[^|;\n]*(ifconfig\.me|ipinfo\.io|ip-api\.com|icanhazip|checkip)`, Desc: "Xác nhận online trước khi đánh."},

	// ─── MINER ───
	{ID: "M01", Name: "Mining pool / XMRig", Category: "miner", Severity: "high",
		Pattern: `stratum\+(tcp|ssl)://|xmrig|minerd\b|cpuminer|cryptonight|randomx|nicehash|moneroocean`,
		Desc:    "Đào coin chiếm CPU/GPU."},

	// ─── BINARY-ONLY: nhận diện qua strings của binary ───
	{ID: "B01", Name: "Chữ ký obfuscator binary", Category: "evasion", Severity: "high",
		Pattern: `TUSI-Obfuscator|Obfuscator-LLVM|-mllvm\s+-sub|Hikari`,
		Desc:    "Binary được làm nhiễu chủ ý — thấy ở sample thực tế (TUSI, Telegram KLEE_TUSI)."},
	{ID: "B02", Name: "Packed bằng UPX", Category: "evasion", Severity: "medium",
		Pattern: `UPX!`, Desc: "Nén để né antivirus."},
	{ID: "B03", Name: "Chuỗi root toolkit (Magisk/KernelPatch)", Category: "execution", Severity: "medium",
		Pattern: `(?i)kernelpatch|superkey|magiskpolicy|/data/adb/apd`, Desc: "Công cụ root trong binary."},
	{ID: "B04", Name: "API injection Windows", Category: "execution", Severity: "high",
		Pattern: `CreateRemoteThread|WriteProcessMemory|VirtualAllocEx|NtUnmapViewOfSection|SetWindowsHookEx\s*\(\s*WH_KEYBOARD`,
		Desc:    "Tiêm code vào tiến trình khác."},
	{ID: "B05", Name: "Truy cập bộ nhớ tiến trình khác (Linux)", Category: "execution", Severity: "high",
		Pattern: `\bptrace\b|process_vm_readv|process_vm_writev`, Desc: "Hijack/debug tiến trình."},

	// ─── ANDROID BANKING / OTP TRỘM ───
	{ID: "K01", Name: "Abuse Accessibility Service (keylog/overlay)", Category: "credential", Severity: "high",
		Pattern: `BIND_ACCESSIBILITY_SERVICE|AccessibilityNodeInfo|onAccessibilityEvent`,
		Desc:    "Dùng accessibility đọc màn hình/ghi phím — kỹ thuật trộm OTP app ngân hàng."},
	{ID: "K02", Name: "Đọc OTP từ notification", Category: "credential", Severity: "high",
		Pattern: `NotificationListenerService|onNotificationPosted`, Desc: "Nghe notification đánh cắp mã OTP."},
	{ID: "K03", Name: "Overlay đè app / chụp màn hình", Category: "credential", Severity: "high",
		Pattern: `SYSTEM_ALERT_WINDOW|TYPE_APPLICATION_OVERLAY|createScreenCaptureIntent|MediaProjection`,
		Desc:    "Vẽ overlay đè app ngân hàng (phishing) hoặc thu hình màn hình."},
	{ID: "K04", Name: "Chặn/chuyển tiếp SMS", Category: "credential", Severity: "high",
		Pattern: `sendTextMessage|divideMessage|RECEIVE_SMS|Telephony\.Sms`, Desc: "Đọc/gửi SMS — trộm OTP."},
	{ID: "K05", Name: "Liệt kê app ngân hàng VN", Category: "recon", Severity: "high",
		Pattern: `(?i)vietcombank|vpbank|techcombank|mbbank|vietinbank|sacombank|agribank|tpbank`,
		Desc:    "Nhắc tên ngân hàng — nhắm trộm tài khoản (Vietcombank, VPBank, Techcombank...)."},
	{ID: "K06", Name: "Hook clipboard", Category: "credential", Severity: "medium",
		Pattern: `ClipboardManager|getPrimaryClip|setPrimaryClip`, Desc: "Đọc/ghi clipboard — trộm OTP, hijack địa chỉ ví."},
	{ID: "K07", Name: "Đọc danh bạ", Category: "recon", Severity: "medium",
		Pattern: `ContactsContract|READ_CONTACTS`, Desc: "Thu thập danh bạ để lây lan/lừa đảo."},
	{ID: "K08", Name: "Fingerprint thiết bị (IMEI/IMSI)", Category: "recon", Severity: "medium",
		Pattern: `getDeviceId|getImei\b|getSubscriberId|getSimSerialNumber`, Desc: "Định danh thiết bị nạn nhân."},
	{ID: "K09", Name: "Tải code động (DexClassLoader)", Category: "execution", Severity: "high",
		Pattern: `DexClassLoader|InMemoryDexClassLoader|PathClassLoader`, Desc: "Nạp payload từ runtime né antivirus."},
	{ID: "K10", Name: "Đặt chuyển hướng cuộc gọi", Category: "execution", Severity: "high",
		Pattern: `\*\*21\*|\*\*004\*|002\*\d+#`, Desc: "Mã USSD forward cuộc gọi tới số của attacker — mẹo lừa đảo."},
	{ID: "K11", Name: "Device Admin (chặn gỡ app)", Category: "persistence", Severity: "high",
		Pattern: `DeviceAdminReceiver|BIND_DEVICE_ADMIN`, Desc: "Khoá thiết bị/chặn gỡ — kèm khả năng lock màn hình từ xa."},
	{ID: "K12", Name: "Boot receiver (Android)", Category: "persistence", Severity: "medium",
		Pattern: `android\.intent\.action\.BOOT_COMPLETED`, Desc: "Chạy lại khi máy khởi động."},

	// ─── RANSOMWARE ───
	{ID: "D20", Name: "Xóa shadow copy (ransomware)", Category: "destructive", Severity: "critical",
		Pattern: `(?i)vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit[^\n]*recoveryenabled\s+no|wmic\s+shadowcopy\s+delete`,
		Desc:    "Xóa backup trước khi mã hóa — dấu hiệu ransomware kinh điển."},
	{ID: "D21", Name: "Chỉ dấu tống tiền", Category: "destructive", Severity: "high",
		Pattern: `(?i)\.(locked|encrypted|crypt)\b|README_FOR_DECRYPT|HOW_TO_DECRYPT|RESTORE_FILES`,
		Desc:    "Tên file/tệp hướng dẫn đòi tiền chuộc."},
	{ID: "D22", Name: "Xóa log sự kiện Windows", Category: "evasion", Severity: "medium",
		Pattern: `wevtutil\s+cl|Clear-EventLog`, Desc: "Xóa dấu vết hoạt động."},

	// ─── WEBSHELL ───
	{ID: "W01", Name: "Webshell PHP", Category: "execution", Severity: "critical",
		Pattern: `eval\s*\(\s*\$_(POST|REQUEST|GET)\[?|assert\s*\(\s*\$_(POST|REQUEST)|system\s*\(\s*\$_(GET|POST)`,
		Desc:    "Chạy lệnh hệ điều hành từ tham số HTTP."},
	{ID: "W02", Name: "Chữ ký webshell công khai", Category: "execution", Severity: "high",
		Pattern: `(?i)c99shell|r57shell|WSO-?2\.|FilesMan`, Desc: "Webshell nổi tiếng (c99/r57/WSO)."},

	// ─── EXFILTRATION thêm ───
	{ID: "E10", Name: "Telegram bot token", Category: "exfiltration", Severity: "high",
		Pattern: `[0-9]{8,10}:AA[a-zA-Z0-9_-]{33}`, Desc: "Token bot Telegram — kênh C2/exfil ẩn danh."},
	{ID: "C10", Name: "Địa chỉ ví crypto", Category: "info", Severity: "low",
		Pattern: `\bbc1[a-z0-9]{20,}\b|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|0x[a-fA-F0-9]{40}`,
		Desc:    "Chuỗi giống ví BTC/ETH — kết hợp rule clipboard để nhận hijack thanh toán."},

	// ─── EVASION thêm ───
	{ID: "V10", Name: "Check máy ảo/sandbox", Category: "evasion", Severity: "medium",
		Pattern: `(?i)vmtoolsd|VBoxService|virtualbox|qemu-ga|sandboxie|cuckoo|wireshark|x96dbg|procmon`,
		Desc:    "Phát hiện môi trường phân tích để né hoặc ngủ chờ."},

	// ─── INFO: presence chung ───
	{ID: "N01", Name: "Dùng công cụ mạng", Category: "info", Severity: "low",
		Pattern: `\b(curl|wget|netcat)\b`, Desc: "File có khả năng truy cập mạng."},
	{ID: "N02", Name: "Cấp quyền thực thi", Category: "info", Severity: "low",
		Pattern: `chmod\s+\+x`, Desc: "Chuẩn bị chạy binary/script."},
}

// Rule pseudo cho phát hiện ngoài regex (entropy, heuristic).
var ruleEntropy = Rule{ID: "X90", Name: "Vùng entropy cao (nén/mã hóa)", Category: "evasion",
	Severity: "medium", Desc: "Khối dữ liệu entropy > 7.5/8 bit — payload mã hóa hoặc packed."}

import (
	"fmt"
	"os"
	"regexp"
)

var Rules []Rule

var ruleEntropy = Rule{
	ID: "X90", Name: "Vùng entropy cao (nén/mã hóa)", Category: "evasion",
	Severity: "medium",
	Desc:     "Khối dữ liệu entropy > 7.5/8 bit — payload mã hóa hoặc packed.",
}

type compiledRule struct {
	Rule
	re *regexp.Regexp
}

var compiledRules []compiledRule

<<<<<<< HEAD
func init() {
	for _, r := range Rules {
		compiledRules = append(compiledRules, compiledRule{Rule: r, re: regexp.MustCompile(r.Pattern)})
=======
func initRules(customDirs []string) {
	var err error
	Rules, compiledRules, err = loadAllRules(customDirs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "[lỗi] tải rule:", err)
		os.Exit(1)
	}
	if len(Rules) == 0 {
		fmt.Fprintln(os.Stderr, "[warn] không tải được rule nào — kiểm tra thư mục rules/")
>>>>>>> fc74b5c (update rule yaml, goroutine + semaphore, decoder 7z, xz, rar)
	}
}

func ruleByID(id string) *Rule {
	for i := range Rules {
		if Rules[i].ID == id {
			return &Rules[i]
		}
	}
	return &ruleEntropy
}
