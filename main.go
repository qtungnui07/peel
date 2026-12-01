// peel — CLI phân tích mã độc tĩnh: bóc lớp obfuscation rồi quét rule.
//
//	peel check <file|dir> [-o outdir] [-max-depth 10] [-max-size 200MB] [-q]
//	           [-rules-dir /path/to/custom/rules] [-workers N]
//
// Cam kết an toàn: KHÔNG thực thi sample, KHÔNG kết nối mạng, mọi thứ
// tách ra chỉ được ghi vào thư mục kết quả để xem tay.
package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const version = "peel 0.1.0"
	"sync"
	"time"
)

const version = "peel 0.1.1"

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "check":
			runCheck(os.Args[2:])
			return
		case "help", "-h", "--help":
			usage()
			return
		case "version":
			fmt.Println(version)
			return
		}
	}
	// mặc định: peel <file> = check
		case "rules":
			runListRules(os.Args[2:])
			return
		}
	}
	runCheck(os.Args[1:])
}

func usage() {
	fmt.Fprintln(os.Stderr, version+`
Cách dùng:
  peel check <file|dir> [-o outdir] [-max-depth 10] [-max-size 200MB] [-q]
  peel check <file|dir> [-o outdir] [-max-depth 10] [-max-size 200MB]
                        [-rules-dir /path] [-workers N] [-q]

  -o string        thư mục kết quả (mặc định ./peel-results)
  -max-depth int   số lớp bóc tối đa (mặc định 10)
  -max-size string cap mỗi artifact (mặc định 200MB)
  -q               im lặng, chỉ in kết quả

  -rules-dir string thư mục chứa rule YAML bổ sung (có thể dùng nhiều lần)
  -workers int     số goroutine quét song song khi check thư mục (mặc định = CPU)
  -q               im lặng, chỉ in kết quả

  peel rules       liệt kê tất cả rule đang được tải

Thêm rule mới (không cần build lại):
  Tạo file .yaml trong ~/.peel/rules/ hoặc dùng -rules-dir
  Format: xem rules/*.yaml trong source code

Cam kết: phân tích TĨNH — không chạy sample, không gọi mạng.
Kết quả: <outdir>/<tên>-<hash>/report.md + report.json + layers/`)
}

func runListRules(args []string) {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	var rulesDirs multiFlag
	fs.Var(&rulesDirs, "rules-dir", "thư mục rule YAML bổ sung")
	fs.Parse(args)

	initRules(rulesDirs)
	fmt.Printf("%-6s %-10s %-12s %s\n", "ID", "Severity", "Category", "Name")
	fmt.Println(strings.Repeat("─", 72))
	for _, r := range Rules {
		fmt.Printf("%-6s %-10s %-12s %s\n", r.ID, r.Severity, r.Category, r.Name)
	}
	fmt.Printf("\nTổng: %d rule\n", len(Rules))
}

func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	outRoot := fs.String("o", "peel-results", "thư mục kết quả")
	maxDepth := fs.Int("max-depth", 10, "số lớp bóc tối đa")
	maxSizeStr := fs.String("max-size", "200MB", "cap mỗi artifact (KB/MB/GB)")
	quiet := fs.Bool("q", false, "ít output")
	fs.Parse(args)
	workers := fs.Int("workers", runtime.NumCPU(), "số goroutine song song (khi check thư mục)")
	var rulesDirs multiFlag
	fs.Var(&rulesDirs, "rules-dir", "thư mục rule YAML bổ sung (có thể dùng nhiều lần)")
	fs.Parse(args)

	if fs.NArg() < 1 {
		usage()
		os.Exit(2)
	}
	maxSize := parseSize(*maxSizeStr)
	if maxSize <= 0 {
		fmt.Fprintln(os.Stderr, "-max-size không hợp lệ:", *maxSizeStr)
		os.Exit(2)
	}

	initRules(rulesDirs)

	target := fs.Arg(0)
	st, err := os.Stat(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "không mở được:", err)
		os.Exit(1)
	}

	var files []string
	if st.IsDir() {
		ents, _ := os.ReadDir(target)
		for _, e := range ents {
			if !e.IsDir() {
				files = append(files, filepath.Join(target, e.Name()))
			}
		}
		if len(files) == 0 {
			fmt.Fprintln(os.Stderr, "thư mục trống")
			os.Exit(1)
		}
	} else {
		files = []string{target}
	}

	for _, f := range files {
		analyzeOne(f, *outRoot, *maxDepth, maxSize, *quiet)
	}
}

const maxSampleRead = 64 << 20 // đọc sample vào RAM tối đa 64MB

func analyzeOne(path, outRoot string, maxDepth int, maxSize int64, quiet bool) {
	if len(files) == 1 {
		analyzeOne(files[0], *outRoot, *maxDepth, maxSize, *quiet, nil)
		return
	}

	n := *workers
	if n < 1 {
		n = 1
	}
	if n > len(files) {
		n = len(files)
	}

	jobs := make(chan string, len(files))
	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				analyzeOne(f, *outRoot, *maxDepth, maxSize, *quiet, &mu)
			}
		}()
	}
	wg.Wait()
}

const maxSampleRead = 64 << 20

func analyzeOne(path, outRoot string, maxDepth int, maxSize int64, quiet bool, mu *sync.Mutex) {
	st, err := os.Stat(path)
	if err != nil {
		return
	}
	abs, _ := filepath.Abs(path)

	// hash nguyên bản (stream, không load vào RAM)
	h := sha256.New()
	f, err := os.Open(path)
	if err != nil {
		return
	}
	io.Copy(h, f)
	f.Close()
	sum := fmt.Sprintf("%x", h.Sum(nil))
	sum8 := sum[:8]

	base := filepathBase(path)
	outDir := filepath.Join(outRoot, base+"-"+sum8)
	if err := os.MkdirAll(filepath.Join(outDir, "layers"), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "tạo thư mục kết quả lỗi:", err)
		os.Exit(1)
		return
	}

	// đọc sample vào RAM (in-memory pipeline)
	var data []byte
	var sizeNote string
	if st.Size() <= maxSampleRead {
		data, err = os.ReadFile(abs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "đọc file lỗi:", err)
			os.Exit(1)
			return
		}
	} else {
		data = make([]byte, 8<<20)
		f, _ := os.Open(abs)
		n, _ := io.ReadFull(f, data)
		f.Close()
		data = data[:n]
		sizeNote = fmt.Sprintf("file %dMB lớn hơn giới hạn RAM %dMB — chỉ phân tích %dMB đầu",
			st.Size()>>20, maxSampleRead>>20, len(data)>>20)
	}

	res := NewResult()
	res.Input = abs
	res.Size = st.Size()
	res.SHA256 = sum
	if sizeNote != "" {
		res.AddNote(sizeNote)
	}

	fmt.Printf("━━━ %s (%.1f KB, %s…) ━━━\n", base, float64(st.Size())/1024, sum8)

	// debug watchdog: kẹt quá 30s → dump stack + thoát (chỉ bật khi PEEL_DEBUG)
	if os.Getenv("PEEL_DEBUG") != "" {
		go func() {
			time.Sleep(30 * time.Second)
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			os.Stderr.Write(buf[:n])
			os.Exit(3)
		}()
	}

	p := NewPeeler(outDir, maxDepth, maxSize, res, quiet)
	p.Res.Layers = append(p.Res.Layers, Layer{Depth: 0, Kind: "original",
		Path: base, Size: st.Size(), SHA: sum})
	p.Process(base, data, 0)
	res.Finalize()

	if err := writeReport(res, outDir); err != nil {
		fmt.Fprintln(os.Stderr, "ghi báo cáo lỗi:", err)
		os.Exit(1)
	}

	badge := verdictBadge[res.Verdict]
	fmt.Printf("  → %s (score=%d)\n", badge, res.Score)
	for _, f := range res.Findings {
		fmt.Printf("     %s  %s %s x%d\n", sevBadge[f.Severity], f.Rule, f.Name, f.Count)
	}
	fmt.Printf("  → %s\n\n", outDir)
		return
	}

	// In kết quả (có mutex để tránh trộn log khi chạy song song)
	badge := verdictBadge[res.Verdict]
	var sb strings.Builder
	fmt.Fprintf(&sb, "━━━ %s (%.1f KB, %s…) ━━━\n", base, float64(st.Size())/1024, sum8)
	fmt.Fprintf(&sb, "  → %s (score=%d)\n", badge, res.Score)
	for _, f := range res.Findings {
		fmt.Fprintf(&sb, "     %s  %s %s x%d\n", sevBadge[f.Severity], f.Rule, f.Name, f.Count)
	}
	fmt.Fprintf(&sb, "  → %s\n\n", outDir)

	if mu != nil {
		mu.Lock()
		fmt.Print(sb.String())
		mu.Unlock()
	} else {
		fmt.Print(sb.String())
	}
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ", ") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func parseSize(s string) int64 {
	s = strings.ToUpper(strings.TrimSpace(s))
	mul := int64(1)
	switch {
	case strings.HasSuffix(s, "GB"):
		mul, s = 1<<30, strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "MB"):
		mul, s = 1<<20, strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "KB"):
		mul, s = 1<<10, strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}
	n := int64(0)
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return -1
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n * mul
}
