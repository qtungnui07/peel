// Báo cáo: Markdown (cho người đọc) + JSON (cho máy xử lý tiếp).
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var verdictBadge = map[string]string{
	"MALICIOUS":  "🚨 MALICIOUS",
	"SUSPICIOUS": "⚠️ SUSPICIOUS",
	"REVIEW":     "🤔 REVIEW",
	"CLEAN":      "✅ CLEAN",
}

var sevBadge = map[string]string{
	"critical": "🚨 CRITICAL",
	"high":     "⚠️ HIGH",
	"medium":   "🔶 MEDIUM",
	"low":      "ℹ️ LOW",
}

func writeReport(res *Result, outDir string) error {
	md := renderMarkdown(res)
	if err := os.WriteFile(filepath.Join(outDir, "report.md"), []byte(md), 0o644); err != nil {
		return err
	}
	j, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "report.json"), append(j, '\n'), 0o644)
}

func renderMarkdown(res *Result) string {
	badge := verdictBadge[res.Verdict]
	if badge == "" {
		badge = res.Verdict
	}
	var b []byte
	w := func(format string, v ...interface{}) { b = append(b, fmt.Sprintf(format, v...)...) }

	w("# peel — báo cáo phân tích tĩnh\n\n")
	w("> Tool chạy **tĩnh 100%%**: không thực thi sample, không gọi mạng ngoài, không AI.\n\n")
	w("# Verdict: %s  (score = %d)\n\n", badge, res.Score)

	w("| Thuộc tính | Giá trị |\n|---|---|\n")
	w("| Input | `%s` |\n", res.Input)
	w("| Size | %.1f KB |\n", float64(res.Size)/1024)
	w("| SHA256 | `%s` |\n", res.SHA256)
	w("| Loại file | %s |\n\n", res.FileType)

	// layers
	w("## Chuỗi các lớp đã bóc\n\n")
	if len(res.Layers) == 0 {
		w("(không có lớp nào được tách — file phân tích nguyên bản)\n\n")
	} else {
		w("| Lớp | Loại | Ghi chú | Artifact | Size |\n|---|---|---|---|---|\n")
		for _, l := range res.Layers {
			note := l.Note
			if note == "" {
				note = "—"
			}
			w("| %d | %s | %s | `%s` | %.1f KB |\n", l.Depth, l.Kind, note, l.Path, float64(l.Size)/1024)
		}
		w("\n")
	}

	// findings theo mức độ
	if len(res.Findings) == 0 {
		w("## Phát hiện\n\nKhông rule nào khớp — không có chỉ dấu nguy hiểm đã biết.\n\n")
	} else {
		w("## Phát hiện\n\n")
		for _, sev := range []string{"critical", "high", "medium", "low"} {
			var group []Finding
			for _, f := range res.Findings {
				if f.Severity == sev {
					group = append(group, f)
				}
			}
			if len(group) == 0 {
				continue
			}
			w("### %s\n\n| Rule | Tên | Số lần | Bằng chứng |\n|---|---|---|---|\n", sevBadge[sev])
			for _, f := range group {
				ev := ""
				if len(f.Evidence) > 0 {
					ev = "`" + escapeMd(f.Evidence[0]) + "`"
					if len(f.Evidence) > 1 {
						ev += fmt.Sprintf(" (+%d)", len(f.Evidence)-1)
					}
				}
				where := ""
				if len(f.Where) > 0 {
					where = f.Where[0]
					if len(f.Where) > 1 {
						where += fmt.Sprintf(" (+%d)", len(f.Where)-1)
					}
				}
				w("| %s | %s | %d | %s |\n", f.Rule, f.Name, f.Count, ev)
				_ = where
			}
			w("\n")
		}
	}

	if len(res.Endpoints) > 0 {
		w("## Endpoint mạng tìm thấy\n\n")
		for _, e := range res.Endpoints {
			w("- `%s`\n", e)
		}
		w("\n")
	}
	if len(res.Decoded) > 0 {
		w("## Chuỗi đã giải mã\n\n")
		for _, d := range res.Decoded {
			w("- %s\n", escapeMd(d))
		}
		w("\n")
	}
	if len(res.Notes) > 0 {
		w("## Ghi chú\n\n")
		for _, n := range res.Notes {
			w("- %s\n", escapeMd(n))
		}
		w("\n")
	}
	return string(b)
}

func escapeMd(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 && c != '\t' {
			b.WriteByte(' ')
		} else {
			b.WriteByte(c)
		}
	}
	s = b.String()
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}
