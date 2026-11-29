// peel — bóc lớp obfuscation & phân tích mã độc tĩnh.
// KHÔNG AI, KHÔNG thực thi sample: chỉ đọc, decode, viết artifact ra thư mục
// kết quả rồi quét bằng rule engine.
package main

// Rule: một signature tĩnh.
type Rule struct {
	ID       string // D01, P01, E01...
	Name     string
	Category string // destructive | persistence | exfiltration | execution | credential | recon | evasion | miner | info
	Severity string // critical | high | medium | low
	Pattern  string // RE2 regex
	Desc     string
}

// Finding: một phát hiện đã gộp (theo rule) trong toàn bộ sample.
type Finding struct {
	Rule     string   `json:"rule"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Severity string   `json:"severity"`
	Weight   int      `json:"weight"`
	Count    int      `json:"count"`
	Where    []string `json:"where"`
	Evidence []string `json:"evidence"`
}

// Layer: một lớp đã bóc được.
type Layer struct {
	Depth int    `json:"depth"`
	Kind  string `json:"kind"` // original | gzexe | gzip | bzip2 | zip | tar | base64 | octal | hex | ps-enc | carved-elf | carved-magic
	Note  string `json:"note,omitempty"`
	Path  string `json:"path,omitempty"`
	Size  int64  `json:"size,omitempty"`
	SHA   string `json:"sha256,omitempty"`
}

// Result: toàn bộ kết quả phân tích 1 file.
type Result struct {
	Input     string   `json:"input"`
	Size      int64    `json:"size_bytes"`
	SHA256    string   `json:"sha256"`
	FileType  string   `json:"file_type"`
	Layers    []Layer  `json:"layers"`
	Findings  []Finding `json:"findings"`
	Endpoints []string `json:"endpoints,omitempty"`
	Decoded   []string `json:"decoded,omitempty"`
	Notes     []string `json:"notes,omitempty"`
	Score     int      `json:"score"`
	Verdict   string   `json:"verdict"`

	byRule map[string]*Finding // nội bộ để gộp
}

func NewResult() *Result {
	return &Result{byRule: map[string]*Finding{}}
}

func trimMid(s string, max int) string {
	s = collapseSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max/2] + "…" + s[len(s)-max/2:]
}

func collapseSpace(s string) string {
	out := make([]byte, 0, len(s))
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\t' || c == '\r' {
			c = ' '
		}
		if c == ' ' && prevSpace {
			continue
		}
		prevSpace = c == ' '
		out = append(out, c)
	}
	return string(out)
}

func (r *Result) AddNote(s string) {
	r.Notes = append(r.Notes, s)
}

func (r *Result) AddDecoded(s string) {
	r.Decoded = append(r.Decoded, s)
}

// AddFinding gộp theo rule ID: đếm số lần xuất hiện, giữ vài evidence đầu.
func (r *Result) AddFinding(rule *Rule, where, evidence string) {
	f, ok := r.byRule[rule.ID]
	if !ok {
		f = &Finding{
			Rule:     rule.ID,
			Name:     rule.Name,
			Category: rule.Category,
			Severity: rule.Severity,
			Weight:   weightOf(rule.Severity),
		}
		r.byRule[rule.ID] = f
	}
	f.Count++
	if len(f.Evidence) < 3 {
		f.Evidence = append(f.Evidence, trimMid(evidence, 140))
	}
	if len(f.Where) < 3 {
		f.Where = append(f.Where, where)
	}
}

// Finalize tính score + verdict, sắp xếp findings theo trọng số.
func (r *Result) Finalize() {
	for _, f := range r.byRule {
		r.Findings = append(r.Findings, *f)
		r.Score += f.Weight
	}
	sortFindings(r.Findings)

	hasCritical := false
	for _, f := range r.Findings {
		if f.Severity == "critical" {
			hasCritical = true
			break
		}
	}
	switch {
	case hasCritical, r.Score >= 15:
		r.Verdict = "MALICIOUS"
	case r.Score >= 8:
		r.Verdict = "SUSPICIOUS"
	case r.Score >= 3:
		r.Verdict = "REVIEW"
	default:
		r.Verdict = "CLEAN"
	}
}

func sortFindings(fs []Finding) {
	// insertion sort giảm dần theo weight (danh sách nhỏ)
	for i := 1; i < len(fs); i++ {
		for j := i; j > 0 && fs[j].Weight > fs[j-1].Weight; j-- {
			fs[j], fs[j-1] = fs[j-1], fs[j]
		}
	}
}

func weightOf(sev string) int {
	switch sev {
	case "critical":
		return 10
	case "high":
		return 5
	case "medium":
		return 2
	default:
		return 1
	}
}
