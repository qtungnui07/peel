// Analyzer: quét rule trên text/strings, decode chuỗi obfuscation,
// entropy, và metadata ELF/PE — toàn bộ bằng stdlib.
package main

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode/utf16"
)

// ─── quét rule ───

const maxLinesScan = 100000

func scanRulesText(label, text string, res *Result) {
	lines := strings.Split(text, "\n")
	if len(lines) > maxLinesScan {
		lines = lines[:maxLinesScan]
	}
	for i, line := range lines {
		for _, cr := range compiledRules {
			if cr.re.MatchString(line) {
				res.AddFinding(&cr.Rule, fmt.Sprintf("%s:L%d", label, i+1), line)
			}
		}
	}
}

func scanRulesStrings(label string, strs []string, res *Result) {
	for _, s := range strs {
		for _, cr := range compiledRules {
			if cr.re.MatchString(s) {
				res.AddFinding(&cr.Rule, label+" (strings)", s)
			}
		}
	}
}

// ─── endpoints ───

var (
	reURL = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+`)
	reIP  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

var noisyHost = []string{
	"w3.org", "schemas.", "apache.org", "gnu.org", "openssl.org",
	"kernel.org", "example.com", "ietf.org", "curl.se", "www.w3",
	"sourceforge", "debian.org", "ubuntu.com", "sqlite.org",
}

func extractEndpoints(text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimRight(s, ".,;:)\"'>]")
		if s == "" || seen[s] {
			return
		}
		low := strings.ToLower(s)
		for _, n := range noisyHost {
			if strings.Contains(low, n) {
				return
			}
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, u := range reURL.FindAllString(text, -1) {
		add(u)
	}
	for _, ip := range reIP.FindAllString(text, -1) {
		// bỏ IP đặc biệt gây nhiễu
		switch ip {
		case "0.0.0.0", "127.0.0.1", "255.255.255.255", "1.0.0.127":
		default:
			add(ip)
		}
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func mergeEndpoints(res *Result, more []string) {
	have := map[string]bool{}
	for _, e := range res.Endpoints {
		have[e] = true
	}
	for _, e := range more {
		if !have[e] && len(res.Endpoints) < 40 {
			have[e] = true
			res.Endpoints = append(res.Endpoints, e)
		}
	}
}

// ─── decode các lớp obfuscation trong text ───

var (
	reOctalRun = regexp.MustCompile(`(?:\\0?[0-7]{3}){4,}`)
	reHexRun   = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){4,}`)
	reB64Blob  = regexp.MustCompile(`[A-Za-z0-9+/=\n]{120,}`)
	rePSEnc    = regexp.MustCompile(`(?i)-(?:enc|ec|encodedcommand)\s+([A-Za-z0-9+/=]{40,})`)
)

// decodeTextLayers trả về map kind → các chuỗi đã decode.
func decodeTextLayers(text string) map[string][]string {
	out := map[string][]string{}

	// octal \0NNN (printf '%b') — kỹ thuật sample thực tế
	for _, run := range reOctalRun.FindAllString(text, 20) {
		if s := decodeOctalRun(run); len(s) >= 16 {
			out["octal"] = append(out["octal"], s)
		}
	}
	// hex \xNN
	for _, run := range reHexRun.FindAllString(text, 20) {
		if s := decodeHexRun(run); len(s) >= 16 {
			out["hex"] = append(out["hex"], s)
		}
	}
	// PowerShell -enc (base64 của UTF-16LE)
	for _, m := range rePSEnc.FindAllStringSubmatch(text, 10) {
		if b, err := base64.StdEncoding.DecodeString(m[1]); err == nil {
			s := utf16LEToString(b)
			if len(s) >= 16 {
				out["ps-enc"] = append(out["ps-enc"], s)
			}
		}
	}
	// base64 blob lớn (có thể là payload nén/đóng gói)
	for _, blob := range reB64Blob.FindAllString(text, 20) {
		clean := strings.ReplaceAll(blob, "\n", "")
		if len(clean) < 120 {
			continue
		}
		dec, ok := tryBase64(clean)
		if !ok || !decodedWorthIt(dec) {
			continue
		}
		out["base64"] = append(out["base64"], string(dec))
	}
	return out
}

// decodeOctalRun: bóc chuỗi \0NNN / \NNN liên tiếp.
func decodeOctalRun(run string) string {
	var buf []byte
	for i := 0; i < len(run); {
		if run[i] != '\\' {
			i++
			continue
		}
		j := i + 1
		if j >= len(run) {
			break
		}
		if run[j] == '0' && j+3 < len(run)+1 && j+3 <= len(run) {
			// dạng \0NNN (4 ký tự octal sau backslash)
			if j+3 <= len(run) && isOctal(run[j:j+4]) {
				buf = append(buf, octalVal(run[j:j+4]))
				i = j + 4
				continue
			}
		}
		// dạng \NNN
		k := j
		for k < len(run) && k-j < 3 && run[k] >= '0' && run[k] <= '7' {
			k++
		}
		if k > j {
			buf = append(buf, octalVal(run[j:k]))
			i = k
		} else {
			i = j
		}
	}
	return string(buf)
}

func isOctal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return len(s) > 0
}

func octalVal(s string) byte {
	v := 0
	for i := 0; i < len(s); i++ {
		v = v*8 + int(s[i]-'0')
	}
	if v > 255 {
		v = 255
	}
	return byte(v)
}

func decodeHexRun(run string) string {
	re := regexp.MustCompile(`\\x[0-9a-fA-F]{2}`)
	var buf []byte
	for _, pair := range re.FindAllString(run, -1) {
		b, err := hex.DecodeString(pair[2:])
		if err == nil {
			buf = append(buf, b...)
		}
	}
	return string(buf)
}

func utf16LEToString(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[i*2]) | uint16(b[i*2+1])<<8
	}
	return string(utf16.Decode(u))
}

func tryBase64(s string) ([]byte, bool) {
	if dec, err := base64.StdEncoding.DecodeString(s); err == nil {
		return dec, true
	}
	if dec, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return dec, true
	}
	return nil, false
}

// decodedWorthIt: loại blob decode ra toàn rác (hash hex chẳng hạn).
func decodedWorthIt(b []byte) bool {
	if len(b) < 16 {
		return false
	}
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b, 0x08}) ||
		bytes.HasPrefix(b, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(b, []byte{0x7f, 'E', 'L', 'F'}) ||
		bytes.HasPrefix(b, []byte("BZh")) {
		return true
	}
	if bytes.HasPrefix(b, []byte("#!")) ||
		bytes.HasPrefix(b, []byte("<?php")) ||
		bytes.HasPrefix(b, []byte("<?xml")) ||
		bytes.HasPrefix(b, []byte("import ")) ||
		bytes.HasPrefix(b, []byte("package ")) {
		return true
	}
	// text in được ≥ 60%
	printable := 0
	for _, c := range b[:min(len(b), 2048)] {
		if c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			printable++
		}
	}
	return float64(printable)/float64(min(len(b), 2048)) >= 0.6
}

// ─── text/binary detection + strings ───

func looksText(data []byte) bool {
	n := min(len(data), 8192)
	if n == 0 {
		return true
	}
	nuls := 0
	printable := 0
	for _, c := range data[:n] {
		if c == 0 {
			nuls++
		}
		if c == '\n' || c == '\t' || c == '\r' || (c >= 0x20 && c < 0x7f) || c >= 0x80 {
			printable++
		}
	}
	if nuls == 0 {
		return true // không NUL: coi là text
	}
	return float64(printable)/float64(n) >= 0.9 && float64(nuls)/float64(n) < 0.1
}

// extractStrings: ASCII + UTF-16LE strings (giống util strings của binutils).
func extractStrings(data []byte, minLen, maxCount int) []string {
	var out []string
	run := make([]byte, 0, 256)
	flush := func() {
		if len(run) >= minLen && len(out) < maxCount {
			out = append(out, string(run))
		}
		run = run[:0]
	}
	for _, c := range data {
		if c >= 0x20 && c < 0x7f {
			run = append(run, c)
		} else {
			flush()
		}
	}
	flush()

	// UTF-16LE: ký tự ASCII xen kẽ byte 0
	run = run[:0]
	for i := 0; i+1 < len(data); i += 2 {
		c := data[i]
		z := data[i+1]
		if z == 0 && c >= 0x20 && c < 0x7f {
			run = append(run, c)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// ─── entropy ───

func shannon(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	e := 0.0
	n := float64(len(b))
	for _, f := range freq {
		if f > 0 {
			p := float64(f) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

// entropyScan: entropy lớn nhất & trung bình theo block.
func entropyScan(data []byte, block int) (maxE, avgE float64) {
	n := 0
	sum := 0.0
	maxE = 0
	for i := 0; i+block <= len(data); i += block {
		e := shannon(data[i : i+block])
		if e > maxE {
			maxE = e
		}
		sum += e
		n++
	}
	if n > 0 {
		avgE = sum / float64(n)
	}
	return maxE, avgE
}

// ─── ELF / PE metadata (in-memory) ───

func describeELF(label string, data []byte) string {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return ""
	}
	defer f.Close()
	imports := 0
	if syms, err := f.DynamicSymbols(); err == nil {
		for _, s := range syms {
			if s.Section == elf.SHN_UNDEF && s.Name != "" {
				imports++
			}
		}
	}
	secs := 0
	for range f.Sections {
		secs++
	}
	return fmt.Sprintf("ELF: %s %s, PIE=%v, %d imports, %d sections (%s)",
		f.Machine.String(), f.Type.String(), f.Type == elf.ET_DYN, imports, secs, label)
}

func describePE(label string, data []byte) string {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return ""
	}
	defer f.Close()
	imports := 0
	if syms, err := f.ImportedSymbols(); err == nil {
		imports = len(syms)
	}
	return fmt.Sprintf("PE: machine=0x%x, %d sections, %d imported symbols (%s)",
		f.FileHeader.Machine, len(f.Sections), imports, label)
}

// filepathBase nhỏ để không import path/filepath lẫn lộn nơi khác.
func filepathBase(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' || p[i] == '\\' {
			return p[i+1:]
		}
	}
	return p
}
