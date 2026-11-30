// rules_loader.go — Tải rule từ file YAML (embed mặc định + custom từ ~/.peel/rules/)
//
// Format YAML mỗi file:
//
//	rules:
//	  - id: D01
//	    name: "..."
//	    category: destructive
//	    severity: critical
//	    pattern: '...'   # RE2 regex
//	    desc: "..."
//
// Ưu tiên tải: rule embed trước, sau đó load thêm từ:
//  1. Thư mục -rules-dir (flag CLI)
//  2. ~/.peel/rules/
//
// Rule custom có cùng ID sẽ GHI ĐÈ rule mặc định (cho phép override).
package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"gopkg.in/yaml.v3"
)

// ─── embed toàn bộ thư mục rules/ vào binary ───

//go:embed rules/*.yaml
var embeddedRulesFS embed.FS

// ruleFile: cấu trúc YAML mỗi file rule.
type ruleFile struct {
	Rules []ruleYAML `yaml:"rules"`
}

type ruleYAML struct {
	ID       string `yaml:"id"`
	Name     string `yaml:"name"`
	Category string `yaml:"category"`
	Severity string `yaml:"severity"`
	Pattern  string `yaml:"pattern"`
	Desc     string `yaml:"desc"`
}

// loadAllRules: tải rule từ embed + custom dirs, trả về (Rules, compiledRules).
// customDirs: danh sách thư mục bổ sung (--rules-dir). Rỗng = chỉ dùng embed + ~/.peel/rules/.
func loadAllRules(customDirs []string) ([]Rule, []compiledRule, error) {
	byID := map[string]Rule{} // dùng map để rule custom ghi đè mặc định

	// 1) Tải rule embed (bundled trong binary)
	err := fs.WalkDir(embeddedRulesFS, "rules", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".yaml" {
			return err
		}
		data, err := embeddedRulesFS.ReadFile(path)
		if err != nil {
			return fmt.Errorf("đọc embedded %s: %w", path, err)
		}
		return parseRuleFile(data, byID)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("tải rule embed: %w", err)
	}

	// 2) ~/.peel/rules/ (nếu tồn tại)
	if home, err := os.UserHomeDir(); err == nil {
		defaultCustomDir := filepath.Join(home, ".peel", "rules")
		if _, err := os.Stat(defaultCustomDir); err == nil {
			customDirs = append([]string{defaultCustomDir}, customDirs...)
		}
	}

	// 3) custom dirs từ CLI flag
	for _, dir := range customDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, nil, fmt.Errorf("đọc thư mục rule %s: %w", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return nil, nil, fmt.Errorf("đọc %s: %w", e.Name(), err)
			}
			if err := parseRuleFile(data, byID); err != nil {
				return nil, nil, fmt.Errorf("parse %s: %w", e.Name(), err)
			}
		}
	}

	// Map → slice (không đảm bảo thứ tự, nhưng sort theo ID cho ổn định)
	rules := make([]Rule, 0, len(byID))
	for _, r := range byID {
		rules = append(rules, r)
	}
	sortRulesByID(rules)

	// Compile regex
	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			// rule lỗi regex → warn và bỏ qua thay vì crash
			fmt.Fprintf(os.Stderr, "[warn] rule %s: pattern lỗi: %v\n", r.ID, err)
			continue
		}
		compiled = append(compiled, compiledRule{Rule: r, re: re})
	}

	return rules, compiled, nil
}

func parseRuleFile(data []byte, into map[string]Rule) error {
	var rf ruleFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return err
	}
	for _, yr := range rf.Rules {
		if yr.ID == "" || yr.Pattern == "" {
			continue // bỏ qua rule không đầy đủ
		}
		into[yr.ID] = Rule{
			ID:       yr.ID,
			Name:     yr.Name,
			Category: yr.Category,
			Severity: yr.Severity,
			Pattern:  yr.Pattern,
			Desc:     yr.Desc,
		}
	}
	return nil
}

func sortRulesByID(rules []Rule) {
	// insertion sort theo ID (danh sách nhỏ ~100 rule)
	for i := 1; i < len(rules); i++ {
		for j := i; j > 0 && rules[j].ID < rules[j-1].ID; j-- {
			rules[j], rules[j-1] = rules[j-1], rules[j]
		}
	}
}
