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

//go:embed rules/*.yaml
var embeddedRulesFS embed.FS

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

// loadAllRules đọc rule từ embed FS, ~/.peel/rules/ và các thư mục trong customDirs.
// Rule trùng ID ở nguồn sau sẽ ghi đè nguồn trước.
func loadAllRules(customDirs []string) ([]Rule, []compiledRule, error) {
	byID := map[string]Rule{}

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

	if home, err := os.UserHomeDir(); err == nil {
		userDir := filepath.Join(home, ".peel", "rules")
		if _, err := os.Stat(userDir); err == nil {
			customDirs = append([]string{userDir}, customDirs...)
		}
	}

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

	rules := make([]Rule, 0, len(byID))
	for _, r := range byID {
		rules = append(rules, r)
	}
	sortRulesByID(rules)

	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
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
			continue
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
	for i := 1; i < len(rules); i++ {
		for j := i; j > 0 && rules[j].ID < rules[j-1].ID; j-- {
			rules[j], rules[j-1] = rules[j-1], rules[j]
		}
	}
}
