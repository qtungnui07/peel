package main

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

func initRules(customDirs []string) {
	var err error
	Rules, compiledRules, err = loadAllRules(customDirs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "[lỗi] tải rule:", err)
		os.Exit(1)
	}
	if len(Rules) == 0 {
		fmt.Fprintln(os.Stderr, "[warn] không tải được rule nào — kiểm tra thư mục rules/")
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
