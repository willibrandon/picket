package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/template"

	"github.com/Masterminds/sprig/v3"
	"github.com/zricethezav/gitleaks/v8/report"
)

type inFinding struct {
	RuleID, Description                            string
	StartLine, EndLine, StartColumn, EndColumn     int
	Line, Match, Secret, File, SymlinkFile, Commit string
	Link                                           string
	Entropy                                        float64
	Author, Email, Date, Message                   string
	Tags                                           []string
	Fingerprint                                    string
	Required                                       int
	Decoded                                        bool
}

func main() {
	data, _ := os.ReadFile(os.Args[1])
	var ins []inFinding
	if err := json.Unmarshal(data, &ins); err != nil {
		panic(err)
	}
	makeFindings := func() []report.Finding {
	shared := map[string][]string{}
	findings := []report.Finding{}
	for _, in := range ins {
		tags := append([]string{}, in.Tags...)
		if !in.Decoded {
			key := in.RuleID + "\x00" + strings.Join(tags, "\x00")
			if s, ok := shared[key]; ok {
				tags = s
			} else {
				shared[key] = tags
			}
		} else {
			tags = append([]string{}, tags...)
		}
		f := report.Finding{RuleID: in.RuleID, Description: in.Description, StartLine: in.StartLine, EndLine: in.EndLine,
			StartColumn: in.StartColumn, EndColumn: in.EndColumn, Line: in.Line, Match: in.Match, Secret: in.Secret,
			File: in.File, SymlinkFile: in.SymlinkFile, Commit: in.Commit, Link: in.Link, Entropy: float32(in.Entropy),
			Author: in.Author, Email: in.Email, Date: in.Date, Message: in.Message, Tags: tags, Fingerprint: in.Fingerprint}
		if in.Required > 0 {
			var rf []*report.RequiredFinding
			for i := 0; i < in.Required; i++ {
				rf = append(rf, &report.RequiredFinding{RuleID: "aux"})
			}
			f.AddRequiredFindings(rf)
		}
		findings = append(findings, f)
	}
	return findings
	}
	funcMap := sprig.TxtFuncMap()
	delete(funcMap, "env")
	delete(funcMap, "expandenv")
	delete(funcMap, "getHostByName")
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for sc.Scan() {
		line := sc.Text()
		src, err := hex.DecodeString(line)
		if err != nil {
			panic(err)
		}
		t := template.New("custom").Funcs(funcMap)
		t, err = t.Parse(string(src))
		if err != nil {
			fmt.Fprintf(w, "%s\t\tP%s\n", line, hex.EncodeToString([]byte(err.Error())))
			continue
		}
		var buf bytes.Buffer
		func() {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("PANIC: %v", r)
				}
			}()
			err = t.Execute(&buf, makeFindings())
		}()
		e := ""
		if err != nil {
			e = "E" + hex.EncodeToString([]byte(err.Error()))
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", line, hex.EncodeToString(buf.Bytes()), e)
	}
}
