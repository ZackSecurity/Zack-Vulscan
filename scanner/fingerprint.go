// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"sync"

	"Zack-Vulscan-v2/util"
)

type AliveAsset struct {
	URL        string
	MatchedFPs []util.Fingerprint
	Response   *AssetResponse
	IsAlive    bool
	DeadReason string // populated when !IsAlive: "timeout", "refused", "dns", "invalid", "other"
	DeadError  string // raw error message for logging
}

type VulnResult struct {
	Asset        *AliveAsset
	TemplateName string
	Severity     string
	FileName     string
	RawRequest   string
	RawResponse  string
	RawRequests  []string
	RawResponses []string
}

type ScanProgress struct {
	Phase   string
	Current int
	Total   int
}

// CompileStats reports fingerprint-rule compilation results.
type CompileStats struct {
	Fingerprints             int
	Rules                    int
	InvalidRules             int
	InvalidRegex             int
	InvalidSamples           []string
	UnsupportedTerms         int
	UnsupportedFields        map[string]int
	FingerprintsWithoutRules int
	ShortBodyLiterals        int
}

func (s CompileStats) UnsupportedSummary() string {
	if len(s.UnsupportedFields) == 0 {
		return ""
	}
	keys := make([]string, 0, len(s.UnsupportedFields))
	for k := range s.UnsupportedFields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, s.UnsupportedFields[k]))
	}
	return strings.Join(parts, ", ")
}

type compiledFingerprint struct {
	original util.Fingerprint
	rules    []*compiledRule
}

type compiledRule struct {
	root ruleNode
}

// RuleSet is an immutable, precompiled fingerprint database shared by workers.
type RuleSet struct {
	fps   []compiledFingerprint
	ac    *acAutomaton
	stats CompileStats
}

func (rs *RuleSet) Stats() CompileStats { return rs.stats }

// CompileFingerprints parses every rule once and builds the body-literal
// prefilter used by the scan workers.
func CompileFingerprints(fps []util.Fingerprint) *RuleSet {
	sort.Slice(fps, func(i, j int) bool { return fps[i].Name < fps[j].Name })

	rs := &RuleSet{}
	rs.stats.Fingerprints = len(fps)
	rs.stats.UnsupportedFields = make(map[string]int)

	literalSet := make(map[string]bool)
	var allTerms []*termNode
	for _, fp := range fps {
		cf := compiledFingerprint{original: fp}
		for _, raw := range fp.Rules {
			rs.stats.Rules++
			compiled, err := compileRule(raw)
			if err != nil {
				rs.stats.InvalidRules++
				if len(rs.stats.InvalidSamples) < 10 {
					rs.stats.InvalidSamples = append(rs.stats.InvalidSamples, fp.Name+": "+raw)
				}
				continue
			}
			for field, n := range compiled.unsupported {
				rs.stats.UnsupportedTerms += n
				rs.stats.UnsupportedFields[field] += n
			}
			rs.stats.ShortBodyLiterals += compiled.shortBodyLiterals
			rs.stats.InvalidRegex += compiled.invalidRegex
			cf.rules = append(cf.rules, compiled.rule)
			allTerms = append(allTerms, compiled.terms...)
			for _, term := range compiled.terms {
				for _, lit := range term.prefilterLiterals {
					literalSet[lit] = true
				}
			}
		}
		if len(cf.rules) == 0 {
			rs.stats.FingerprintsWithoutRules++
			continue
		}
		rs.fps = append(rs.fps, cf)
	}
	rs.stats.InvalidSamples = append([]string(nil), rs.stats.InvalidSamples...)

	if len(literalSet) == 0 {
		return rs
	}
	patterns := make([]string, 0, len(literalSet))
	for lit := range literalSet {
		patterns = append(patterns, lit)
	}
	sort.Strings(patterns)
	ids := make(map[string]int, len(patterns))
	for i, p := range patterns {
		ids[p] = i
	}
	for _, term := range allTerms {
		for _, lit := range term.prefilterLiterals {
			if id, ok := ids[lit]; ok {
				term.prefilterIDs = append(term.prefilterIDs, id)
			}
		}
		if term.isBodyLiteral && len(term.prefilterIDs) == 1 {
			term.bodyLiteralID = term.prefilterIDs[0]
		}
	}
	rs.ac = newAC(patterns)
	return rs
}

type compiledRuleResult struct {
	rule              *compiledRule
	terms             []*termNode
	unsupported       map[string]int
	shortBodyLiterals int
	invalidRegex      int
}

func compileRule(raw string) (*compiledRuleResult, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty rule")
	}
	p := &ruleCompiler{s: raw}
	root, ok := p.parseOr()
	if !ok || root == nil {
		return nil, fmt.Errorf("parse error")
	}
	p.skipSpaces()
	if p.pos != len(p.s) {
		return nil, fmt.Errorf("trailing input")
	}
	return &compiledRuleResult{
		rule:              &compiledRule{root: root},
		terms:             p.terms,
		unsupported:       p.unsupported,
		shortBodyLiterals: p.shortBodyLiterals,
		invalidRegex:      p.invalidRegex,
	}, nil
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func intersectStrings(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	set := make(map[string]bool, len(a))
	for _, s := range a {
		set[s] = true
	}
	var out []string
	seen := make(map[string]bool)
	for _, s := range b {
		if set[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// ----------------------------------------------------------------------------
// Parsed rule AST
// ----------------------------------------------------------------------------

type ruleNode interface {
	eval(*evalCtx) bool
	// prefilter is a conservative necessary-condition check. A false result
	// means the node cannot match; unknown conditions return true.
	prefilter([]bool) bool
}

type andNode struct{ left, right ruleNode }

func (n *andNode) eval(ctx *evalCtx) bool { return n.left.eval(ctx) && n.right.eval(ctx) }
func (n *andNode) prefilter(present []bool) bool {
	return n.left.prefilter(present) && n.right.prefilter(present)
}

type orNode struct{ left, right ruleNode }

func (n *orNode) eval(ctx *evalCtx) bool { return n.left.eval(ctx) || n.right.eval(ctx) }
func (n *orNode) prefilter(present []bool) bool {
	return n.left.prefilter(present) || n.right.prefilter(present)
}

type termNode struct {
	field        string
	op           string
	value        string
	lowerValue   string
	re           *regexp.Regexp
	invalidRegex bool

	prefilterLiterals []string
	prefilterIDs      []int
	bodyLiteralID     int
	isBodyLiteral     bool
}

func (n *termNode) prefilter(present []bool) bool {
	for _, id := range n.prefilterIDs {
		if id < 0 || id >= len(present) || !present[id] {
			return false
		}
	}
	return true
}

func (n *termNode) eval(ctx *evalCtx) bool {
	switch n.op {
	case "!=":
		return !n.matchLiteral(ctx)
	case "!~=":
		if n.invalidRegex {
			return true
		}
		return !n.matchRegex(ctx)
	case "~=":
		if n.invalidRegex {
			return false
		}
		return n.matchRegex(ctx)
	default: // "=", "=="
		return n.matchLiteral(ctx)
	}
}

func (n *termNode) matchLiteral(ctx *evalCtx) bool {
	switch n.field {
	case "body":
		if n.bodyLiteralID >= 0 && ctx.present != nil {
			return n.bodyLiteralID < len(ctx.present) && ctx.present[n.bodyLiteralID]
		}
		return bytes.Contains(ctx.bodyLower, []byte(n.lowerValue))
	case "header", "banner":
		return ctx.headerContains(n.lowerValue)
	case "title":
		return strings.Contains(ctx.titleLower, n.lowerValue)
	case "server":
		return strings.Contains(ctx.serverLower, n.lowerValue)
	case "status":
		return ctx.statusStr == n.value
	case "icon_hash":
		return iconHashMatches(ctx.resp, n.value)
	case "cert":
		return ctx.certLower != "" && strings.Contains(ctx.certLower, n.lowerValue)
	default:
		h, ok := ctx.headersLower[n.field]
		if !ok {
			return false
		}
		return strings.Contains(h, n.lowerValue)
	}
}

func (n *termNode) matchRegex(ctx *evalCtx) bool {
	switch n.field {
	case "body":
		return n.re.MatchString(string(ctx.resp.Body))
	case "header", "banner":
		return ctx.headerRegexMatch(n.re)
	case "title":
		return n.re.MatchString(ctx.resp.Title)
	case "server":
		return n.re.MatchString(ctx.resp.Server)
	case "status":
		return n.re.MatchString(ctx.statusStr)
	case "icon_hash":
		return iconHashRegexMatches(ctx.resp, n.re)
	case "cert":
		return ctx.resp.CertInfo != "" && n.re.MatchString(ctx.resp.CertInfo)
	default:
		h, ok := ctx.resp.Headers[n.field]
		if !ok {
			return false
		}
		return n.re.MatchString(h)
	}
}

// ----------------------------------------------------------------------------
// Rule parser / compiler
// ----------------------------------------------------------------------------

var unsupportedRuleFields = map[string]bool{
	"protocol": true, "port": true, "path": true, "host-header": true,
	"body_hash": true, "cookie": true, "favicon": true, "hash": true,
	"md5": true, "sha256": true,
}

type ruleCompiler struct {
	s                 string
	pos               int
	unsupported       map[string]int
	shortBodyLiterals int
	invalidRegex      int
	terms             []*termNode
}

func (p *ruleCompiler) skipSpaces() {
	for p.pos < len(p.s) {
		switch p.s[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *ruleCompiler) parseOr() (ruleNode, bool) {
	left, ok := p.parseAnd()
	if !ok {
		return nil, false
	}
	for {
		p.skipSpaces()
		if !strings.HasPrefix(p.s[p.pos:], "||") {
			return left, true
		}
		p.pos += 2
		right, ok := p.parseAnd()
		if !ok {
			return nil, false
		}
		left = &orNode{left: left, right: right}
	}
}

func (p *ruleCompiler) parseAnd() (ruleNode, bool) {
	left, ok := p.parsePrimary()
	if !ok {
		return nil, false
	}
	for {
		p.skipSpaces()
		if !strings.HasPrefix(p.s[p.pos:], "&&") {
			return left, true
		}
		p.pos += 2
		right, ok := p.parsePrimary()
		if !ok {
			return nil, false
		}
		left = &andNode{left: left, right: right}
	}
}

func (p *ruleCompiler) parsePrimary() (ruleNode, bool) {
	p.skipSpaces()
	if p.pos >= len(p.s) {
		return nil, false
	}
	if p.s[p.pos] == '(' {
		p.pos++
		v, ok := p.parseOr()
		if !ok {
			return nil, false
		}
		p.skipSpaces()
		if p.pos >= len(p.s) || p.s[p.pos] != ')' {
			return nil, false
		}
		p.pos++
		return v, true
	}
	start := p.pos
	end, ok := p.scanTerm()
	if !ok || end <= start {
		return nil, false
	}
	expr := strings.TrimSpace(p.s[start:end])
	p.pos = end
	if expr == "" {
		return nil, false
	}
	return p.compileTerm(expr)
}

func (p *ruleCompiler) compileTerm(expr string) (ruleNode, bool) {
	field, op, value := findRuleOperator(expr)
	if field == "" || op == "" {
		return nil, false
	}
	field = strings.ToLower(strings.TrimSpace(field))
	if unsupportedRuleFields[field] {
		if p.unsupported == nil {
			p.unsupported = make(map[string]int)
		}
		p.unsupported[field]++
	}

	n := &termNode{field: field, op: op, bodyLiteralID: -1}
	if op == "~=" || op == "!~=" {
		pattern := unquoteRegex(value)
		re, err := regexp.Compile(pattern)
		if err != nil {
			n.invalidRegex = true
			p.invalidRegex++
		} else {
			n.re = re
			if op == "~=" && field == "body" {
				n.prefilterLiterals = regexRequiredLiterals(pattern)
			}
		}
		p.terms = append(p.terms, n)
		return n, true
	}

	n.value = unquoteLiteral(value)
	n.lowerValue = strings.ToLower(n.value)
	if field == "body" && (op == "=" || op == "==") && len(n.lowerValue) <= 5 {
		p.shortBodyLiterals++
	}
	if field == "body" && (op == "=" || op == "==") && n.lowerValue != "" {
		n.prefilterLiterals = []string{n.lowerValue}
		n.isBodyLiteral = true
	}
	p.terms = append(p.terms, n)
	return n, true
}

// regexRequiredLiterals returns ASCII literal strings that must appear in any
// match of the regex. It is conservative: uncertain structures yield no
// literals, which only disables the optimization.
func regexRequiredLiterals(pattern string) []string {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	raw := requiredLiterals(parsed)
	seen := make(map[string]bool)
	out := make([]string, 0, len(raw))
	for _, lit := range raw {
		if len(lit) < 3 || !isASCIILiteral(lit) {
			continue
		}
		lit = strings.ToLower(lit)
		if seen[lit] {
			continue
		}
		seen[lit] = true
		out = append(out, lit)
	}
	return out
}

func requiredLiterals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return requiredLiterals(re.Sub[0])
		}
		return nil
	case syntax.OpConcat:
		var out []string
		for _, sub := range re.Sub {
			out = append(out, requiredLiterals(sub)...)
		}
		return out
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return nil
		}
		common := requiredLiterals(re.Sub[0])
		for _, branch := range re.Sub[1:] {
			set := make(map[string]bool)
			for _, lit := range requiredLiterals(branch) {
				set[lit] = true
			}
			var keep []string
			for _, lit := range common {
				if set[lit] {
					keep = append(keep, lit)
				}
			}
			common = keep
			if len(common) == 0 {
				return nil
			}
		}
		return common
	default:
		return nil
	}
}

func isASCIILiteral(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r >= 128 || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// scanTerm returns the index at which the current term ends: an unquoted
// "&&", "||" or ")". It understands quoted values so matcher text such as
// regex groups or "||" inside a pattern does not split the term.
func (p *ruleCompiler) scanTerm() (int, bool) {
	i := p.pos
	quote := byte(0)
	for i < len(p.s) {
		ch := p.s[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' && i+1 < len(p.s) {
				i += 2
				continue
			}
			if ch == quote {
				quote = 0
			}
			i++
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
			i++
		case '~':
			j := i - 1
			for j >= 0 && (p.s[j] == ' ' || p.s[j] == '\t') {
				j--
			}
			if j >= 0 && p.s[j] == '=' {
				quote = '~'
			}
			i++
		case '&':
			if i+1 < len(p.s) && p.s[i+1] == '&' {
				return i, true
			}
			i++
		case '|':
			if i+1 < len(p.s) && p.s[i+1] == '|' {
				return i, true
			}
			i++
		case ')':
			return i, true
		default:
			i++
		}
	}
	if quote != 0 {
		return 0, false
	}
	return i, true
}

// ----------------------------------------------------------------------------
// Evaluation context
// ----------------------------------------------------------------------------

type evalCtx struct {
	resp        *AssetResponse
	bodyLower   []byte
	present     []bool
	titleLower  string
	serverLower string
	certLower   string
	statusStr   string

	headersLower      map[string]string
	headerValuesLower []string
	headerPairsLower  []string
	headerValuesOrig  []string
	headerPairsOrig   []string
}

func newEvalContext(resp *AssetResponse) *evalCtx {
	ctx := &evalCtx{
		resp:         resp,
		bodyLower:    []byte(strings.ToLower(string(resp.Body))),
		titleLower:   strings.ToLower(resp.Title),
		serverLower:  strings.ToLower(resp.Server),
		certLower:    strings.ToLower(resp.CertInfo),
		statusStr:    strconv.Itoa(resp.StatusCode),
		headersLower: make(map[string]string, len(resp.Headers)),
	}
	for name, value := range resp.Headers {
		lowerName := strings.ToLower(name)
		lowerValue := strings.ToLower(value)
		ctx.headersLower[lowerName] = lowerValue
		ctx.headerValuesLower = append(ctx.headerValuesLower, lowerValue)
		ctx.headerPairsLower = append(ctx.headerPairsLower, lowerName+": "+lowerValue)
		ctx.headerValuesOrig = append(ctx.headerValuesOrig, value)
		ctx.headerPairsOrig = append(ctx.headerPairsOrig, lowerName+": "+value)
	}
	return ctx
}

func (ctx *evalCtx) headerContains(needle string) bool {
	for _, v := range ctx.headerValuesLower {
		if strings.Contains(v, needle) {
			return true
		}
	}
	for _, p := range ctx.headerPairsLower {
		if strings.Contains(p, needle) {
			return true
		}
	}
	return false
}

func (ctx *evalCtx) headerRegexMatch(re *regexp.Regexp) bool {
	for _, v := range ctx.headerValuesOrig {
		if re.MatchString(v) {
			return true
		}
	}
	for _, p := range ctx.headerPairsOrig {
		if re.MatchString(p) {
			return true
		}
	}
	return false
}

// ----------------------------------------------------------------------------
// Aho-Corasick prefilter for required body literals
// ----------------------------------------------------------------------------

type acNode struct {
	next map[byte]int
	fail int
	out  []int
}

type acAutomaton struct {
	nodes []acNode
	count int
}

func newAC(patterns []string) *acAutomaton {
	a := &acAutomaton{
		nodes: []acNode{{next: make(map[byte]int)}},
		count: len(patterns),
	}
	for id, pattern := range patterns {
		if pattern == "" {
			continue
		}
		cur := 0
		for i := 0; i < len(pattern); i++ {
			b := pattern[i]
			nxt, ok := a.nodes[cur].next[b]
			if !ok {
				nxt = len(a.nodes)
				a.nodes = append(a.nodes, acNode{next: make(map[byte]int)})
				a.nodes[cur].next[b] = nxt
			}
			cur = nxt
		}
		a.nodes[cur].out = append(a.nodes[cur].out, id)
	}

	queue := make([]int, 0, len(a.nodes))
	for _, nxt := range a.nodes[0].next {
		a.nodes[nxt].fail = 0
		queue = append(queue, nxt)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		a.nodes[cur].out = append(a.nodes[cur].out, a.nodes[a.nodes[cur].fail].out...)
		for b, nxt := range a.nodes[cur].next {
			f := a.nodes[cur].fail
			for f != 0 {
				if n, ok := a.nodes[f].next[b]; ok {
					f = n
					break
				}
				f = a.nodes[f].fail
			}
			if f == 0 {
				if n, ok := a.nodes[0].next[b]; ok && n != nxt {
					f = n
				}
			}
			a.nodes[nxt].fail = f
			queue = append(queue, nxt)
		}
	}
	return a
}

func (a *acAutomaton) present(body []byte) []bool {
	out := make([]bool, a.count)
	state := 0
	for _, b := range body {
		for state != 0 {
			if _, ok := a.nodes[state].next[b]; ok {
				break
			}
			state = a.nodes[state].fail
		}
		if nxt, ok := a.nodes[state].next[b]; ok {
			state = nxt
		} else {
			state = 0
		}
		for _, id := range a.nodes[state].out {
			out[id] = true
		}
	}
	return out
}

func (rs *RuleSet) matches(fp *compiledFingerprint, ctx *evalCtx, present []bool) bool {
	for _, rule := range fp.rules {
		if rule.root == nil || !rule.root.prefilter(present) {
			continue
		}
		if rule.root.eval(ctx) {
			return true
		}
	}
	return false
}

// ----------------------------------------------------------------------------
// Scanning
// ----------------------------------------------------------------------------

func Scan(targets []string, proxy string, rules *RuleSet, threads, timeoutSec int, progressCh chan<- ScanProgress, ctx context.Context) ([]AliveAsset, error) {
	jobs := make(chan string, len(targets))
	results := make(chan []*AliveAsset, len(targets))
	var wg sync.WaitGroup

	total := len(targets)

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case target, ok := <-jobs:
					if !ok {
						return
					}
					assets := ScanTarget(target, proxy, rules, timeoutSec)
					select {
					case results <- assets:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}

	go func() {
		for _, t := range targets {
			jobs <- t
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var allAssets []AliveAsset
	idx := 0
	for {
		select {
		case <-ctx.Done():
			return allAssets, ctx.Err()
		case assets, ok := <-results:
			if !ok {
				if progressCh != nil {
					select {
					case progressCh <- ScanProgress{Phase: "identify_done", Current: idx, Total: total}:
					case <-ctx.Done():
					}
				}
				return allAssets, nil
			}
			for _, asset := range assets {
				allAssets = append(allAssets, *asset)
			}
			idx++
			if progressCh != nil {
				select {
				case progressCh <- ScanProgress{Phase: "identify", Current: idx, Total: total}:
				case <-ctx.Done():
					return allAssets, ctx.Err()
				}
			}
		}
	}
}

func ScanTarget(rawURL, proxy string, rules *RuleSet, timeoutSec int) []*AliveAsset {
	u, err := normalizeURL(rawURL)
	if err != nil {
		return []*AliveAsset{{
			URL: func() string {
				if u != "" {
					return u
				}
				return rawURL
			}(),
			IsAlive:    false,
			DeadReason: "invalid",
			DeadError:  err.Error(),
		}}
	}

	probes, err := ScanAsset(u, proxy, timeoutSec)
	if err != nil {
		reason, errMsg := categorizeDeadError(err)
		return []*AliveAsset{{
			URL:        u,
			IsAlive:    false,
			DeadReason: reason,
			DeadError:  errMsg,
		}}
	}

	var assets []*AliveAsset
	for _, probe := range probes {
		asset := &AliveAsset{
			URL:      probe.URL,
			IsAlive:  true,
			Response: probe.Response,
		}
		ctx := newEvalContext(probe.Response)
		var present []bool
		if rules != nil && rules.ac != nil {
			present = rules.ac.present(ctx.bodyLower)
		}
		ctx.present = present
		if rules != nil {
			for i := range rules.fps {
				if rules.matches(&rules.fps[i], ctx, present) {
					asset.MatchedFPs = append(asset.MatchedFPs, rules.fps[i].original)
				}
			}
		}
		assets = append(assets, asset)
	}
	return assets
}

func categorizeDeadError(err error) (reason, errMsg string) {
	msg := err.Error()
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded") {
		return "timeout", msg
	}
	if strings.Contains(lower, "refused") {
		return "refused", msg
	}
	if strings.Contains(lower, "no such host") || strings.Contains(lower, "dns") || strings.Contains(lower, "no host") {
		return "dns", msg
	}
	return "other", msg
}

// MatchFingerprint is kept for callers that match a single fingerprint; scans
// use the precompiled RuleSet path instead.
func MatchFingerprint(fp util.Fingerprint, resp *AssetResponse) bool {
	rs := CompileFingerprints([]util.Fingerprint{fp})
	if len(rs.fps) == 0 {
		return false
	}
	ctx := newEvalContext(resp)
	var present []bool
	if rs.ac != nil {
		present = rs.ac.present(ctx.bodyLower)
	}
	ctx.present = present
	return rs.matches(&rs.fps[0], ctx, present)
}

func findRuleOperator(expr string) (field, op, value string) {
	inQuotes := false
	quoteChar := byte(0)

	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if inQuotes {
			if quoteChar == '"' && ch == '\\' && i+1 < len(expr) {
				i++
				continue
			}
			if ch == quoteChar {
				inQuotes = false
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuotes = true
			quoteChar = ch
			continue
		}
		if ch == '=' {
			opStart := i
			opStr := "="
			if i > 0 && expr[i-1] == '!' {
				opStart = i - 1
				opStr = "!="
			} else if i > 0 && expr[i-1] == '~' {
				opStart = i - 1
				opStr = "~="
				if i > 1 && expr[i-2] == '!' {
					opStart = i - 2
					opStr = "!~="
				}
			}
			opEndOffset := 1
			if i+1 < len(expr) && expr[i+1] == '=' {
				opEndOffset = 2
			}
			field = strings.TrimSpace(expr[:opStart])
			value = strings.TrimSpace(expr[i+opEndOffset:])
			op = opStr
			return
		}
	}
	return expr, "", ""
}

// stripQuotes removes one layer of matching quotes. The returned byte is the
// quote style, or 0 when the value was unquoted.
func stripQuotes(s string) (string, byte) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') ||
			(s[0] == '\'' && s[len(s)-1] == '\'') ||
			(s[0] == '~' && s[len(s)-1] == '~') {
			return s[1 : len(s)-1], s[0]
		}
	}
	return s, 0
}

// unquoteLiteral decodes a literal matcher value. Legacy fingerprints encode
// embedded double quotes as \" (JSON-style); JSON escapes are decoded here
// while unknown escapes such as \d or \w are preserved for literal matching.
func unquoteLiteral(s string) string {
	inner, quote := stripQuotes(s)
	if quote != '"' {
		return inner
	}
	return unescapeDoubleQuoted(inner)
}

// unquoteRegex strips delimiters but preserves backslashes so regex escapes
// (\d, \b, \s, ...) reach the regex engine unchanged.
func unquoteRegex(s string) string {
	inner, _ := stripQuotes(s)
	return inner
}

func unescapeDoubleQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '"', '\\', '/':
				b.WriteByte(s[i+1])
				i++
				continue
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			case 'r':
				b.WriteByte('\r')
				i++
				continue
			case 't':
				b.WriteByte('\t')
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func iconHashMatches(resp *AssetResponse, want string) bool {
	if len(resp.IconHashes) > 0 {
		for _, have := range resp.IconHashes {
			if iconHashEqual(have, want) {
				return true
			}
		}
		return false
	}
	return iconHashEqual(resp.IconHash, want)
}

func iconHashRegexMatches(resp *AssetResponse, re *regexp.Regexp) bool {
	if len(resp.IconHashes) > 0 {
		for _, have := range resp.IconHashes {
			if re.MatchString(have) {
				return true
			}
		}
		return false
	}
	return resp.IconHash != "" && re.MatchString(resp.IconHash)
}

// iconHashEqual compares favicon hashes, accepting both signed int32 and
// unsigned uint32 representations of the same mmh3 value.
func iconHashEqual(have, want string) bool {
	if have == "" {
		return false
	}
	if have == want {
		return true
	}
	h, err1 := strconv.ParseInt(have, 10, 64)
	w, err2 := strconv.ParseInt(want, 10, 64)
	if err1 != nil || err2 != nil {
		return false
	}
	return uint32(h) == uint32(w)
}
