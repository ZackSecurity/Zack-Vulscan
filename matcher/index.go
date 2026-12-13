// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package matcher

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"Zack-Vulscan-v2/util"

	"gopkg.in/yaml.v3"
)

// TemplateMeta holds lightweight template metadata extracted via yaml.Unmarshal.
type TemplateMeta struct {
	ID   string `yaml:"id"`
	Info struct {
		Name           string                 `yaml:"name"`
		Tags           string                 `yaml:"tags"`
		Description    string                 `yaml:"description"`
		Severity       string                 `yaml:"severity"`
		Metadata       map[string]interface{} `yaml:"metadata"`
		Classification *struct {
			CPE string `yaml:"cpe"`
		} `yaml:"classification"`
	} `yaml:"info"`
	SelfContained bool `yaml:"self-contained"`

	// words maps a searchable keyword to the metadata fields it came from.
	words        map[string]fieldMask
	severityRank int
	isSSL        bool
}

type fieldMask uint8

const (
	fieldName fieldMask = 1 << iota
	fieldTag
	fieldProduct
	fieldVendor
	fieldCPE
	fieldID
)

const (
	maxPerFingerprint = 100
	maxPerAsset       = 300
)

// TemplateIndex holds all loaded template metadata and an inverted index for
// fingerprint matching.
type TemplateIndex struct {
	templates []TemplateMeta
	index     map[string][]int // keyword -> unique template indices
	idIndex   map[string]int   // lowercase template ID -> index
	oobSet    map[int]bool     // template index -> has {{interactsh-url}}
	blacklist map[string]bool  // generic keyword blacklist
	anchorMax int              // 2% of templates: strong anchor threshold
	bestMax   int              // 8% of templates: fallback anchor threshold
}

// BuildIndex walks the templates directory, keeps runnable web templates, and
// builds a field-aware inverted index for fingerprint matching.
func BuildIndex(templatesDir string, blacklist map[string]bool) (*TemplateIndex, error) {
	if _, err := os.Stat(templatesDir); os.IsNotExist(err) {
		return nil, fmt.Errorf("template directory does not exist: %s", templatesDir)
	}
	// filepath.Walk does not follow a symlinked root directory; resolve it so
	// a release layout can link nuclei-templates to the real directory.
	if resolved, err := filepath.EvalSymlinks(templatesDir); err == nil {
		templatesDir = resolved
	}

	ti := &TemplateIndex{
		index:     make(map[string][]int),
		idIndex:   make(map[string]int),
		oobSet:    make(map[int]bool),
		blacklist: blacklist,
	}

	err := filepath.Walk(templatesDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}

		rel, relErr := filepath.Rel(templatesDir, path)
		if relErr != nil || isNonWebPath(rel) {
			return nil
		}

		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		rawStr := string(raw)

		// Skip workflow templates.
		if strings.Contains(rawStr, "\nworkflows:") || strings.HasPrefix(rawStr, "workflows:") {
			return nil
		}

		var tpl TemplateMeta
		if parseErr := yaml.Unmarshal(raw, &tpl); parseErr != nil {
			return nil
		}
		if tpl.ID == "" || tpl.SelfContained {
			return nil
		}

		tpl.isSSL = strings.HasPrefix(filepath.ToSlash(rel), "ssl/")
		tpl.severityRank = severityRank(tpl.Info.Severity)
		tpl.words = make(map[string]fieldMask)

		ti.addFieldWords(&tpl, fieldName, tpl.Info.Name)
		for _, tag := range strings.Split(tpl.Info.Tags, ",") {
			tag = strings.TrimSpace(tag)
			if tag == "" {
				continue
			}
			ti.addFieldWords(&tpl, fieldTag, tag)
		}
		if tpl.Info.Metadata != nil {
			if product, ok := tpl.Info.Metadata["product"].(string); ok {
				ti.addFieldWords(&tpl, fieldProduct, product)
			}
			if vendor, ok := tpl.Info.Metadata["vendor"].(string); ok {
				ti.addFieldWords(&tpl, fieldVendor, vendor)
			}
		}
		if tpl.Info.Classification != nil && tpl.Info.Classification.CPE != "" {
			cpeLower := strings.ToLower(tpl.Info.Classification.CPE)
			for _, part := range strings.Split(cpeLower, ":") {
				if part != "" && part != "cpe" && part != "*" && !strings.HasPrefix(part, "2.") {
					ti.addFieldWords(&tpl, fieldCPE, part)
				}
			}
		}
		ti.addFieldWords(&tpl, fieldID, tpl.ID)

		idx := len(ti.templates)
		ti.templates = append(ti.templates, tpl)
		ti.idIndex[strings.ToLower(tpl.ID)] = idx
		if strings.Contains(rawStr, "{{interactsh-url}}") {
			ti.oobSet[idx] = true
		}
		for kw := range tpl.words {
			ti.index[kw] = append(ti.index[kw], idx)
		}
		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to walk template directory: %v", err)
	}

	ti.anchorMax = len(ti.templates) * 2 / 100
	if ti.anchorMax < 50 {
		ti.anchorMax = 50
	}
	ti.bestMax = len(ti.templates) * 8 / 100
	if ti.bestMax < 100 {
		ti.bestMax = 100
	}
	return ti, nil
}

// isNonWebPath rejects template families that nuclei disables by default or
// that do not apply to an HTTP(S) target.
func isNonWebPath(rel string) bool {
	rel = filepath.ToSlash(rel)
	for _, prefix := range []string{
		"cloud/", "code/", "dast/", "dns/", "file/", "headless/", "network/",
		"websocket/", "helpers/", "profiles/",
	} {
		if strings.HasPrefix(rel, prefix) {
			return true
		}
	}
	return false
}

func (ti *TemplateIndex) addFieldWords(tpl *TemplateMeta, field fieldMask, text string) {
	for _, kw := range tokenize(text, true) {
		if field == fieldTag && isGenericTagToken(kw) {
			continue
		}
		tpl.words[kw] |= field
	}
}

// Count returns the number of runnable, indexed templates.
func (ti *TemplateIndex) Count() int {
	return len(ti.templates)
}

func (ti *TemplateIndex) IsOOBByID(id string) bool {
	idx, ok := ti.idIndex[strings.ToLower(id)]
	if !ok {
		return false
	}
	return ti.oobSet[idx]
}

// FilterExistingIDs removes IDs that are not present in the template index and
// deduplicates the rest, preserving the original ID casing.
func (ti *TemplateIndex) FilterExistingIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if seen[key] {
			continue
		}
		if _, ok := ti.idIndex[key]; !ok {
			continue
		}
		seen[key] = true
		out = append(out, id)
	}
	return out
}

// FilterBySeverity filters template indices to only include those matching the given severity levels.
// severity is a comma-separated string like "critical,high". Empty string means no filtering.
func (ti *TemplateIndex) FilterBySeverity(indices []int, severity string) []int {
	if strings.TrimSpace(severity) == "" {
		return indices
	}
	var filtered []int
	for _, idx := range indices {
		if idx >= 0 && idx < len(ti.templates) && severityAllowed(ti.templates[idx].Info.Severity, severity) {
			filtered = append(filtered, idx)
		}
	}
	return filtered
}

// FilterBySeverityIDs filters template ID strings by severity. Empty severity means no filtering.
func (ti *TemplateIndex) FilterBySeverityIDs(ids []string, severity string) []string {
	if strings.TrimSpace(severity) == "" {
		return ids
	}
	var filtered []string
	for _, id := range ids {
		if idx, ok := ti.idIndex[strings.ToLower(id)]; ok && severityAllowed(ti.templates[idx].Info.Severity, severity) {
			filtered = append(filtered, id)
		}
	}
	return filtered
}

func severityAllowed(sev, filter string) bool {
	if strings.TrimSpace(filter) == "" {
		return true
	}
	sev = strings.ToLower(strings.TrimSpace(sev))
	for _, part := range strings.Split(filter, ",") {
		if strings.ToLower(strings.TrimSpace(part)) == sev {
			return true
		}
	}
	return false
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

type expandedKeyword struct {
	word     string
	df       int
	anchor   bool
	original bool
}

type scoredTemplate struct {
	idx   int
	score float64
}

type candidateState struct {
	score      float64
	hits       int
	originHits int
	exact      bool
}

// MatchOne returns template IDs for a single fingerprint, ordered by relevance.
func (ti *TemplateIndex) MatchOne(fpName, severity string) []string {
	candidates := ti.findCandidates(fpName, severity)
	ids := make([]string, 0, len(candidates))
	for _, c := range candidates {
		ids = append(ids, ti.templates[c.idx].ID)
	}
	return ids
}

// Match returns the union of candidates for all fingerprints, ranked by score
// and capped per asset.
func (ti *TemplateIndex) Match(fingerprints []util.Fingerprint, severity string) []int {
	scores := make(map[int]float64)
	for _, fp := range fingerprints {
		for _, c := range ti.findCandidates(fp.Name, severity) {
			scores[c.idx] += c.score
		}
	}

	type item struct {
		idx   int
		score float64
	}
	items := make([]item, 0, len(scores))
	for idx, score := range scores {
		items = append(items, item{idx: idx, score: score})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		ri, rj := ti.templates[items[i].idx].severityRank, ti.templates[items[j].idx].severityRank
		if ri != rj {
			return ri > rj
		}
		return strings.ToLower(ti.templates[items[i].idx].ID) < strings.ToLower(ti.templates[items[j].idx].ID)
	})
	if len(items) > maxPerAsset {
		items = items[:maxPerAsset]
	}

	out := make([]int, 0, len(items))
	for _, it := range items {
		out = append(out, it.idx)
	}
	return out
}

// GetTemplateIDs returns the template ID strings for the given indices.
// FilterByScheme removes SSL/TLS templates for plain-HTTP assets. Calling it
// with isHTTPS=true is a no-op.
func (ti *TemplateIndex) FilterByScheme(indices []int, isHTTPS bool) []int {
	if isHTTPS {
		return indices
	}
	out := make([]int, 0, len(indices))
	for _, idx := range indices {
		if idx >= 0 && idx < len(ti.templates) && ti.templates[idx].isSSL {
			continue
		}
		out = append(out, idx)
	}
	return out
}

// FilterBySchemeIDs is the string-ID variant used for per-fingerprint logs.
func (ti *TemplateIndex) FilterBySchemeIDs(ids []string, isHTTPS bool) []string {
	if isHTTPS {
		return ids
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if idx, ok := ti.idIndex[strings.ToLower(id)]; ok && ti.templates[idx].isSSL {
			continue
		}
		out = append(out, id)
	}
	return out
}

func (ti *TemplateIndex) GetTemplateIDs(indices []int) []string {
	var ids []string
	for _, idx := range indices {
		if idx >= 0 && idx < len(ti.templates) {
			ids = append(ids, ti.templates[idx].ID)
		}
	}
	return ids
}

// isBlacklisted reports whether a keyword is suppressed by the blacklist,
// including multi-word entries via blacklistAliases.
func (ti *TemplateIndex) isBlacklisted(word string) bool {
	if ti.blacklist == nil {
		return false
	}
	if ti.blacklist[word] {
		return true
	}
	for _, alias := range blacklistAliases[word] {
		if ti.blacklist[alias] {
			return true
		}
	}
	return false
}

// isSelfTermBlacklisted checks selfBlacklistAliases, which apply only when the
// key's own term matches the synonym being expanded.
func (ti *TemplateIndex) isSelfTermBlacklisted(key, syn string) bool {
	if ti.blacklist == nil || syn != key {
		return false
	}
	for _, alias := range selfBlacklistAliases[key] {
		if ti.blacklist[alias] {
			return true
		}
	}
	return false
}

// findCandidates implements specificity-first matching:
//  1. Anchor on the most specific original fingerprint token(s).
//  2. Score candidates by field weight and keyword IDF.
//  3. Drop generic-only matches and cap the result.
func (ti *TemplateIndex) findCandidates(fpName, severity string) []scoredTemplate {
	fpLower := strings.ToLower(strings.TrimSpace(fpName))
	base := extractKeywords(fpName)
	anchors := ti.chooseAnchors(base)
	expanded := ti.expandKeywords(base, anchors)

	states := make(map[int]*candidateState)
	get := func(idx int) *candidateState {
		st := states[idx]
		if st == nil {
			st = &candidateState{}
			states[idx] = st
		}
		return st
	}

	// An exact template-ID match is always included.
	if idIdx, ok := ti.idIndex[fpLower]; ok && severityAllowed(ti.templates[idIdx].Info.Severity, severity) {
		st := get(idIdx)
		st.score += 1e6
		st.hits++
		st.exact = true
	}

	anchorCount := 0
	for _, ek := range expanded {
		if ek.anchor {
			anchorCount++
		}
	}

	if anchorCount > 0 {
		// Anchor hits define the candidate set.
		for _, ek := range expanded {
			if !ek.anchor {
				continue
			}
			for _, idx := range ti.index[ek.word] {
				if !severityAllowed(ti.templates[idx].Info.Severity, severity) {
					continue
				}
				st := get(idx)
				st.score += ti.keywordScore(idx, ek)
				st.hits++
			}
		}
		// Other matching words only add score to anchored candidates.
		for _, ek := range expanded {
			if ek.anchor {
				continue
			}
			for _, idx := range ti.index[ek.word] {
				st, ok := states[idx]
				if !ok {
					continue
				}
				st.score += ti.keywordScore(idx, ek)
				st.hits++
			}
		}
	} else if len(expanded) >= 2 {
		// No specific anchor: require at least one hit from an original
		// fingerprint token and at least two distinct keyword hits overall.
		for _, ek := range expanded {
			for _, idx := range ti.index[ek.word] {
				if !severityAllowed(ti.templates[idx].Info.Severity, severity) {
					continue
				}
				st := get(idx)
				st.score += ti.keywordScore(idx, ek)
				st.hits++
				if ek.original {
					st.originHits++
				}
			}
		}
		for idx, st := range states {
			if !st.exact && (st.hits < 2 || st.originHits < 1) {
				delete(states, idx)
			}
		}
	}

	out := make([]scoredTemplate, 0, len(states))
	for idx, st := range states {
		if st.hits == 0 {
			continue
		}
		score := st.score + float64(st.hits-1)*2 + float64(ti.templates[idx].severityRank)*0.5
		out = append(out, scoredTemplate{idx: idx, score: score})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		ri, rj := ti.templates[out[i].idx].severityRank, ti.templates[out[j].idx].severityRank
		if ri != rj {
			return ri > rj
		}
		return strings.ToLower(ti.templates[out[i].idx].ID) < strings.ToLower(ti.templates[out[j].idx].ID)
	})

	limit := maxPerFingerprint
	if anchorCount == 0 {
		limit = maxPerFingerprint / 2
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// chooseAnchors selects original fingerprint tokens that are specific enough
// to define a candidate set. Synonyms never become anchors.
func (ti *TemplateIndex) chooseAnchors(base []string) map[string]bool {
	type token struct {
		word string
		df   int
	}
	var candidates []token
	for _, w := range base {
		df := len(ti.index[w])
		if df == 0 || anchorStopWords[w] {
			continue
		}
		if ti.isBlacklisted(w) && df > ti.anchorMax {
			continue
		}
		if ti.isSelfTermBlacklisted(w, w) && df > ti.anchorMax {
			continue
		}
		if !ti.anchorEligible(w, df) {
			continue
		}
		candidates = append(candidates, token{word: w, df: df})
	}

	anchors := make(map[string]bool)
	for _, c := range candidates {
		if c.df <= ti.anchorMax {
			anchors[c.word] = true
		}
	}
	if len(anchors) == 0 && len(candidates) > 0 {
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].df != candidates[j].df {
				return candidates[i].df < candidates[j].df
			}
			return candidates[i].word < candidates[j].word
		})
		if candidates[0].df <= ti.bestMax {
			anchors[candidates[0].word] = true
		}
	}
	return anchors
}

// anchorEligible requires evidence that a token identifies a product rather
// than a generic UI/documentation word. Tokens need either a meaningful share
// of product/vendor/CPE matches, or (for small, tight vocabularies) a very
// high tag match rate.
func (ti *TemplateIndex) anchorEligible(word string, df int) bool {
	pvc, tag := 0, 0
	for _, idx := range ti.index[word] {
		m := ti.templates[idx].words[word]
		if m&(fieldProduct|fieldVendor|fieldCPE) != 0 {
			pvc++
		}
		if m&fieldTag != 0 {
			tag++
		}
	}
	if pvc*100 >= df*25 {
		return true
	}
	return df <= 100 && tag*100 >= df*80
}

func (ti *TemplateIndex) expandKeywords(base []string, anchors map[string]bool) []expandedKeyword {
	seen := make(map[string]bool)
	var out []expandedKeyword
	add := func(word, key string, original bool) {
		word = strings.ToLower(strings.TrimSpace(word))
		if word == "" || seen[word] {
			return
		}
		df := len(ti.index[word])
		if df == 0 {
			return
		}
		if ti.isBlacklisted(word) && df > ti.anchorMax {
			return
		}
		if key != "" && ti.isSelfTermBlacklisted(key, word) && df > ti.anchorMax {
			return
		}
		seen[word] = true
		out = append(out, expandedKeyword{word: word, df: df, anchor: anchors[word], original: original})
	}

	for _, kw := range base {
		add(kw, kw, true)
		if syns, ok := techSynonyms[kw]; ok {
			for _, syn := range syns {
				add(syn, kw, false)
			}
		}
	}
	return out
}

func (ti *TemplateIndex) keywordScore(idx int, ek expandedKeyword) float64 {
	w := fieldWeight(ti.templates[idx].words[ek.word])
	score := w * (math.Log(float64(len(ti.templates)+1)/float64(ek.df+1)) + 1)
	if ek.anchor {
		score *= 2
	}
	return score
}

func fieldWeight(mask fieldMask) float64 {
	best := 0.0
	count := 0
	if mask&fieldProduct != 0 {
		count++
		best = 12
	}
	if mask&fieldVendor != 0 {
		count++
		if best < 10 {
			best = 10
		}
	}
	if mask&fieldCPE != 0 {
		count++
		if best < 9 {
			best = 9
		}
	}
	if mask&fieldName != 0 {
		count++
		if best < 7 {
			best = 7
		}
	}
	if mask&fieldID != 0 {
		count++
		if best < 6 {
			best = 6
		}
	}
	if mask&fieldTag != 0 {
		count++
		if best < 4 {
			best = 4
		}
	}
	if count > 1 {
		best += float64(count-1) * 0.5
	}
	return best
}

// ============================================================================
// Keyword extraction helpers
// ============================================================================

// anchorStopWords are category/UI words that must never define a candidate
// set on their own. They can still add score to an anchored candidate.
var anchorStopWords = map[string]bool{
	"access": true, "admin": true, "analysis": true, "analytics": true,
	"api": true, "application": true, "authentication": true,
	"authorization": true, "backup": true, "based": true, "center": true,
	"classic": true, "client": true, "cloud": true, "code": true,
	"com": true, "company": true, "component": true, "conference": true,
	"config": true, "configuration": true, "connect": true, "console": true,
	"content": true, "control": true, "credentials": true, "dashboard": true,
	"data": true, "database": true, "debug": true, "default": true,
	"device": true, "digital": true, "discovery": true, "download": true,
	"email": true, "enterprise": true, "equipment": true, "experience": true,
	"exposure": true, "file": true, "files": true, "firmware": true,
	"for": true, "from": true, "gateway": true, "head": true,
	"home": true, "hub": true, "index": true, "information": true,
	"integrated": true, "interface": true, "js": true, "layer": true,
	"launch": true, "library": true, "login": true, "mail": true,
	"main": true, "management": true, "manager": true, "media": true,
	"module": true, "monitoring": true, "network": true, "networks": true,
	"office": true, "online": true, "page": true, "pages": true,
	"panel": true, "parking": true, "password": true, "personal": true,
	"phone": true, "platform": true, "portal": true, "pro": true,
	"product": true, "products": true, "project": true, "proxy": true,
	"remote": true, "report": true, "room": true, "router": true,
	"run": true, "security": true, "series": true, "server": true,
	"service": true, "smart": true, "software": true, "solution": true,
	"status": true, "suite": true, "system": true, "technology": true,
	"technologies": true, "test": true, "the": true, "token": true,
	"upload": true, "user": true, "users": true, "using": true,
	"version": true, "video": true, "vpn": true, "vulnerability": true,
	"web": true, "wireless": true, "with": true,
}

// genericTagTokens are vulnerability/category tags, not product identifiers.
var genericTagTokens = map[string]bool{
	"api": true, "cloud": true, "code": true, "cve": true, "dast": true,
	"detect": true, "detection": true, "devops": true, "discovery": true,
	"edb": true, "exposure": true, "file": true, "fuzz": true,
	"generic": true, "intrusive": true, "kev": true, "login": true,
	"misconfig": true, "osint": true, "packetstorm": true, "panel": true,
	"tech": true, "vkev": true, "vuln": true, "vulnerability": true,
}

func isGenericTagToken(w string) bool {
	if genericTagTokens[w] {
		return true
	}
	return strings.HasPrefix(w, "cve") && allDigits(w[3:])
}

var usefulShort = map[string]bool{
	"ad": true, "ai": true, "ec2": true, "go": true, "js": true,
	"os": true, "s3": true, "ui": true, "wp": true,
}

func tokenize(s string, allowShort bool) []string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '-', '_', '/', '.', ',', ':', ';',
			'(', ')', '[', ']', '{', '}', '+', '#', '@', '!', '?', '|',
			'\\', '*', '&', '%', '$', '=', '<', '>', '~', '`', '\'', '"':
			return true
		}
		return false
	})

	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if len(f) < 2 || allDigits(f) || stopWords[f] {
			continue
		}
		if len(f) == 2 && !allowShort && !usefulShort[f] {
			continue
		}
		out = append(out, f)
	}
	return out
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func extractKeywords(name string) []string {
	return tokenize(name, false)
}

var techSynonyms = map[string][]string{
	"java":       {"java", "log4j", "log4j2", "jndi", "ldap", "tomcat", "spring", "struts", "hibernate", "weblogic", "websphere", "jboss", "servlet", "jsp", "jmx", "rmi", "glassfish", "jenkins", "maven", "gradle", "ant"},
	"struts2":    {"struts2", "struts", "apache", "java", "ognl"},
	"spring":     {"spring", "springboot", "spring-boot", "spel", "ssti", "mvc", "java"},
	"fastjson":   {"fastjson", "json", "java", "deserialization", "alibaba"},
	"shiro":      {"shiro", "apache", "java", "deserialization", "rememberme"},
	"log4j":      {"log4j", "log4j2", "jndi", "ldap", "apache", "java"},
	"oracle":     {"oracle", "weblogic", "java"},
	"apache":     {"apache", "tomcat", "log4j", "log4j2", "struts", "shiro", "httpd", "apache2", "axis", "camel", "karaf", "ofbiz", "solr"},
	"microsoft":  {"microsoft", "iis", "aspnet", "mssql", "exchange", "sharepoint", "windows", "ad", "azure"},
	"linux":      {"linux", "unix", "ubuntu", "debian", "centos", "rhel", "fedora", "suse", "alpine"},
	"python":     {"python", "flask", "django", "tornado", "fastapi", "pyramid", "jinja", "jinja2", "werkzeug", "twisted"},
	"php":        {"php", "wordpress", "drupal", "joomla", "laravel", "symfony", "codeigniter", "yii", "cakephp", "magento", "thinkphp"},
	"thinkphp":   {"thinkphp", "php", "think", "cms"},
	"ruby":       {"ruby", "rails", "rubygems", "rack"},
	"node":       {"node", "express", "nodejs", "javascript", "nextjs", "nuxt"},
	"cisco":      {"cisco", "ios", "asa", "firepower", "ucs", "meraki", "unified"},
	"ibm":        {"ibm", "websphere", "db2", "lotus", "domino", "tivoli", "aix"},
	"vmware":     {"vmware", "vcenter", "esxi", "vsphere", "nsx", "horizon", "workspace"},
	"sap":        {"sap", "netweaver", "hana", "abap", "fiori", "businessobjects"},
	"kubernetes": {"kubernetes", "k8s", "docker", "container", "containerd", "rancher", "openshift"},
	"aws":        {"aws", "amazon", "s3", "ec2", "lambda", "cloudfront", "dynamodb", "rds", "elasticache"},
	"google":     {"google", "gcp", "firebase", "gke"},
	"nginx":      {"nginx", "openresty", "lua"},
	"iis":        {"iis", "aspnet", "microsoft", "windows", "outlook"},
	"tomcat":     {"tomcat", "java", "apache", "servlet", "jsp", "log4j", "spring"},
	"weblogic":   {"weblogic", "java", "oracle", "jndi", "log4j", "jms"},
	"websphere":  {"websphere", "java", "ibm", "jndi", "log4j", "jms"},
	// wordpress's own term exceeds the anchor threshold; woocommerce/wp still
	// provide specific candidates.
	"wordpress":     {"wordpress", "php", "mysql", "woocommerce", "wp"},
	"drupal":        {"drupal", "php", "mysql"},
	"joomla":        {"joomla", "php", "mysql"},
	"sharepoint":    {"sharepoint", "microsoft", "aspnet", "iis", "office365"},
	"exchange":      {"exchange", "microsoft", "owa", "outlook", "activesync"},
	"jenkins":       {"jenkins", "java", "groovy", "maven", "gradle", "devops"},
	"gitlab":        {"gitlab", "ruby", "rails", "devops", "git"},
	"docker":        {"docker", "container", "kubernetes", "k8s", "swarm", "compose", "containerd"},
	"mongodb":       {"mongodb", "nosql", "database", "mongo"},
	"mysql":         {"mysql", "mariadb", "database", "sql", "percona"},
	"redis":         {"redis", "cache", "dragonfly"},
	"elasticsearch": {"elasticsearch", "elastic", "kibana", "logstash", "opensearch", "lucene"},

	"jboss":      {"jboss", "wildfly", "java"},
	"wildfly":    {"wildfly", "jboss"},
	"springboot": {"springboot", "spring", "spring-boot"},
	"grafana":    {"grafana", "prometheus"},
	"prometheus": {"prometheus", "grafana"},
	"zabbix":     {"zabbix", "grafana", "prometheus"},
	"laravel":    {"laravel", "symfony"},
	"react":      {"react", "javascript"},
	"vue":        {"vue", "javascript"},
	"angular":    {"angular", "javascript"},
	"nuxt":       {"nuxt", "vue"},
	"kafka":      {"kafka", "zookeeper"},
	"rabbitmq":   {"rabbitmq", "amqp"},
	"hadoop":     {"hadoop", "yarn", "hive"},
	"spark":      {"spark", "hadoop"},
	"jetty":      {"jetty", "servlet"},
	"glassfish":  {"glassfish", "java"},
	"openshift":  {"openshift", "kubernetes"},
	"rancher":    {"rancher", "kubernetes"},
}

// blacklistAliases maps an extracted keyword to multi-word blacklist entries
// that should also suppress it. extractKeywords splits names such as
// "node.js", "apache-web-server" and "asp.net" into single tokens, so without
// these aliases the corresponding blacklist entries would never match.
var blacklistAliases = map[string][]string{
	"node":      {"node.js"},
	"google":    {"google-webmaster-platform"},
	"webmaster": {"google-webmaster-platform"},
	"ubuntu":    {"ubuntu-system"},
	"net":       {"asp.net"},
	// "apache" is handled by selfBlacklistAliases instead: it appears in
	// java/struts2/tomcat/shiro/log4j synonym lists, so a global alias to
	// apache-web-server would suppress far more than the Apache web server.
}

// selfBlacklistAliases are applied only when key == synonym (the key's own
// term). This lets apache-web-server suppress the "apache" term in the
// "apache" key without touching the shared "apache" synonym in other keys.
var selfBlacklistAliases = map[string][]string{
	"apache": {"apache-web-server", "apache-http-server-centos"},
}

var stopWords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true,
	"web": true, "http": true, "https": true, "server": true, "system": true,
	"service": true, "management": true, "network": true, "platform": true,
	"version": true, "based": true, "using": true, "software": true,
	"application": true, "device": true, "solution": true, "product": true,
	"module": true, "component": true, "interface": true, "portal": true,
	"online": true, "digital": true, "technology": true, "technologies": true,
}
