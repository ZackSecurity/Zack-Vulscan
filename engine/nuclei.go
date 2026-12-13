// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// Logger
// ============================================================================

type Logger struct {
	f  *os.File
	mu sync.Mutex
}

func NewLogger(path, version string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	l := &Logger{f: f}
	l.Write("\n========================================\n")
	l.Write("Zack-Vulscan %s scan log\n", version)
	l.Write("========================================\n\n")
	return l, nil
}

func (l *Logger) Write(format string, args ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.f.WriteString(fmt.Sprintf(format, args...))
}

func (l *Logger) Close() {
	l.f.Close()
}

// ============================================================================
// Nuclei path and temp helpers
// ============================================================================

func GetExeDir() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(exePath), nil
}

func GetNucleiPath() (string, error) {
	exeDir, err := GetExeDir()
	if err != nil {
		return "", err
	}
	binDir := filepath.Join(exeDir, "bin")

	entries, err := os.ReadDir(binDir)
	if err != nil {
		return "", fmt.Errorf("nuclei binary directory is not readable: %s", binDir)
	}

	// Collect all nuclei* binaries, preferring the one matching the current OS.
	// Map GOOS to filename keywords (e.g. darwin → macOS binary).
	osKeywords := map[string][]string{
		"windows": {"windows"},
		"linux":   {"linux"},
		"darwin":  {"darwin", "macos", "mac"},
	}
	keywords := osKeywords[runtime.GOOS]
	if keywords == nil {
		keywords = []string{runtime.GOOS}
	}

	var candidates []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "nuclei") {
			continue
		}
		if strings.HasSuffix(name, ".zip") || strings.HasSuffix(name, ".tar.gz") {
			continue
		}
		candidates = append(candidates, name)
	}

	if len(candidates) == 0 {
		return "", fmt.Errorf("nuclei binary not found: %s", binDir)
	}

	// Prefer the binary matching the current OS.
	pick := candidates[0]
	for _, name := range candidates {
		nameLower := strings.ToLower(name)
		for _, kw := range keywords {
			if strings.Contains(nameLower, kw) {
				pick = name
				goto found
			}
		}
	}
found:

	nucleiPath := filepath.Join(binDir, pick)
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(nucleiPath); err == nil && info.Mode()&0111 == 0 {
			os.Chmod(nucleiPath, 0755)
		}
	}
	return nucleiPath, nil
}

// CleanupStaleTemp removes leftover temp files from previous crashed sessions.
// Called at startup to handle residue from force-killed (SIGKILL) sessions.
// Uses os.TempDir() which returns the correct temp directory on every platform:
//
//	Windows: %TEMP%    (e.g. C:\Users\<user>\AppData\Local\Temp)
//	Linux:   /tmp      (or $TMPDIR)
//	macOS:   /var/folders/.../T/  (or $TMPDIR)
const staleTempAge = 24 * time.Hour

func CleanupStaleTemp() {
	tmpDir := os.TempDir()
	cutoff := time.Now().Add(-staleTempAge)

	// Only remove directories old enough to be leftovers. Removing every
	// matching path would delete the working directories of concurrent scans.
	for _, pattern := range []string{"zack-vulscan-*", "nuclei-tmp-*"} {
		matches, err := filepath.Glob(filepath.Join(tmpDir, pattern))
		if err != nil {
			continue
		}
		for _, m := range matches {
			info, err := os.Stat(m)
			if err != nil || info.ModTime().After(cutoff) {
				continue
			}
			os.RemoveAll(m)
		}
	}
}

// ---- Unified exit cleanup ----

var (
	currentTempDir string
	tempDirMu      sync.Mutex
)

// RegisterTempDir sets the current session's temp directory so CleanupAndExit
// can remove it on any exit path (error, Ctrl+C, etc.).
func RegisterTempDir(dir string) {
	tempDirMu.Lock()
	currentTempDir = dir
	tempDirMu.Unlock()
}

// CleanupAndExit cleans all temp files and exits with the given code.
// Use this instead of os.Exit to ensure temp files are not left behind.
func CleanupAndExit(code int) {
	// Flush buffered output so the user sees printed messages.
	// os.Exit does NOT flush stdout/stderr — any buffered output
	// would be lost, causing the "flash and quit" symptom.
	os.Stdout.Sync()
	os.Stderr.Sync()

	// Remove current session's temp directory (if set in Phase 3)
	tempDirMu.Lock()
	td := currentTempDir
	tempDirMu.Unlock()
	if td != "" {
		os.RemoveAll(td)
	}

	// Also remove any other stale temp files as a safety net
	CleanupStaleTemp()

	os.Exit(code)
}

// ============================================================================
// JSONL parsing
// ============================================================================

type VulnResult struct {
	TemplateID string `json:"template-id"`
	Host       string `json:"host"`
	MatchedAt  string `json:"matched-at"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	Request  string `json:"request"`
	Response string `json:"response"`
}

func ParseJSONL(path string) []VulnResult {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var results []VulnResult
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r VulnResult
		if json.Unmarshal([]byte(line), &r) == nil {
			results = append(results, r)
		}
	}
	return results
}

// ============================================================================
// Nuclei subprocess runner
// ============================================================================

type RunConfig struct {
	NucleiPath   string
	TemplatesDir string
	TempDir      string
	Proxy        string
	Rate         int
	Timeout      int
	NoInteractsh bool
}

// RunScan runs nuclei as a subprocess for a single asset with the given template IDs.
// idx is used for temp file naming (t_{idx}.txt, ids_{idx}.txt, r_{idx}.jsonl).
func RunScan(ctx context.Context, cfg RunConfig, idx int, targetURL string, tplIDs []string) ([]VulnResult, string, error) {
	targetsPath := filepath.Join(cfg.TempDir, fmt.Sprintf("t_%d.txt", idx))
	if err := os.WriteFile(targetsPath, []byte(targetURL+"\n"), 0644); err != nil {
		return nil, "", fmt.Errorf("failed to write target file: %v", err)
	}

	idsPath := filepath.Join(cfg.TempDir, fmt.Sprintf("ids_%d.txt", idx))
	if err := os.WriteFile(idsPath, []byte(strings.Join(tplIDs, "\n")), 0644); err != nil {
		return nil, "", fmt.Errorf("failed to write template ID file: %v", err)
	}

	resultPath := filepath.Join(cfg.TempDir, fmt.Sprintf("r_%d.jsonl", idx))

	args := []string{
		"-l", targetsPath,
		"-t", cfg.TemplatesDir,
		"-id", idsPath,
		"-c", "10",
		"-timeout", fmt.Sprintf("%d", cfg.Timeout),
		"-j", "-o", resultPath,
		"-silent", "-no-color", "-no-meta",
		"-duc",
		"-ud", cfg.TemplatesDir,
	}
	if cfg.Proxy != "" {
		args = append(args, "-proxy", cfg.Proxy)
	}
	if cfg.Rate > 0 {
		args = append(args, "-rate-limit", fmt.Sprintf("%d", cfg.Rate))
	}
	if cfg.NoInteractsh {
		args = append(args, "-ni")
	}

	cmdLine := cfg.NucleiPath + " " + strings.Join(args, " ")

	// No per-asset deadline: let nuclei finish every selected template.
	// The parent context still cancels the subprocess on Ctrl+C.
	stderr := &limitedBuffer{max: 8 * 1024}
	cmd := exec.CommandContext(ctx, cfg.NucleiPath, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr

	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, cmdLine, ctx.Err()
	}

	// Keep findings that nuclei already wrote even if the process exited
	// non-zero (for example, when one template failed but others completed).
	vulns := ParseJSONL(resultPath)
	if err != nil {
		return vulns, cmdLine, fmt.Errorf("exit status: %v\nstderr: %s", err, stderr.String())
	}
	return vulns, cmdLine, nil
}

// limitedBuffer caps stderr memory usage while still capturing an actionable
// prefix for the log.
type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	remain := w.max - w.buf.Len()
	if remain > 0 {
		if len(p) <= remain {
			w.buf.Write(p)
		} else {
			w.buf.Write(p[:remain])
			w.truncated = true
		}
	} else {
		w.truncated = true
	}
	return len(p), nil
}

func (w *limitedBuffer) String() string {
	s := w.buf.String()
	if w.truncated {
		s += "\n...[stderr truncated]"
	}
	return s
}
