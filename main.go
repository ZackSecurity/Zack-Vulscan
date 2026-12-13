// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"Zack-Vulscan-v2/engine"
	"Zack-Vulscan-v2/matcher"
	"Zack-Vulscan-v2/report"
	"Zack-Vulscan-v2/scanner"
	"Zack-Vulscan-v2/util"
)

var version = "v2"

const repositoryURL = "https://github.com/ZackSecurity/Zack-Vulscan"

// Defaults shared by flag registration and the help text so the two cannot
// drift apart. The generic POC paths are fixed: fallback is automatic.
const (
	defaultThreads     = 20
	defaultTimeout     = 5
	defaultOutputDir   = "./output"
	defaultRate        = 100
	genericPOCsPath    = "./config/generic-pocs.txt"
	genericSSLPOCsPath = "./config/generic-ssl-pocs.txt"
)

// progName is the executable name as invoked, used in usage examples.
var progName = func() string {
	if len(os.Args) > 0 {
		if base := filepath.Base(os.Args[0]); base != "" && base != "." && base != string(filepath.Separator) {
			return base
		}
	}
	return "Zack-Vulscan"
}()

// colorEnabled reports whether ANSI escapes should be emitted. Colors are
// disabled when either stdout or stderr is redirected (pipe, file, CI) or
// when the NO_COLOR / TERM=dumb conventions request it. Requiring both
// streams to be terminals keeps escape codes out of redirected output.
var colorEnabled = func() bool {
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	return terminalSupportsColor(os.Stdout) && terminalSupportsColor(os.Stderr)
}()

// ANSI color codes
const (
	cBold    = "\033[1m"
	cRed     = "\033[31m"
	cGreen   = "\033[32m"
	cYellow  = "\033[33m"
	cBlue    = "\033[34m"
	cMagenta = "\033[35m"
	cCyan    = "\033[36m"
	cReset   = "\033[0m"
)

func paint(code, s string) string {
	if !colorEnabled {
		return s
	}
	return code + s + cReset
}

func bold(s string) string    { return paint(cBold, s) }
func green(s string) string   { return paint(cGreen, s) }
func red(s string) string     { return paint(cRed, s) }
func yellow(s string) string  { return paint(cYellow, s) }
func cyan(s string) string    { return paint(cCyan, s) }
func blue(s string) string    { return paint(cBlue, s) }
func magenta(s string) string { return paint(cMagenta, s) }

// eraseLine clears the current terminal line; it is empty when ANSI is off.
func eraseLine() string {
	if !colorEnabled {
		return ""
	}
	return "\033[K"
}

func sevTag(severity string) string {
	switch severity {
	case "critical":
		return paint(cBold+cRed, "CRITICAL")
	case "high":
		return paint(cRed, "HIGH")
	case "medium":
		return paint(cYellow, "MEDIUM")
	case "low":
		return paint(cGreen, "LOW")
	case "info":
		return paint(cBlue, "INFO")
	default:
		return severity
	}
}

func visWidth(s string) int {
	w := 0
	esc := false
	for _, r := range s {
		if esc {
			if r == 'm' {
				esc = false
			}
			continue
		}
		if r == '\033' {
			esc = true
			continue
		}
		if r > 0x7FF {
			w += 2
		} else {
			w++
		}
	}
	return w
}

func padFlag(flag string, width int) string {
	need := width - visWidth(flag)
	if need <= 0 {
		return flag + " "
	}
	return flag + strings.Repeat(" ", need+1)
}

var banner = `
┌────────────────────────────────────────────────────┐
│     ███████╗ █████╗  ██████╗██╗  ██╗               │
│     ╚══███╔╝██╔══██╗██╔════╝██║ ██╔╝               │
│       ███╔╝ ███████║██║     █████╔╝                │
│      ███╔╝  ██╔══██║██║     ██╔═██╗                │
│     ███████╗██║  ██║╚██████╗██║  ██╗               │
│     ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝               │
│                                                    │
│  ██╗   ██╗██╗   ██╗██╗     ███████╗ ██████╗██╗     │
│  ██║   ██║██║   ██║██║     ██╔════╝██╔════╝██║     │
│  ██║   ██║██║   ██║██║     ███████╗██║     ██║     │
│  ╚██╗ ██╔╝██║   ██║██║     ╚════██║██║     ██║     │
│   ╚████╔╝ ╚██████╔╝███████╗███████║╚██████╗███████╗│
│    ╚═══╝   ╚═════╝ ╚══════╝╚══════╝ ╚═════╝╚══════╝│
└────────────────────────────────────────────────────┘`

var usageExamples = `
  # Scan a single target
  {prog} -u http://example.com

  # Scan multiple targets from a file with custom concurrency and output directory
  {prog} -f targets.txt -t 50 -o ./results

  # Scan through an HTTP proxy with a request rate limit
  {prog} -f targets.txt -proxy http://127.0.0.1:8080 -rate 50

  # Scan through a SOCKS5 proxy
  {prog} -f targets.txt -proxy socks5://127.0.0.1:1080

  # Disable OOB detection (standard vulnerability checks only)
  {prog} -u https://target.com -ni

  # High-concurrency fast scan
  {prog} -f targets.txt -t 100 -timeout 3 -rate 500

  # Unlimited vulnerability scan rate
  {prog} -f targets.txt -t 30 -rate 0

  # Scan only critical and high severity findings
  {prog} -f targets.txt -severity critical,high`

func printBanner() {
	fmt.Println(cyan(banner))
}

func printVersion() {
	fmt.Printf("\n    "+bold("Zack-Vulscan %s")+" - "+green("Web Vulnerability Scanner")+"\n", version)
	fmt.Print("    " + magenta("Repository: ") + cyan(repositoryURL) + "\n\n")
}

func printUsage() {
	printUsageTo(os.Stdout)
}

func printUsageTo(w io.Writer) {
	fmt.Fprintln(w, cyan(banner))
	fmt.Fprintln(w, "\n    "+bold("Zack-Vulscan "+version)+" - "+green("Web Vulnerability Scanner"))
	fmt.Fprintln(w, "    "+magenta("Repository: ")+cyan(repositoryURL))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+bold("Usage:")+" "+cyan(progName)+" "+green("[options]"))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+bold("Options:"))
	fmt.Fprintln(w)
	flagW := 18                           // visual width of the longest flag column (-severity <levels>)
	sec := strings.Repeat(" ", 2+flagW+1) // secondary line indent

	// -u
	f := yellow("-u") + " " + green("<url>")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Scan a single target (URL / IP / domain)")
	fmt.Fprintln(w, sec+"Example: "+cyan("-u http://example.com"))
	fmt.Fprintln(w, sec+"Example: "+cyan("-u 192.168.1.1"))
	fmt.Fprintln(w, sec+magenta("(default: none)"))
	// -f
	f = yellow("-f") + " " + green("<file>")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Read targets from a file, one per line")
	fmt.Fprintln(w, sec+"Lines starting with # and blank lines are ignored")
	fmt.Fprintln(w, sec+magenta("(default: none)"))
	// -t
	f = yellow("-t") + " " + green("<int>")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Concurrency for liveness probing and fingerprint matching")
	fmt.Fprintln(w, sec+magenta(fmt.Sprintf("(default: %d, min 1, recommended: 10 - 100)", defaultThreads)))
	fmt.Fprintln(w, sec+"Vulnerability scanning uses a fixed 5-asset concurrency")
	// -timeout
	f = yellow("-timeout") + " " + green("<int>")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Timeout for HTTP and Nuclei requests (seconds)")
	fmt.Fprintln(w, sec+magenta(fmt.Sprintf("(default: %d, recommended: 3 - 15)", defaultTimeout)))
	// -o
	f = yellow("-o") + " " + green("<dir>")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Output directory for reports and logs")
	fmt.Fprintln(w, sec+"Writes an HTML vulnerability report, XLSX asset report, and log.txt")
	fmt.Fprintln(w, sec+magenta("(default: "+defaultOutputDir+")"))
	// -proxy
	f = yellow("-proxy") + " " + green("<url>")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Proxy URL (HTTP or SOCKS5)")
	fmt.Fprintln(w, sec+"Example: "+cyan("-proxy http://127.0.0.1:8080"))
	fmt.Fprintln(w, sec+"Example: "+cyan("-proxy socks5://127.0.0.1:1080"))
	fmt.Fprintln(w, sec+magenta("(default: none)"))
	// -rate
	f = yellow("-rate") + " " + green("<int>")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Nuclei request rate limit during vulnerability scanning (req/sec)")
	fmt.Fprintln(w, sec+"Set to 0 for unlimited")
	fmt.Fprintln(w, sec+magenta(fmt.Sprintf("(default: %d)", defaultRate)))
	// -severity
	f = yellow("-severity") + " " + green("<levels>")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Filter templates by severity")
	fmt.Fprintln(w, sec+"Comma-separated values: "+red("critical")+", "+red("high")+", "+yellow("medium")+", "+green("low")+", "+blue("info"))
	fmt.Fprintln(w, sec+"Example: "+cyan("-severity critical,high")+" (critical and high only)")
	fmt.Fprintln(w, sec+magenta("(default: all)"))
	// -ni
	f = yellow("-ni")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Disable out-of-band (OOB) detection and Interactsh")
	fmt.Fprintln(w, sec+"Blind SSRF, blind RCE, and similar issues cannot be detected when disabled")
	fmt.Fprintln(w, sec+magenta("(default: OOB enabled; use -ni to disable)"))
	// -h
	f = yellow("-h")
	fmt.Fprintln(w, "  "+padFlag(f, flagW)+"Show help and exit (also -help)")
	// examples
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+bold("Examples:"))
	fmt.Fprint(w, strings.ReplaceAll(usageExamples, "{prog}", progName))
	fmt.Fprint(w, "\n\n")
}

func main() {
	flag.CommandLine.Init(os.Args[0], flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)

	var (
		targetURL    string
		targetFile   string
		threads      int
		timeout      int
		outputDir    string
		proxy        string
		rate         int
		severity     string
		noInteractsh bool
	)

	flag.StringVar(&targetURL, "u", "", "Target URL, IP, or domain")
	flag.StringVar(&targetFile, "f", "", "Target file (one per line)")
	flag.IntVar(&threads, "t", defaultThreads, "Asset scanning concurrency")
	flag.IntVar(&timeout, "timeout", defaultTimeout, "Request timeout in seconds")
	flag.StringVar(&outputDir, "o", defaultOutputDir, "Report output directory")
	flag.StringVar(&proxy, "proxy", "", "Proxy URL (HTTP/SOCKS5)")
	flag.IntVar(&rate, "rate", defaultRate, "Vulnerability scan request rate per second")
	flag.StringVar(&severity, "severity", "", "Severity filter (critical,high,medium,low,info)")
	flag.BoolVar(&noInteractsh, "ni", false, "Disable OOB detection")

	// The flag package calls Usage both for -h and for parse errors. Handle
	// both cases ourselves so -h goes to stdout (exit 0) while a bad flag
	// prints the error and usage to stderr (exit 2).
	flag.Usage = func() {}
	if err := flag.CommandLine.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			printUsage()
			engine.CleanupAndExit(0)
		}
		fmt.Fprintf(os.Stderr, "%s argument error: %v\n\n", red("[-]"), err)
		printUsageTo(os.Stderr)
		engine.CleanupAndExit(2)
	}

	if flag.NFlag() == 0 && flag.NArg() == 0 {
		printUsage()
		engine.CleanupAndExit(0)
	}

	if targetURL == "" && targetFile == "" {
		fmt.Fprintf(os.Stderr, "%s no scan target specified\n", red("[-]"))
		fmt.Fprintf(os.Stderr, "    Use %s -u <url> or -f <file> to specify a target; see -h for help\n", progName)
		engine.CleanupAndExit(2)
	}

	if threads < 1 {
		fmt.Fprintf(os.Stderr, "%s argument error: -t must be greater than 0 (current: %d)\n", red("[-]"), threads)
		engine.CleanupAndExit(2)
	}
	if err := validateSeverity(severity); err != nil {
		fmt.Fprintf(os.Stderr, "%s argument error: %v\n", red("[-]"), err)
		engine.CleanupAndExit(2)
	}

	startTime := time.Now()

	printBanner()
	printVersion()

	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Printf(red("[-]")+" failed to create output directory: %v\n", err)
		engine.CleanupAndExit(1)
	}

	// Clean up temp files left over from previous crashed sessions
	engine.CleanupStaleTemp()

	// ---- Setup signal handler ----
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		count := 0
		for range sigCh {
			count++
			if count == 1 {
				fmt.Println("\n  " + yellow("[!]") + " stopping scan... (press Ctrl+C again to force quit)")
				cancel()
			} else {
				fmt.Println("\n  " + red("[-]") + " forced exit")
				engine.CleanupAndExit(1)
			}
		}
	}()

	// ---- Logger ----
	logger, err := engine.NewLogger(filepath.Join(outputDir, "log.txt"), version)
	if err != nil {
		fmt.Printf(red("[-]")+" failed to create log file: %v\n", err)
		engine.CleanupAndExit(1)
	}
	defer logger.Close()

	logger.Write("Start time: %s\n", time.Now().Format("2006-01-02 15:04:05"))
	logger.Write("Command: %s %s\n", filepath.Base(os.Args[0]), strings.Join(os.Args[1:], " "))

	// ---- Load fingerprints ----
	fingerprints, err := util.LoadFingerprints("./config/finger.yaml")
	if err != nil {
		fmt.Printf(red("[-]")+" failed to load fingerprint database: %v\n", err)
		engine.CleanupAndExit(1)
	}
	ruleSet := scanner.CompileFingerprints(fingerprints)
	stats := ruleSet.Stats()
	fmt.Printf(green("[+]")+" Fingerprints loaded: "+bold("%d")+" fingerprints / "+bold("%d")+" rules\n", stats.Fingerprints, stats.Rules)
	logger.Write("Fingerprints: %d, rules: %d\n", stats.Fingerprints, stats.Rules)
	if stats.InvalidRules > 0 {
		logger.Write("Failed to parse fingerprint rules: %d\n", stats.InvalidRules)
		for _, sample := range stats.InvalidSamples {
			logger.Write("  Invalid rule: %s\n", sample)
		}
	}
	if stats.InvalidRegex > 0 {
		logger.Write("Invalid regexes: %d\n", stats.InvalidRegex)
	}
	if stats.FingerprintsWithoutRules > 0 {
		logger.Write("Fingerprints without valid rules: %d\n", stats.FingerprintsWithoutRules)
	}

	// ---- Load blacklist ----
	blacklist, err := util.LoadBlacklist("./config/blackfinger.txt")
	if err != nil {
		fmt.Printf(red("[-]")+" failed to load blacklist: %v\n", err)
		engine.CleanupAndExit(1)
	}

	// ---- Resolve install dir and build template index ----
	exeDir, err := engine.GetExeDir()
	if err != nil {
		fmt.Printf(red("[-]")+" failed to resolve executable directory: %v\n", err)
		engine.CleanupAndExit(1)
	}
	templatesDir := filepath.Join(exeDir, "nuclei-templates")
	// Nuclei walks the template root without following a symlinked root
	// directory, so resolve it before indexing and before passing it to the
	// subprocess (the release layout links nuclei-templates).
	if resolved, err := filepath.EvalSymlinks(templatesDir); err == nil {
		templatesDir = resolved
	}
	templateIndex, err := matcher.BuildIndex(templatesDir, blacklist)
	if err != nil {
		fmt.Printf(red("[-]")+" failed to load Nuclei templates: %v\n", err)
		engine.CleanupAndExit(1)
	}
	templateCount := templateIndex.Count()
	fmt.Printf(green("[+]")+" Template library loaded: "+bold("%d")+" templates\n", templateCount)
	logger.Write("Template count: %d\n", templateCount)

	// ---- Load generic fallback templates ----
	genericIDs, gerr := util.LoadIDList(genericPOCsPath)
	if gerr != nil {
		fmt.Printf(yellow("[!]")+" generic HTTP POC file unavailable: %v (HTTP fallback disabled)\n", gerr)
		logger.Write("Generic HTTP POCs: disabled (%v)\n", gerr)
	} else {
		before := len(genericIDs)
		genericIDs = templateIndex.FilterExistingIDs(genericIDs)
		genericIDs = templateIndex.FilterBySeverityIDs(genericIDs, severity)
		if len(genericIDs) != before {
			logger.Write("Generic HTTP POCs: ignored %d missing or severity-mismatched IDs\n", before-len(genericIDs))
		}
		if len(genericIDs) > 0 {
			fmt.Printf(green("[+]")+" Generic HTTP POCs: "+bold("%d")+" (fallback for unmatched assets)\n", len(genericIDs))
			logger.Write("Generic HTTP POCs: %d\n", len(genericIDs))
		}
	}

	genericSSLIDs, sgerr := util.LoadIDList(genericSSLPOCsPath)
	if sgerr != nil {
		fmt.Printf(yellow("[!]")+" generic SSL POC file unavailable: %v (SSL fallback disabled)\n", sgerr)
		logger.Write("Generic SSL POCs: disabled (%v)\n", sgerr)
	} else {
		before := len(genericSSLIDs)
		genericSSLIDs = templateIndex.FilterExistingIDs(genericSSLIDs)
		genericSSLIDs = templateIndex.FilterBySeverityIDs(genericSSLIDs, severity)
		if len(genericSSLIDs) != before {
			logger.Write("Generic SSL POCs: ignored %d missing or severity-mismatched IDs\n", before-len(genericSSLIDs))
		}
		if len(genericSSLIDs) > 0 {
			fmt.Printf(green("[+]")+" Generic SSL POCs: "+bold("%d")+" (HTTPS fallback only)\n", len(genericSSLIDs))
			logger.Write("Generic SSL POCs: %d\n", len(genericSSLIDs))
		}
	}

	// ---- Interactsh status ----
	if noInteractsh {
		fmt.Print(yellow("[+]") + " DNSLog: disabled (-ni)\n")
		logger.Write("DNSLog: disabled\n")
	} else {
		fmt.Print(green("[+]") + " DNSLog: enabled (Interactsh public server)\n")
		logger.Write("DNSLog: enabled\n")
	}

	// ---- Parse targets ----
	var targets []string
	if targetURL != "" {
		targets = append(targets, targetURL)
	}
	if targetFile != "" {
		fileTargets, err := parseAssetFile(targetFile)
		if err != nil {
			fmt.Printf(red("[-]")+" failed to read target file: %s does not exist\n", targetFile)
			engine.CleanupAndExit(1)
		}
		if len(fileTargets) == 0 {
			if targetURL == "" {
				fmt.Fprintf(os.Stderr, "%s target file contains no valid targets: %s\n", red("[-]"), targetFile)
				engine.CleanupAndExit(1)
			}
			fmt.Printf(yellow("[!]")+" target file contains no valid targets: %s\n", targetFile)
		}
		targets = append(targets, fileTargets...)
	}

	beforeDedup := len(targets)
	targets = dedupeTargets(targets)
	if removed := beforeDedup - len(targets); removed > 0 {
		fmt.Printf(yellow("[!]")+" target deduplication: removed %d duplicate targets\n", removed)
		logger.Write("Target deduplication: removed %d duplicate targets\n", removed)
	}
	if len(targets) == 0 {
		fmt.Fprintf(os.Stderr, "%s no valid targets to scan\n", red("[-]"))
		engine.CleanupAndExit(1)
	}

	totalTargets := len(targets)
	fmt.Printf("\n  "+cyan("[*]")+" Targets to scan: "+bold("%d")+"\n", totalTargets)
	logger.Write("Target count: %d\n", totalTargets)

	// ========== Phase 1: Asset survivability detection ==========
	fmt.Println()
	fmt.Println(bold("── Phase 1/4: Asset Liveness Detection ──"))
	logger.Write("── Phase 1/4: Asset Liveness Detection ──\n")

	progressCh := make(chan scanner.ScanProgress, 100)
	done := make(chan struct{})

	go func() {
		for p := range progressCh {
			switch p.Phase {
			case "identify":
				fmt.Printf("\r    "+cyan("[Asset Probe]")+" %d/%d", p.Current, p.Total)
			case "identify_done":
				fmt.Printf("\r    "+cyan("[Asset Probe]")+" %d/%d "+green("done")+eraseLine()+"\n", p.Current, p.Total)
			}
		}
		close(done)
	}()

	fmt.Printf("    "+cyan("[Asset Probe]")+" 0/%d", totalTargets)

	allAssets, err := scanner.Scan(targets, proxy, ruleSet, threads, timeout, progressCh, ctx)
	close(progressCh)
	<-done

	if err != nil {
		if err == context.Canceled {
			fmt.Print("\n  " + yellow("[!]") + " scan interrupted by user\n")
		} else {
			fmt.Printf("\n  "+red("[-]")+" scan error: %v\n", err)
		}
		engine.CleanupAndExit(1)
	}

	// Separate alive and dead assets. The same final URL can be discovered
	// from more than one input target because Phase 1 probes both schemes;
	// merge those duplicates before matching and scanning.
	var rawAliveAssets []scanner.AliveAsset
	deadCounts := map[string]int{}
	for _, a := range allAssets {
		if a.IsAlive {
			rawAliveAssets = append(rawAliveAssets, a)
			continue
		}
		reasonName := map[string]string{
			"timeout": "timeout", "refused": "refused", "dns": "DNS failure", "invalid": "invalid URL", "other": "other error",
		}
		label := reasonName[a.DeadReason]
		if label == "" {
			label = a.DeadReason
		}
		logger.Write("  [%s] %s | reason=%s\n", label, a.URL, a.DeadError)
		deadCounts[a.DeadReason]++
	}

	aliveAssets, mergedAliveAssets := dedupeAliveAssets(rawAliveAssets)
	if mergedAliveAssets > 0 {
		fmt.Printf("\n  "+yellow("[!]")+" live asset deduplication: merged %d duplicate assets\n", mergedAliveAssets)
		logger.Write("Live asset deduplication: merged %d duplicate assets (before: %d, after: %d)\n",
			mergedAliveAssets, len(rawAliveAssets), len(aliveAssets))
	}
	for _, a := range aliveAssets {
		code := 0
		server := ""
		title := ""
		cert := ""
		icon := ""
		fpNames := ""
		if a.Response != nil {
			code = a.Response.StatusCode
			server = a.Response.Server
			title = a.Response.Title
			cert = a.Response.CertInfo
			icon = a.Response.IconHash
		}
		var fpNameList []string
		for _, fp := range a.MatchedFPs {
			fpNameList = append(fpNameList, fp.Name)
		}
		fpNames = strings.Join(fpNameList, ", ")

		logger.Write("  [live] %s | code=%d server=%s title=%q | fingerprints=%s",
			a.URL, code, server, title, fpNames)
		if cert != "" {
			logger.Write(" | cert=%s", cert)
		}
		if icon != "" {
			logger.Write(" | icon=%s", icon)
		}
		logger.Write("\n")
	}

	deadSummary := ""
	if len(deadCounts) > 0 {
		parts := []string{}
		for reason, cnt := range deadCounts {
			parts = append(parts, fmt.Sprintf("%s=%d", reason, cnt))
		}
		deadSummary = " | failure reasons: " + strings.Join(parts, " ")
	}
	logger.Write("\nLive: %d / %d%s\n", len(aliveAssets), totalTargets, deadSummary)

	fmt.Printf("\n  "+green("[+]")+" Live assets found: "+bold("%d")+"\n", len(aliveAssets))

	if len(aliveAssets) == 0 {
		fmt.Println("\n  " + yellow("[*]") + " no live assets found; exiting")
		logger.Write("[*] No live assets found\n")
		return
	}

	// ========== Phase 2: Fingerprint -> Template matching ==========
	fmt.Println()
	fmt.Println(bold("── Phase 2/4: Fingerprint-to-Template Matching ──"))
	logger.Write("── Phase 2/4: Fingerprint-to-Template Matching ──\n")
	var assetTplIDs [][]string
	{
		type result struct {
			assetIdx int
			ids      []string
		}
		sem := make(chan struct{}, threads)
		var wg sync.WaitGroup
		resultCh := make(chan result, len(aliveAssets))

		var progMu sync.Mutex
		progDone := 0
		progTotal := len(aliveAssets)
		fmt.Printf("    "+cyan("[Fingerprint Match]")+" 0/%d", progTotal)

		for i := range aliveAssets {
			wg.Add(1)
			go func(asset *scanner.AliveAsset, assetIdx int) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()

				matchedIdxs := templateIndex.Match(asset.MatchedFPs, severity)
				matchedIdxs = templateIndex.FilterByScheme(matchedIdxs, strings.HasPrefix(strings.ToLower(asset.URL), "https://"))
				if len(matchedIdxs) == 0 {
					progMu.Lock()
					progDone++
					fmt.Printf("\r    "+cyan("[Fingerprint Match]")+" %d/%d"+eraseLine(), progDone, progTotal)
					progMu.Unlock()
					return
				}
				ids := templateIndex.GetTemplateIDs(matchedIdxs)
				progMu.Lock()
				progDone++
				fmt.Printf("\r    "+cyan("[Fingerprint Match]")+" %d/%d\033[K", progDone, progTotal)
				progMu.Unlock()
				select {
				case resultCh <- result{assetIdx: assetIdx, ids: ids}:
				case <-ctx.Done():
				}
			}(&aliveAssets[i], i)
		}
		go func() {
			wg.Wait()
			close(resultCh)
		}()

		assetTplIDs = make([][]string, len(aliveAssets))
		for r := range resultCh {
			assetTplIDs[r.assetIdx] = r.ids
		}
	}

	// ---- Generic fallback for assets with no matched templates ----
	genericFallback := make([]bool, len(aliveAssets))
	genericAssetCount := 0
	genericPairCount := 0
	if len(genericIDs) > 0 || len(genericSSLIDs) > 0 {
		for i := range aliveAssets {
			if len(assetTplIDs[i]) != 0 {
				continue
			}
			ids := append([]string{}, genericIDs...)
			if len(genericSSLIDs) > 0 && strings.HasPrefix(strings.ToLower(aliveAssets[i].URL), "https://") {
				seen := make(map[string]bool, len(ids)+len(genericSSLIDs))
				for _, id := range ids {
					seen[strings.ToLower(id)] = true
				}
				for _, id := range genericSSLIDs {
					key := strings.ToLower(id)
					if !seen[key] {
						seen[key] = true
						ids = append(ids, id)
					}
				}
			}
			if len(ids) == 0 {
				continue
			}
			assetTplIDs[i] = ids
			genericFallback[i] = true
			genericAssetCount++
			genericPairCount += len(ids)
		}
	}

	matchedAssetCount := 0
	pairCount := 0

	for i := range aliveAssets {
		if genericFallback[i] {
			kind := "HTTP"
			if len(genericIDs) == 0 {
				kind = "SSL"
			} else if len(genericSSLIDs) > 0 && strings.HasPrefix(strings.ToLower(aliveAssets[i].URL), "https://") {
				kind = "HTTP+SSL"
			}
			logger.Write("  [generic fallback] %s -> %d generic templates (%s)\n", aliveAssets[i].URL, len(assetTplIDs[i]), kind)
			continue
		}
		if len(assetTplIDs[i]) > 0 {
			matchedAssetCount++
			pairCount += len(assetTplIDs[i])
			logger.Write("  [matched] %s\n", aliveAssets[i].URL)
			for _, fp := range aliveAssets[i].MatchedFPs {
				fpTplIDs := templateIndex.MatchOne(fp.Name, severity)
				fpTplIDs = templateIndex.FilterBySchemeIDs(fpTplIDs, strings.HasPrefix(strings.ToLower(aliveAssets[i].URL), "https://"))
				if len(fpTplIDs) > 0 {
					logger.Write("    matched fingerprint: %s (%d) -> %s\n", fp.Name, len(fpTplIDs), strings.Join(fpTplIDs, ","))
				}
			}
			logger.Write("    final templates: %s\n", strings.Join(assetTplIDs[i], ","))
		} else {
			logger.Write("  [no match] %s\n", aliveAssets[i].URL)
			for _, fp := range aliveAssets[i].MatchedFPs {
				logger.Write("    matched fingerprint: %s -> (no matching templates)\n", fp.Name)
			}
		}
	}

	oobCount, normalCount := 0, 0
	for _, ids := range assetTplIDs {
		for _, id := range ids {
			if templateIndex.IsOOBByID(id) {
				oobCount++
			} else {
				normalCount++
			}
		}
	}
	fmt.Printf("\r    "+cyan("[Fingerprint Match]")+" %d/%d "+green("done")+eraseLine()+"\n", len(aliveAssets), len(aliveAssets))
	fmt.Printf("\n  "+green("[+]")+" Matched: "+bold("%d")+" assets, "+bold("%d")+" template-target pairs\n", matchedAssetCount, pairCount)
	if genericAssetCount > 0 {
		fmt.Printf("  "+green("[+]")+" Generic fallback: "+bold("%d")+" assets, "+bold("%d")+" template-target pairs\n", genericAssetCount, genericPairCount)
	}
	fmt.Printf("  "+green("[+]")+" Template stats: "+bold("%d")+" normal, "+bold("%d")+" DNSLog\n", normalCount, oobCount)
	logger.Write("\nMatched assets: %d, template-target pairs: %d\n", matchedAssetCount, pairCount)
	if genericAssetCount > 0 {
		logger.Write("Generic fallback assets: %d, template-target pairs: %d\n", genericAssetCount, genericPairCount)
	}
	logger.Write("Template stats: %d normal, %d DNSLog\n", normalCount, oobCount)

	if matchedAssetCount == 0 && genericAssetCount == 0 {
		fmt.Println("\n  " + yellow("[*]") + " no matching vulnerability templates")
		ts := time.Now().Format("20060102-150405")
		xlsxPath := filepath.Join(outputDir, fmt.Sprintf("Zack-Vulscan-%s-Asset-Report.xlsx", ts))
		if err := report.GenerateXLSX(xlsxPath, aliveAssets); err != nil {
			fmt.Printf("  "+red("[-]")+" failed to generate XLSX report: %v\n", err)
		} else {
			fmt.Printf("  "+green("[+]")+" %s\n", xlsxPath)
		}
		logger.Write("[*] No matching vulnerability templates\n")
		return
	}

	// ========== Phase 3: Nuclei subprocess scanning (per-asset) ==========
	fmt.Println()
	fmt.Println(bold("── Phase 3/4: Vulnerability Scanning (Nuclei) ──"))
	logger.Write("── Phase 3/4: Vulnerability Scanning (Nuclei) ──\n")

	tempDir, err := os.MkdirTemp("", "zack-vulscan-")
	if err != nil {
		fmt.Printf("  "+red("[-]")+" failed to create temporary directory: %v\n", err)
		engine.CleanupAndExit(1)
	}
	engine.RegisterTempDir(tempDir)
	defer os.RemoveAll(tempDir)

	nucleiPath, err := engine.GetNucleiPath()
	if err != nil {
		fmt.Printf("  "+red("[-]")+" %v\n", err)
		engine.CleanupAndExit(1)
	}
	cfg := engine.RunConfig{
		NucleiPath:   nucleiPath,
		TemplatesDir: templatesDir,
		TempDir:      tempDir,
		Proxy:        proxy,
		Rate:         rate,
		Timeout:      timeout,
		NoInteractsh: noInteractsh,
	}

	scanTotal := 0
	totalPOCs := 0

	for i := range aliveAssets {
		if len(assetTplIDs[i]) > 0 {
			scanTotal++
			totalPOCs += len(assetTplIDs[i])
		}
	}

	sem := make(chan struct{}, 5) // fixed 5-asset concurrency
	var (
		wg            sync.WaitGroup
		mu            sync.Mutex
		allVulns      []scanner.VulnResult
		seenVuln      = make(map[string]int) // "templateID|url" → index in allVulns
		completed     int
		completedPOCs int
		failedAssets  int
	)

	fmt.Printf("    "+cyan("[Vuln Scan]")+" Assets 0/%d | POCs 0/%d scanning...", scanTotal, totalPOCs)

loop:
	for i := range aliveAssets {
		if len(assetTplIDs[i]) == 0 {
			continue
		}

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}

		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()

			asset := &aliveAssets[idx]
			tplIDs := assetTplIDs[idx]

			mu.Lock()
			fmt.Printf("\r    "+cyan("[Vuln Scan]")+" Assets %d/%d | POCs %d/%d scanning..."+eraseLine(),
				completed, scanTotal, completedPOCs, totalPOCs)
			mu.Unlock()

			vulns, cmdLine, runErr := engine.RunScan(ctx, cfg, idx, asset.URL, tplIDs)

			if ctx.Err() != nil {
				return
			}

			mu.Lock()
			completed++
			completedPOCs += len(tplIDs)

			logger.Write("  [Asset %d] %s\n", idx, asset.URL)
			logger.Write("    nuclei: %s\n", cmdLine)

			if runErr != nil {
				logger.Write("    [!] failed: %v\n", runErr)
				failedAssets++
			}
			for _, v := range vulns {
				logger.Write("      [vuln] %s | host=%s | matched-at=%s | [%s] %s\n",
					v.TemplateID, v.Host, v.MatchedAt, v.Info.Severity, v.Info.Name)
			}
			if len(vulns) == 0 && runErr == nil {
				logger.Write("      [none]\n")
			}
			logger.Write("    result: %d findings\n", len(vulns))
			if runErr != nil && len(vulns) > 0 {
				logger.Write("    [!] partial results retained from failed process\n")
			}

			for _, v := range vulns {
				key := v.TemplateID + "|" + asset.URL
				if existing, exists := seenVuln[key]; exists {
					entry := &allVulns[existing]
					if len(entry.RawRequests) == 0 {
						entry.RawRequests = []string{entry.RawRequest, v.Request}
						entry.RawResponses = []string{entry.RawResponse, v.Response}
					} else {
						entry.RawRequests = append(entry.RawRequests, v.Request)
						entry.RawResponses = append(entry.RawResponses, v.Response)
					}
				} else {
					seenVuln[key] = len(allVulns)
					allVulns = append(allVulns, scanner.VulnResult{
						Asset:        asset,
						TemplateName: v.Info.Name,
						Severity:     v.Info.Severity,
						FileName:     v.TemplateID,
						RawRequest:   v.Request,
						RawResponse:  v.Response,
					})
				}
			}

			fmt.Printf("\r    "+cyan("[Vuln Scan]")+" Assets %d/%d | POCs %d/%d %s"+eraseLine(),
				completed, scanTotal, completedPOCs, totalPOCs, truncateURL(asset.URL, 60))
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	fmt.Printf("\r    "+cyan("[Vuln Scan]")+" Assets %d/%d | POCs %d/%d "+green("done")+eraseLine()+"\n", scanTotal, scanTotal, totalPOCs, totalPOCs)
	fmt.Print("\n  " + green("[+]") + " Vulnerability scanning complete!\n")
	if failedAssets > 0 {
		fmt.Printf("  "+yellow("[!]")+" %d assets failed Nuclei scanning; see %s\n",
			failedAssets, filepath.Join(outputDir, "log.txt"))
	}

	totalVulns := len(allVulns)
	if totalVulns > 0 {
		sevCount := map[string]int{}
		for _, v := range allVulns {
			sevCount[v.Severity]++
		}
		fmt.Println()
		fmt.Printf("  "+green("Findings")+": "+bold("%d"), totalVulns)
		sevOrder := []string{"critical", "high", "medium", "low", "info"}
		sevNames := map[string]string{"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
		var logParts []string
		logParts = append(logParts, fmt.Sprintf("Findings: %d", totalVulns))
		for _, sev := range sevOrder {
			if n := sevCount[sev]; n > 0 {
				fmt.Printf("  %s: %d", sevTag(sev), n)
				logParts = append(logParts, fmt.Sprintf("%s: %d", sevNames[sev], n))
			}
		}
		logger.Write("%s", "\n"+strings.Join(logParts, "  "))
		logger.Write("\n")
		fmt.Println()
		fmt.Println()
		fmt.Println(bold("── Finding Details ──"))
		for _, sev := range sevOrder {
			for _, v := range allVulns {
				if v.Severity == sev {
					fmt.Printf("  "+sevTag(v.Severity)+"  %s\n", cyan(v.TemplateName))
					fmt.Printf("        POC: %s\n", v.FileName)
					fmt.Printf("        URL: %s\n", cyan(v.Asset.URL))
				}
			}
		}
	} else {
		fmt.Println("\n  " + yellow("[*]") + " no findings")
	}

	// ========== Phase 4: Report generation ==========
	ts := time.Now().Format("20060102-150405")
	htmlPath := filepath.Join(outputDir, fmt.Sprintf("Zack-Vulscan-%s-Vulnerability-Report.html", ts))
	xlsxPath := filepath.Join(outputDir, fmt.Sprintf("Zack-Vulscan-%s-Asset-Report.xlsx", ts))

	logger.Write("── Phase 4/4: Report Generation ──\n")

	fmt.Println()
	fmt.Println(bold("── Phase 4/4: Report Generation ──"))
	if err := report.GenerateHTML(htmlPath, allVulns); err != nil {
		fmt.Printf("  "+red("[-]")+" failed to generate HTML report: %v\n", err)
	} else {
		fmt.Printf("  "+green("[+]")+" vulnerability report: "+cyan("%s")+"\n", htmlPath)
		logger.Write("  vulnerability report: %s\n", htmlPath)
	}
	if err := report.GenerateXLSX(xlsxPath, aliveAssets); err != nil {
		fmt.Printf("  "+red("[-]")+" failed to generate XLSX report: %v\n", err)
	} else {
		fmt.Printf("  "+green("[+]")+" asset report: "+cyan("%s")+"\n", xlsxPath)
		logger.Write("  asset report: %s\n", xlsxPath)
	}

	// ---- Elapsed time ----
	endTime := time.Now()
	elapsed := endTime.Sub(startTime).Round(time.Second)
	fmt.Printf("\n  "+green("Elapsed")+": "+bold("%v")+"\n", elapsed)

	// ---- Summary in log ----
	logger.Write("\n========================================\n")
	logger.Write("Scan complete: %s\n", endTime.Format("2006-01-02 15:04:05"))
	logger.Write("Elapsed: %v\n", elapsed)
	logger.Write("Live assets: %d\n", len(aliveAssets))
	logger.Write("Matched assets: %d\n", matchedAssetCount)
	logger.Write("Total findings: %d\n", totalVulns)
	if totalVulns > 0 {
		sevCount := map[string]int{}
		for _, v := range allVulns {
			sevCount[v.Severity]++
		}
		logger.Write("  Critical: %d  High: %d  Medium: %d  Low: %d  Info: %d\n",
			sevCount["critical"], sevCount["high"], sevCount["medium"], sevCount["low"], sevCount["info"])
	}
	logger.Write("========================================\n")
}

// validateSeverity rejects unknown severity levels so a typo cannot silently
// filter out every template. Empty means "all levels".
func validateSeverity(severity string) error {
	if strings.TrimSpace(severity) == "" {
		return nil
	}
	valid := map[string]struct{}{
		"critical": {},
		"high":     {},
		"medium":   {},
		"low":      {},
		"info":     {},
	}
	for _, part := range strings.Split(severity, ",") {
		level := strings.ToLower(strings.TrimSpace(part))
		if level == "" {
			return fmt.Errorf("-severity contains an empty severity level")
		}
		if _, ok := valid[level]; !ok {
			return fmt.Errorf("-severity level %q is invalid (valid values: critical, high, medium, low, info)", level)
		}
	}
	return nil
}

func parseAssetFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	var targets []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			targets = append(targets, line)
		}
	}
	return targets, nil
}

func dedupeTargets(targets []string) []string {
	seen := make(map[string]bool, len(targets))
	out := make([]string, 0, len(targets))
	for _, raw := range targets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		key := targetKey(raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, raw)
	}
	return out
}

func targetKey(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = normalizedHostPort(u)
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

// aliveAssetKey normalizes the URL of an AliveAsset for deduplication. The
// scheme and host are case-insensitive, default ports are removed, and an
// empty path is equivalent to "/". Query strings remain significant.
func aliveAssetKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = normalizedHostPort(u)
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

func normalizedHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return strings.ToLower(u.Host)
	}
	port := u.Port()
	if port == defaultPort(u.Scheme) {
		port = ""
	}
	if port == "" {
		return host
	}
	return net.JoinHostPort(host, port)
}

func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

// dedupeAliveAssets merges assets that resolve to the same normalized URL.
// The first response is kept, while fingerprint sets are unioned so a later
// probe can still contribute a fingerprint that the first probe missed.
func dedupeAliveAssets(assets []scanner.AliveAsset) ([]scanner.AliveAsset, int) {
	seen := make(map[string]int, len(assets))
	out := make([]scanner.AliveAsset, 0, len(assets))
	for _, asset := range assets {
		key := aliveAssetKey(asset.URL)
		if idx, ok := seen[key]; ok {
			out[idx].MatchedFPs = mergeFingerprints(out[idx].MatchedFPs, asset.MatchedFPs)
			continue
		}
		seen[key] = len(out)
		out = append(out, asset)
	}
	return out, len(assets) - len(out)
}

func mergeFingerprints(dst, extra []util.Fingerprint) []util.Fingerprint {
	if len(extra) == 0 {
		return dst
	}
	seen := make(map[string]bool, len(dst)+len(extra))
	for _, fp := range dst {
		seen[fp.Name] = true
	}
	for _, fp := range extra {
		if seen[fp.Name] {
			continue
		}
		seen[fp.Name] = true
		dst = append(dst, fp)
	}
	return dst
}

func truncateURL(raw string, maxLen int) string {
	if len(raw) <= maxLen {
		return raw
	}
	return raw[:maxLen-3] + "..."
}
