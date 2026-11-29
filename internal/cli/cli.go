package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudbillrescue/mongodigest/internal/demo"
	"github.com/cloudbillrescue/mongodigest/internal/digest"
	"github.com/cloudbillrescue/mongodigest/internal/report"
)

// Build metadata injected at release time via -ldflags.
var (
	Version = "0.1.0-dev"
	Commit  = "none"
	Date    = "unknown"
)

var errUsage = errors.New("usage error")

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type commonOpts struct {
	format       string
	outs         stringSliceFlag
	sortBy       string
	top          int
	ns           string
	minMs        float64
	exportPrompt string
	noColor      bool
}

// Run executes the CLI command tree and returns a Unix exit code (0, 1, or 2).
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stdout)
		return 0
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		printRootUsage(stdout)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "mongodigest %s (commit=%s, built=%s)\n", Version, Commit, Date)
		return 0
	case "analyze":
		return handleCode(runAnalyze(rest, stdin, stdout, stderr), stderr)
	case "diff":
		return handleCode(runDiff(rest, stdout, stderr), stderr)
	case "demo":
		return handleCode(runDemo(rest, stdout, stderr), stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", sub)
		printRootUsage(stderr)
		return 2
	}
}

func handleCode(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintf(stderr, "error: %v\n", err)
	if errors.Is(err, errUsage) {
		return 2
	}
	return 1
}

func registerCommonFlags(fs *flag.FlagSet, o *commonOpts, includeAnalyzeFilters bool) {
	fs.StringVar(&o.format, "format", "table", "stdout format: table|json|markdown")
	fs.StringVar(&o.format, "f", "table", "stdout format: table|json|markdown")
	fs.Var(&o.outs, "out", "write report to file (.html, .md, .json); repeatable")
	fs.Var(&o.outs, "o", "write report to file (.html, .md, .json); repeatable")
	fs.StringVar(&o.exportPrompt, "export-prompt", "", "write ~3-4KB redacted AI diagnostic prompt to path (or '-' for stdout)")
	fs.BoolVar(&o.noColor, "no-color", false, "disable ANSI colors")
	if includeAnalyzeFilters {
		fs.StringVar(&o.sortBy, "sort", "cpu", "sort shapes by: cpu|duration|docs|read|count")
		fs.StringVar(&o.sortBy, "s", "cpu", "sort shapes by: cpu|duration|docs|read|count")
		fs.IntVar(&o.top, "top", 20, "number of top query shapes to display")
		fs.IntVar(&o.top, "n", 20, "number of top query shapes to display")
		fs.StringVar(&o.ns, "ns", "", "filter by namespace prefix (e.g. game.)")
		fs.Float64Var(&o.minMs, "min-ms", 0, "ignore entries faster than threshold in ms")
	} else {
		o.sortBy = "cpu"
		o.top = 20
	}
}

func commonValueFlags(includeAnalyzeFilters bool) map[string]bool {
	m := map[string]bool{
		"f": true, "format": true,
		"o": true, "out": true,
		"export-prompt": true,
	}
	if includeAnalyzeFilters {
		m["s"] = true
		m["sort"] = true
		m["n"] = true
		m["top"] = true
		m["ns"] = true
		m["min-ms"] = true
	}
	return m
}

func runAnalyze(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	var o commonOpts
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, &o, true)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mongodigest analyze [flags] <file... | ->")
		fs.PrintDefaults()
	}

	if err := fs.Parse(reorderArgs(args, commonValueFlags(true))); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if err := validateCommonOpts(o, true); err != nil {
		return err
	}
	files := fs.Args()
	if len(files) == 0 {
		return fmt.Errorf("%w: provide at least one log file path or '-' for stdin", errUsage)
	}
	if err := guardOutputOverwrite(files, o); err != nil {
		return err
	}

	a, err := digest.AnalyzeFiles(files, stdin, digest.AnalyzeOptions{
		TopN:            o.top,
		SortBy:          digest.SortBy(o.sortBy),
		NamespacePrefix: o.ns,
		MinDurationMs:   o.minMs,
	})
	if err != nil {
		return err
	}
	printParseWarnings(stderr, a.ParseStats)
	return emitAnalysisOutputs(a, o, stdout, stderr)
}

func runDiff(args []string, stdout, stderr io.Writer) error {
	var o commonOpts
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, &o, false)
	fs.StringVar(&o.ns, "ns", "", "filter by namespace prefix")
	fs.Float64Var(&o.minMs, "min-ms", 0, "ignore entries faster than threshold in ms")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mongodigest diff [flags] <before-log> <after-log>")
		fs.PrintDefaults()
	}

	valFlags := commonValueFlags(false)
	valFlags["ns"] = true
	valFlags["min-ms"] = true
	if err := fs.Parse(reorderArgs(args, valFlags)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if err := validateCommonOpts(o, false); err != nil {
		return err
	}
	pos := fs.Args()
	if len(pos) != 2 {
		return fmt.Errorf("%w: diff requires exactly 2 log files: <before> <after>", errUsage)
	}
	if err := guardOutputOverwrite(pos, o); err != nil {
		return err
	}

	aOpts := digest.AnalyzeOptions{
		TopN:            50,
		SortBy:          digest.SortCPU,
		NamespacePrefix: o.ns,
		MinDurationMs:   o.minMs,
	}
	before, err := digest.AnalyzeFiles([]string{pos[0]}, nil, aOpts)
	if err != nil {
		return fmt.Errorf("before log: %w", err)
	}
	after, err := digest.AnalyzeFiles([]string{pos[1]}, nil, aOpts)
	if err != nil {
		return fmt.Errorf("after log: %w", err)
	}
	printParseWarnings(stderr, before.ParseStats)
	printParseWarnings(stderr, after.ParseStats)

	d := digest.Compare(before, after, pos[0], pos[1])
	return emitDiffOutputs(d, o, stdout, stderr)
}

func runDemo(args []string, stdout, stderr io.Writer) error {
	mode := "analyze"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "analyze", "diff":
			mode = args[0]
			args = args[1:]
		default:
			return fmt.Errorf("%w: unknown demo mode %q (expected 'analyze' or 'diff')", errUsage, args[0])
		}
	}

	var o commonOpts
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, &o, mode == "analyze")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mongodigest demo [analyze|diff] [flags]")
		fs.PrintDefaults()
	}

	if err := fs.Parse(reorderArgs(args, commonValueFlags(mode == "analyze"))); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if err := validateCommonOpts(o, mode == "analyze"); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected positional args in demo: %v", errUsage, fs.Args())
	}

	aOpts := digest.AnalyzeOptions{
		TopN:            o.top,
		SortBy:          digest.SortBy(o.sortBy),
		NamespacePrefix: o.ns,
		MinDurationMs:   o.minMs,
	}
	if mode == "diff" {
		before, err := digest.AnalyzeReader(strings.NewReader(demo.BeforeLog()), "demo-before.log", aOpts)
		if err != nil {
			return err
		}
		after, err := digest.AnalyzeReader(strings.NewReader(demo.AfterLog()), "demo-after.log", aOpts)
		if err != nil {
			return err
		}
		d := digest.Compare(before, after, "demo-before.log", "demo-after.log")
		return emitDiffOutputs(d, o, stdout, stderr)
	}

	a, err := digest.AnalyzeReader(strings.NewReader(demo.BeforeLog()), "demo-before.log", aOpts)
	if err != nil {
		return err
	}
	return emitAnalysisOutputs(a, o, stdout, stderr)
}

func emitAnalysisOutputs(a *digest.Analysis, o commonOpts, stdout, stderr io.Writer) error {
	for _, outPath := range o.outs {
		if err := writeAnalysisFile(outPath, a); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "Report written to %s\n", outPath)
	}

	if o.exportPrompt == "-" {
		return report.WriteAnalysisPrompt(stdout, a)
	}
	if o.exportPrompt != "" {
		if err := writeFileWith(o.exportPrompt, func(w io.Writer) error {
			return report.WriteAnalysisPrompt(w, a)
		}); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "Prompt written to %s\n", o.exportPrompt)
	}

	switch o.format {
	case "json":
		return report.WriteJSON(stdout, a)
	case "markdown", "md":
		return report.WriteAnalysisMarkdown(stdout, a)
	default:
		return report.WriteAnalysisTerminal(stdout, a, useColor(stdout, o.noColor))
	}
}

func emitDiffOutputs(d *digest.DiffResult, o commonOpts, stdout, stderr io.Writer) error {
	for _, outPath := range o.outs {
		if err := writeDiffFile(outPath, d); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "Report written to %s\n", outPath)
	}

	if o.exportPrompt == "-" {
		return report.WriteDiffPrompt(stdout, d)
	}
	if o.exportPrompt != "" {
		if err := writeFileWith(o.exportPrompt, func(w io.Writer) error {
			return report.WriteDiffPrompt(w, d)
		}); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "Prompt written to %s\n", o.exportPrompt)
	}

	switch o.format {
	case "json":
		return report.WriteJSON(stdout, d)
	case "markdown", "md":
		return report.WriteDiffMarkdown(stdout, d)
	default:
		return report.WriteDiffTerminal(stdout, d, useColor(stdout, o.noColor))
	}
}

func writeAnalysisFile(path string, a *digest.Analysis) error {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".html", ".htm":
		return writeFileWith(path, func(w io.Writer) error { return report.WriteAnalysisHTML(w, a) })
	case ".md", ".markdown":
		return writeFileWith(path, func(w io.Writer) error { return report.WriteAnalysisMarkdown(w, a) })
	case ".json":
		return writeFileWith(path, func(w io.Writer) error { return report.WriteJSON(w, a) })
	default:
		return fmt.Errorf("%w: unsupported --out extension %q (use .html, .md, or .json)", errUsage, filepath.Ext(path))
	}
}

func writeDiffFile(path string, d *digest.DiffResult) error {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".html", ".htm":
		return writeFileWith(path, func(w io.Writer) error { return report.WriteDiffHTML(w, d) })
	case ".md", ".markdown":
		return writeFileWith(path, func(w io.Writer) error { return report.WriteDiffMarkdown(w, d) })
	case ".json":
		return writeFileWith(path, func(w io.Writer) error { return report.WriteJSON(w, d) })
	default:
		return fmt.Errorf("%w: unsupported --out extension %q (use .html, .md, or .json)", errUsage, filepath.Ext(path))
	}
}

func writeFileWith(path string, fn func(io.Writer) error) error {
	var buf bytes.Buffer
	if err := fn(&buf); err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func validateCommonOpts(o commonOpts, checkSort bool) error {
	switch o.format {
	case "table", "json", "markdown", "md":
	default:
		return fmt.Errorf("%w: invalid --format %q (use table|json|markdown)", errUsage, o.format)
	}
	if checkSort {
		switch digest.SortBy(o.sortBy) {
		case digest.SortCPU, digest.SortDuration, digest.SortDocs, digest.SortRead, digest.SortCount:
		default:
			return fmt.Errorf("%w: invalid --sort %q (use cpu|duration|docs|read|count)", errUsage, o.sortBy)
		}
		if o.top <= 0 {
			return fmt.Errorf("%w: --top must be > 0", errUsage)
		}
	}
	for _, outPath := range o.outs {
		switch strings.ToLower(filepath.Ext(outPath)) {
		case ".html", ".htm", ".md", ".markdown", ".json":
		default:
			return fmt.Errorf("%w: unsupported --out extension %q (use .html, .md, or .json)", errUsage, filepath.Ext(outPath))
		}
	}
	return nil
}

func printParseWarnings(stderr io.Writer, ps digest.ParseStats) {
	if ps.OversizedLines > 0 {
		fmt.Fprintf(stderr, "warning: skipped %d oversized lines (>16 MiB)\n", ps.OversizedLines)
	}
	if ps.InvalidJSON > 0 {
		fmt.Fprintf(stderr, "warning: skipped %d malformed JSON lines\n", ps.InvalidJSON)
	}
}

func useColor(stdout io.Writer, noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := stdout.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func guardOutputOverwrite(inputs []string, o commonOpts) error {
	var outs []string
	outs = append(outs, o.outs...)
	if o.exportPrompt != "" && o.exportPrompt != "-" {
		outs = append(outs, o.exportPrompt)
	}
	if len(outs) == 0 {
		return nil
	}
	for _, in := range inputs {
		if in == "-" {
			continue
		}
		absIn, err := filepath.Abs(filepath.Clean(in))
		if err != nil {
			continue
		}
		inInfo, inErr := os.Stat(absIn)
		for _, out := range outs {
			absOut, err := filepath.Abs(filepath.Clean(out))
			if err != nil {
				continue
			}
			samePath := absIn == absOut
			if !samePath && filepath.VolumeName(absIn) != "" {
				samePath = strings.EqualFold(absIn, absOut)
			}
			if !samePath && inErr == nil {
				if outInfo, outErr := os.Stat(absOut); outErr == nil {
					samePath = os.SameFile(inInfo, outInfo)
				}
			}
			if samePath {
				return fmt.Errorf("%w: output path %q would overwrite input file %q", errUsage, out, in)
			}
		}
	}
	return nil
}

// reorderArgs moves flag tokens before positional arguments so flags work in any position.
func reorderArgs(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		// Standalone "-" is stdin, not a flag.
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			if !strings.Contains(a, "=") {
				bare := strings.TrimLeft(a, "-")
				if valueFlags[bare] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func printRootUsage(w io.Writer) {
	fmt.Fprint(w, `mongodigest — Zero-dependency offline forensic CLI for MongoDB 4.4–8.0+ JSON slow logs

Usage:
  mongodigest analyze [flags] <file... | ->    Analyze mongod/mongos JSON logs, .gz archives, system.profile, or stdin
  mongodigest diff    [flags] <before> <after> Compare optimization impact (hourly rate-normalized)
  mongodigest demo    [analyze|diff] [flags]   1-second offline demo with built-in synthetic slow logs
  mongodigest version                          Print version and build metadata

Common Flags:
  -f, --format <table|json|markdown>   Stdout format (default: table)
  -o, --out <path>                     Export report (.html, .md, .json); repeatable
  -s, --sort <cpu|duration|docs|read|count>  Sort metric (default: cpu; auto-falls back to duration)
  -n, --top <int>                      Max query shapes shown (default: 20)
      --ns <prefix>                    Filter by namespace prefix (e.g. game.)
      --min-ms <float>                 Ignore queries faster than threshold (ms)
      --export-prompt <path|->         Emit ~3-4KB 100% redacted AI diagnostic prompt
      --no-color                       Disable ANSI colors

Examples:
  mongodigest demo
  mongodigest demo diff --out diff-report.html
  mongodigest analyze mongod.log.gz --out report.html --export-prompt prompt.md
  cat mongod.log | mongodigest analyze - --format json
`)
}
