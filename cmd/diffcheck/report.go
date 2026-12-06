package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/libpanto/libpanto-correctness/panto"
)

type pyWorker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
}

type pyBatchReq struct {
	B64 string `json:"b64"`
}

type pyBatchResp struct {
	OK   bool       `json:"ok"`
	Tree oracleNode `json:"tree"`
	Err  string     `json:"err"`
}

func startPyWorker(script string) (*pyWorker, error) {
	cmd := exec.Command("python3", script, "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &pyWorker{
		cmd:    cmd,
		stdin:  stdin,
		reader: bufio.NewReaderSize(stdout, 1024*1024),
	}, nil
}

func (w *pyWorker) Parse(raw []byte) (oracleNode, error) {
	line, err := json.Marshal(pyBatchReq{B64: base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		return oracleNode{}, err
	}
	if _, err := w.stdin.Write(append(line, '\n')); err != nil {
		return oracleNode{}, err
	}
	respLine, err := w.reader.ReadBytes('\n')
	if err != nil {
		return oracleNode{}, err
	}
	var resp pyBatchResp
	if err := json.Unmarshal(respLine, &resp); err != nil {
		return oracleNode{}, err
	}
	if !resp.OK {
		return oracleNode{}, fmt.Errorf("%s", resp.Err)
	}
	return resp.Tree, nil
}

func (w *pyWorker) Close() {
	if w == nil {
		return
	}
	_ = w.stdin.Close()
	_ = w.cmd.Wait()
}

type diffEntry struct {
	Path   string
	Detail string
}

type knownBucket struct {
	Name        string
	Explanation string
	Count       int
	Samples     []string
}

func detectPythonVersion() string {
	out, err := exec.Command("python3", "--version").CombinedOutput()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

type reportData struct {
	Version       string
	GoVersion     string
	PythonVersion string
	Platform      string
	Inputs        []string
	Strict        bool
	Recursive     bool
	StripMboxFrom bool
	UseGo         bool
	UsePython     bool
	Elapsed       time.Duration
	Stats         stats

	InvariantFails []diffEntry
	BothDiffs      []diffEntry
	Unclassified   []diffEntry
	Known          map[string]*knownBucket
}

func newReportData(version, pyVersion string, inputs []string, strict, recursive, stripMbox, useGo, usePython bool) *reportData {
	return &reportData{
		Version:       version,
		GoVersion:     runtime.Version(),
		PythonVersion: pyVersion,
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		Inputs:        inputs,
		Strict:        strict,
		Recursive:     recursive,
		StripMboxFrom: stripMbox,
		UseGo:         useGo,
		UsePython:     usePython,
		Known:         make(map[string]*knownBucket),
	}
}

func (r *reportData) addKnown(name, explanation, path string) {
	b, ok := r.Known[name]
	if !ok {
		b = &knownBucket{Name: name, Explanation: explanation}
		r.Known[name] = b
	}
	b.Count++
	if len(b.Samples) < 3 {
		b.Samples = append(b.Samples, path)
	}
}

func (r *reportData) classify(
	path string,
	snap panto.PartNode,
	goRan bool, goErr error, goDiff string,
	pyRan bool, pyErr error, pyTree oracleNode, pyDiff string,
) {
	// High-priority: both Go and Python ran cleanly and both disagree with libpanto.
	if goRan && goErr == nil && goDiff != "" && pyRan && pyErr == nil && pyDiff != "" {
		r.BothDiffs = append(r.BothDiffs, diffEntry{
			Path:   path,
			Detail: fmt.Sprintf("go=(%s) | python=(%s)", goDiff, pyDiff),
		})
		return
	}

	if goDiff != "" {
		r.classifyGoDiff(path, snap, pyRan && pyErr == nil && pyDiff == "", goDiff)
	}
	if pyDiff != "" {
		r.classifyPyDiff(path, snap, pyTree, goRan && goErr == nil && goDiff == "", pyDiff)
	}
}

func (r *reportData) classifyGoDiff(path string, snap panto.PartNode, pyAgrees bool, diff string) {
	if strings.Contains(diff, "kind panto=message go=leaf") && pyAgrees {
		r.addKnown(
			"Go: multipart/digest untyped child",
			"RFC 2046 Section 5.1.5 defaults untyped multipart/digest children to message/rfc822; libpanto & Python agree, Go stdlib does not.",
			path,
		)
		return
	}
	if strings.Contains(diff, "kind panto=multipart go=leaf") && pyAgrees && hasBoundaryStar(snap) {
		r.addKnown(
			"Go: RFC 2231 boundary*= parameter",
			"RFC 2231 Section 4 extended boundary*= parameter; libpanto & Python decode it, Go mime.ParseMediaType does not.",
			path,
		)
		return
	}
	if strings.Contains(diff, "header key count") && pyAgrees {
		r.addKnown(
			"Go: malformed header line recovery (Python agrees)",
			"Header block contains an unindented non-header line or space in field name; libpanto & Python stop headers there per RFC 5322, while Go net/textproto skips or accepts it.",
			path,
		)
		return
	}
	r.Unclassified = append(r.Unclassified, diffEntry{Path: path, Detail: "GODIFF: " + diff})
}

func (r *reportData) classifyPyDiff(path string, snap panto.PartNode, pyTree oracleNode, goAgrees bool, diff string) {
	if strings.Contains(diff, "kind panto=multipart python=leaf") && hasDefect(pyTree, "StartBoundaryNotFoundDefect") {
		r.addKnown(
			"Python: missing multipart boundary",
			"Header declares multipart/* with a boundary that never appears in body; Python downgrades to leaf, libpanto keeps multipart with 0 children + warning.",
			path,
		)
		return
	}
	if strings.Contains(diff, "kind panto=leaf python=multipart") && hasSubtype(pyTree, "message/delivery-status", "message/external-body") {
		r.addKnown(
			"Python: message/delivery-status or external-body",
			"Python parses these specialized subtypes as multipart containers; libpanto intentionally only recurses into message/rfc822 and message/global.",
			path,
		)
		return
	}
	if strings.Contains(diff, "decoded sha256") && goAgrees && hasCTE(snap, "quoted-printable") {
		r.addKnown(
			"Python: quoted-printable trailing whitespace (Go agrees)",
			"RFC 2045 Section 6.7 Rule #3 strips trailing unencoded whitespace before EOL; libpanto & Go agree, Python quopri preserves it after soft line breaks.",
			path,
		)
		return
	}
	if strings.Contains(diff, "decoded sha256") && hasDefect(pyTree, "CloseBoundaryNotFoundDefect") {
		r.addKnown(
			"Python: truncated multipart EOF newline trim",
			"Multipart has no valid closing boundary (CloseBoundaryNotFoundDefect); Python trims a trailing newline at EOF while libpanto preserves exact bytes.",
			path,
		)
		return
	}
	if strings.Contains(diff, "header ") && goAgrees && (strings.Contains(diff, "panto=\"\\t") || strings.Contains(diff, "panto=\" ")) {
		r.addKnown(
			"Python: leading whitespace after colon fold (Go agrees)",
			"Header folded immediately after ':'; libpanto preserves folding whitespace per RFC 5322 Section 2.2.3 unfolding while Python strips leading whitespace.",
			path,
		)
		return
	}
	if strings.Contains(diff, "children panto=") && (goAgrees || hasEmptyLeafChild(snap)) {
		r.addKnown(
			"Python: consecutive empty boundaries",
			"Back-to-back delimiters enclose empty parts per RFC 2046 Section 5.1.1; libpanto keeps them, Python drops them.",
			path,
		)
		return
	}
	r.Unclassified = append(r.Unclassified, diffEntry{Path: path, Detail: "PYDIFF: " + diff})
}

func hasEmptyLeafChild(n panto.PartNode) bool {
	for _, c := range n.Children {
		if c.Kind == "leaf" && len(c.Headers) == 0 && c.DecodedSHA256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
			return true
		}
		if hasEmptyLeafChild(c) {
			return true
		}
	}
	return false
}

func hasDefect(n oracleNode, name string) bool {
	for _, d := range n.Defects {
		if d == name {
			return true
		}
	}
	for _, c := range n.Children {
		if hasDefect(c, name) {
			return true
		}
	}
	return false
}

func hasSubtype(n oracleNode, subtypes ...string) bool {
	ct := strings.ToLower(n.ContentType)
	for _, sub := range subtypes {
		if strings.HasPrefix(ct, sub) {
			return true
		}
	}
	for _, c := range n.Children {
		if hasSubtype(c, subtypes...) {
			return true
		}
	}
	return false
}

func hasCTE(n panto.PartNode, target string) bool {
	if strings.EqualFold(strings.TrimSpace(n.CTE), target) {
		return true
	}
	for _, c := range n.Children {
		if hasCTE(c, target) {
			return true
		}
	}
	return false
}

func hasBoundaryStar(n panto.PartNode) bool {
	if strings.Contains(strings.ToLower(n.ContentType), "boundary*=") {
		return true
	}
	for _, c := range n.Children {
		if hasBoundaryStar(c) {
			return true
		}
	}
	return false
}

func (r *reportData) writeMarkdown(outPath string) error {
	var b strings.Builder

	statusBadge := "PASS"
	if r.Stats.invariantFails > 0 || r.Stats.leaks > 0 || len(r.BothDiffs) > 0 {
		statusBadge = "NEEDS TRIAGE"
	}

	secs := r.Elapsed.Seconds()
	rate := 0.0
	if secs > 0 {
		rate = float64(r.Stats.files) / secs
	}

	fmt.Fprintf(&b, "# libpanto Correctness Report (%s)\n\n", statusBadge)
	fmt.Fprintf(&b, "- **Generated**: %s\n", time.Now().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **libpanto**: `%s` (`%s`)\n", r.Version, r.Platform)
	fmt.Fprintf(&b, "- **Go**: `%s`\n", r.GoVersion)
	if r.UsePython {
		fmt.Fprintf(&b, "- **Python**: `%s`\n", r.PythonVersion)
	}
	fmt.Fprintf(&b, "- **Inputs**: `%s`\n", strings.Join(r.Inputs, "`, `"))
	fmt.Fprintf(&b, "- **Flags**: `strict=%v`, `recursive=%v`, `strip-mbox-from=%v`, `go=%v`, `python=%v`\n",
		r.Strict, r.Recursive, r.StripMboxFrom, r.UseGo, r.UsePython)
	fmt.Fprintf(&b, "- **Runtime**: %.2fs (%.0f files/sec)\n\n", secs, rate)

	b.WriteString("## Scorecard\n\n")
	b.WriteString("| Check | Count | Status |\n")
	b.WriteString("|---|---:|---|\n")
	fmt.Fprintf(&b, "| Files scanned | %d | |\n", r.Stats.files)
	fmt.Fprintf(&b, "| Parse errors | %d | %s |\n", r.Stats.parseErrors, okOrWarn(r.Stats.parseErrors))
	fmt.Fprintf(&b, "| Hard invariant failures (lossless / parity / canonical) | %d | %s |\n", r.Stats.invariantFails, okOrFail(r.Stats.invariantFails))
	fmt.Fprintf(&b, "| Memory leaks (`allocs != frees`) | %d | %s |\n", r.Stats.leaks, okOrFail(r.Stats.leaks))
	fmt.Fprintf(&b, "| High-priority `BOTHDIFF` (Go & Python agree vs libpanto) | %d | %s |\n", len(r.BothDiffs), okOrFail(len(r.BothDiffs)))
	fmt.Fprintf(&b, "| Unclassified single-oracle diffs | %d | %s |\n", len(r.Unclassified), okOrWarn(len(r.Unclassified)))
	if r.UseGo {
		fmt.Fprintf(&b, "| Go oracle diffs / parse errors | %d / %d | |\n", r.Stats.goDiffs, r.Stats.goErrors)
	}
	if r.UsePython {
		fmt.Fprintf(&b, "| Python oracle diffs | %d | |\n", r.Stats.pyDiffs)
	}
	b.WriteString("\n")

	b.WriteString("## Needs Triage\n\n")
	if len(r.InvariantFails) == 0 && len(r.BothDiffs) == 0 && len(r.Unclassified) == 0 {
		b.WriteString("None — all hard invariants, leak checks, and triangulated oracle checks passed.\n\n")
	} else {
		writeEntrySection(&b, "Hard Invariant Failures", r.InvariantFails)
		writeEntrySection(&b, "High-Priority `BOTHDIFF` (Go & Python Agree vs libpanto)", r.BothDiffs)
		writeEntrySection(&b, "Unclassified Single-Oracle Diffs", r.Unclassified)
	}

	b.WriteString("## Known Oracle / Policy Differences\n\n")
	if len(r.Known) == 0 {
		b.WriteString("None.\n")
	} else {
		keys := make([]string, 0, len(r.Known))
		for k := range r.Known {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if r.Known[keys[i]].Count != r.Known[keys[j]].Count {
				return r.Known[keys[i]].Count > r.Known[keys[j]].Count
			}
			return keys[i] < keys[j]
		})
		b.WriteString("| Category | Count | Explanation | Sample Files |\n")
		b.WriteString("|---|---:|---|---|\n")
		for _, k := range keys {
			kb := r.Known[k]
			fmt.Fprintf(&b, "| %s | %d | %s | `%s` |\n",
				kb.Name, kb.Count, kb.Explanation, strings.Join(kb.Samples, "`, `"))
		}
	}

	return os.WriteFile(outPath, []byte(b.String()), 0o644)
}

func writeEntrySection(b *strings.Builder, title string, entries []diffEntry) {
	if len(entries) == 0 {
		return
	}
	fmt.Fprintf(b, "### %s (%d)\n\n", title, len(entries))
	limit := len(entries)
	if limit > 50 {
		limit = 50
	}
	for _, e := range entries[:limit] {
		fmt.Fprintf(b, "- `%s`: %s\n", e.Path, e.Detail)
	}
	if len(entries) > limit {
		fmt.Fprintf(b, "- ... and %d more\n", len(entries)-limit)
	}
	b.WriteString("\n")
}

func okOrFail(n int) string {
	if n == 0 {
		return "PASS"
	}
	return "FAIL"
}

func okOrWarn(n int) string {
	if n == 0 {
		return "PASS"
	}
	return "INFO"
}
