package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/libpanto/libpanto-correctness/panto"
)

type stats struct {
	files          int
	parseErrors    int
	invariantFails int
	goErrors       int
	goDiffs        int
	pyDiffs        int
	leaks          int
}

func main() {
	strict := flag.Bool("strict", false, "parse in PANTO_PARSE_STRICT mode")
	recursive := flag.Bool("recursive", false, "enable PANTO_PARSE_FLAG_RECURSIVE_MESSAGE")
	stripMboxFrom := flag.Bool("strip-mbox-from", false, "strip a leading mbox 'From ' line before passing input to all parsers")
	useGo := flag.Bool("go", false, "compare decoded tree against Go stdlib (net/mail + mime/multipart)")
	usePython := flag.Bool("python", false, "compare decoded tree against oracles/python_email.py (batch worker)")
	checkHeaders := flag.Bool("headers", true, "compare unfolded header names and values against oracles")
	checkEdits := flag.Bool("check-edits", true, "verify edit locality (adding a header preserves untouched sibling bytes and re-parses cleanly)")
	pyScript := flag.String("python-script", "oracles/python_email.py", "path to python oracle script")
	reportPath := flag.String("report", "", "write a Markdown summary report to this path")
	failOnDiff := flag.Bool("fail-on-diff", false, "exit non-zero on oracle discrepancies")
	verbose := flag.Bool("v", false, "print per-file details")
	flag.Parse()

	if flag.NArg() == 0 {
		fmt.Fprintf(os.Stderr, "usage: diffcheck [flags] <file-or-dir>...\n")
		flag.PrintDefaults()
		os.Exit(2)
	}

	var py *pyWorker
	pyVersion := ""
	if *usePython {
		pyVersion = detectPythonVersion()
		var err error
		py, err = startPyWorker(*pyScript)
		if err != nil {
			fmt.Fprintf(os.Stderr, "start python oracle: %v\n", err)
			os.Exit(1)
		}
		defer py.Close()
	}

	start := time.Now()
	rep := newReportData(panto.Version(), pyVersion, flag.Args(), *strict, *recursive, *stripMboxFrom, *useGo, *usePython)
	if *usePython {
		fmt.Printf("libpanto %s | %s (%s) | %s (strict=%v recursive=%v strip_mbox_from=%v go=%v python=%v headers=%v check_edits=%v)\n",
			rep.Version, rep.GoVersion, rep.Platform, rep.PythonVersion, *strict, *recursive, *stripMboxFrom, *useGo, *usePython, *checkHeaders, *checkEdits)
	} else {
		fmt.Printf("libpanto %s | %s (%s) (strict=%v recursive=%v strip_mbox_from=%v go=%v python=%v headers=%v check_edits=%v)\n",
			rep.Version, rep.GoVersion, rep.Platform, *strict, *recursive, *stripMboxFrom, *useGo, *usePython, *checkHeaders, *checkEdits)
	}
	for _, arg := range flag.Args() {
		err := filepath.WalkDir(arg, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && path != arg {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(d.Name(), ".") {
				return nil
			}
			checkFile(path, *strict, *recursive, *stripMboxFrom, *useGo, *checkHeaders, *checkEdits, py, *verbose, rep)
			return nil
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "walk %s: %v\n", arg, err)
			os.Exit(1)
		}
	}

	rep.Elapsed = time.Since(start)
	st := rep.Stats
	fmt.Printf("\nSummary: files=%d parse_errors=%d invariant_fails=%d leaks=%d both_diffs=%d unclassified=%d go_diffs=%d (go_errs=%d) py_diffs=%d elapsed=%.2fs\n",
		st.files, st.parseErrors, st.invariantFails, st.leaks, len(rep.BothDiffs), len(rep.Unclassified), st.goDiffs, st.goErrors, st.pyDiffs, rep.Elapsed.Seconds())

	if *reportPath != "" {
		if err := rep.writeMarkdown(*reportPath); err != nil {
			fmt.Fprintf(os.Stderr, "write report %s: %v\n", *reportPath, err)
			os.Exit(1)
		}
		fmt.Printf("Wrote report to %s\n", *reportPath)
	}

	if st.invariantFails > 0 || st.leaks > 0 || (*failOnDiff && (len(rep.BothDiffs) > 0 || len(rep.Unclassified) > 0)) {
		os.Exit(1)
	}
}

func stripLeadingMboxFrom(raw []byte) []byte {
	if !bytes.HasPrefix(raw, []byte("From ")) {
		return raw
	}
	idx := bytes.IndexByte(raw, '\n')
	if idx < 0 {
		return raw
	}
	return raw[idx+1:]
}

func checkFile(path string, strict, recursive, stripMboxFrom, useGo, checkHeaders, checkEdits bool, py *pyWorker, verbose bool, rep *reportData) {
	st := &rep.Stats
	st.files++
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("ERROR   %s: read: %v\n", path, err)
		st.invariantFails++
		rep.InvariantFails = append(rep.InvariantFails, diffEntry{Path: path, Detail: err.Error()})
		return
	}
	if stripMboxFrom {
		raw = stripLeadingMboxFrom(raw)
	}

	doc, code, msg := panto.Parse(raw, strict, recursive)
	if code != panto.StatusOK {
		st.parseErrors++
		if strings.Contains(msg, "LEAK") {
			st.leaks++
		}
		if verbose {
			fmt.Printf("PARSE   %s: %s (%s)\n", path, panto.StatusString(code), msg)
		}
		return
	}

	var issues []string

	// 1. Lossless serialization invariant: untouched doc must serialize back byte-for-byte.
	written, wCode, wMsg := doc.Write(false)
	if wCode != panto.StatusOK {
		issues = append(issues, fmt.Sprintf("lossless write failed: %s (%s)", panto.StatusString(wCode), wMsg))
	} else if !bytes.Equal(written, raw) {
		issues = append(issues, fmt.Sprintf("lossless mismatch: in=%d bytes out=%d bytes", len(raw), len(written)))
	}

	// 2. Validator <-> Serializer parity: if validate returns OK, canonicalize write must also succeed.
	valCode, _, _, valMsg := doc.Validate()
	canon, cCode, cMsg := doc.Write(true)
	if valCode == panto.StatusOK && cCode != panto.StatusOK {
		issues = append(issues, fmt.Sprintf("validate=OK but canonical write failed: %s (%s)", panto.StatusString(cCode), cMsg))
	}

	// 3. Canonicalize equivalence: re-parsing canonical output yields same tree & decoded leaf SHA-256s.
	snap1 := doc.Snapshot()
	if cCode == panto.StatusOK {
		doc2, code2, msg2 := panto.Parse(canon, false, recursive)
		if code2 != panto.StatusOK {
			issues = append(issues, fmt.Sprintf("re-parse canonical output failed: %s (%s)", panto.StatusString(code2), msg2))
		} else {
			snap2 := doc2.Snapshot()
			if diff := diffNodes(snap1, snap2, "root"); diff != "" {
				issues = append(issues, "canonical re-parse tree mismatch: "+diff)
			}
			a2, f2 := doc2.Destroy()
			if a2 != f2 {
				st.leaks++
				issues = append(issues, fmt.Sprintf("leak in canonical re-parse: allocs=%d frees=%d", a2, f2))
			}
		}
	}

	// 4. Edit locality invariant: add a header to child 0 (or root), verify untouched
	// sibling parts stay byte-for-byte identical, and re-parse the modified message.
	if checkEdits {
		if editIss := runEditLocalityCheck(doc, snap1, valCode, recursive, st); editIss != "" {
			issues = append(issues, editIss)
		}
	}

	// 5. Counting allocator leak check.
	allocs, frees := doc.Destroy()
	if allocs != frees {
		st.leaks++
		issues = append(issues, fmt.Sprintf("allocator leak: allocs=%d frees=%d", allocs, frees))
	}

	if len(issues) > 0 {
		st.invariantFails++
		rep.InvariantFails = append(rep.InvariantFails, diffEntry{Path: path, Detail: strings.Join(issues, "; ")})
		fmt.Printf("FAIL    %s\n", path)
		for _, iss := range issues {
			fmt.Printf("        - %s\n", iss)
		}
	} else if verbose {
		fmt.Printf("OK      %s (validate=%s %s allocs=%d)\n", path, panto.StatusString(valCode), valMsg, allocs)
	}

	// 5. Optional in-process Go stdlib differential oracle.
	var goErr error
	var goDiff string
	if useGo {
		var goTree oracleNode
		goTree, goErr = runGoOracle(raw, recursive)
		if goErr != nil {
			st.goErrors++
			if verbose {
				fmt.Printf("GOERR   %s: %v\n", path, goErr)
			}
		} else if goDiff = diffWithOracle(snap1, goTree, "go", false, checkHeaders, "root"); goDiff != "" {
			st.goDiffs++
			if verbose {
				fmt.Printf("GODIFF  %s: %s\n", path, goDiff)
			}
		}
	}

	// 6. Optional persistent Python email differential oracle.
	var pyErr error
	var pyTree oracleNode
	var pyDiff string
	if py != nil {
		pyTree, pyErr = py.Parse(raw)
		if pyErr != nil {
			if verbose {
				fmt.Printf("PYERR   %s: %v\n", path, pyErr)
			}
		} else if pyDiff = diffWithOracle(snap1, pyTree, "python", true, checkHeaders, "root"); pyDiff != "" {
			st.pyDiffs++
			if verbose {
				fmt.Printf("PYDIFF  %s: %s\n", path, pyDiff)
			}
		}
	}

	rep.classify(path, snap1, useGo, goErr, goDiff, py != nil, pyErr, pyTree, pyDiff)
}

func diffNodes(a, b panto.PartNode, loc string) string {
	if a.Kind != b.Kind {
		return fmt.Sprintf("%s kind %s != %s", loc, a.Kind, b.Kind)
	}
	if a.Kind == "leaf" && a.DecodeStatus == panto.StatusOK && b.DecodeStatus == panto.StatusOK {
		if a.DecodedSHA256 != b.DecodedSHA256 {
			return fmt.Sprintf("%s leaf sha256 %s != %s", loc, a.DecodedSHA256[:12], b.DecodedSHA256[:12])
		}
	}
	if len(a.Children) != len(b.Children) {
		return fmt.Sprintf("%s children %d != %d", loc, len(a.Children), len(b.Children))
	}
	for i := range a.Children {
		if d := diffNodes(a.Children[i], b.Children[i], fmt.Sprintf("%s[%d]", loc, i)); d != "" {
			return d
		}
	}
	return ""
}

func diffWithOracle(a panto.PartNode, b oracleNode, oracleName string, messageIsMultipart, checkHeaders bool, loc string) string {
	if checkHeaders {
		if hdiff := diffHeaders(a.Headers, b, oracleName, loc); hdiff != "" {
			return hdiff
		}
	}
	if a.Kind == "leaf" && b.Kind == "leaf" {
		if a.DecodeStatus == panto.StatusOK && !b.DecodeErr && a.DecodedSHA256 != b.DecodedSHA256 {
			return fmt.Sprintf("%s decoded sha256 panto=%s %s=%s", loc, a.DecodedSHA256[:12], oracleName, b.DecodedSHA256[:12])
		}
		return ""
	}
	kindsMatch := a.Kind == b.Kind || (messageIsMultipart && a.Kind == "message" && b.Kind == "multipart")
	if !kindsMatch {
		return fmt.Sprintf("%s kind panto=%s %s=%s", loc, a.Kind, oracleName, b.Kind)
	}
	if len(a.Children) != len(b.Children) {
		return fmt.Sprintf("%s children panto=%d %s=%d", loc, len(a.Children), oracleName, len(b.Children))
	}
	for i := range a.Children {
		if d := diffWithOracle(a.Children[i], b.Children[i], oracleName, messageIsMultipart, checkHeaders, fmt.Sprintf("%s[%d]", loc, i)); d != "" {
			return d
		}
	}
	return ""
}

// collapseLinearWS collapses runs of SP/HTAB into a single space and trims
// leading/trailing SP/HTAB, matching Go's net/textproto.ReadMIMEHeader folding.
func collapseLinearWS(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	inWS := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' {
			if !inWS && out.Len() > 0 {
				out.WriteByte(' ')
			}
			inWS = true
		} else {
			out.WriteByte(c)
			inWS = false
		}
	}
	return strings.TrimRight(out.String(), " ")
}

func diffHeaders(pantoHdrs []panto.Header, b oracleNode, oracleName, loc string) string {
	// Python oracle provides ordered raw headers (exact RFC 5322 unfolding).
	if oracleName == "python" {
		if len(pantoHdrs) != len(b.OrderedHeaders) {
			return fmt.Sprintf("%s header count panto=%d python=%d", loc, len(pantoHdrs), len(b.OrderedHeaders))
		}
		for i, h := range pantoHdrs {
			oh := b.OrderedHeaders[i]
			if !strings.EqualFold(h.Name, oh[0]) {
				return fmt.Sprintf("%s header[%d] name panto=%q python=%q", loc, i, h.Name, oh[0])
			}
			// Python oracle base64-encodes exact header bytes (including non-UTF-8 octets).
			ovBytes, err := base64.StdEncoding.DecodeString(oh[1])
			if err != nil {
				return fmt.Sprintf("%s header %q invalid base64 from python oracle: %v", loc, h.Name, err)
			}
			// Compare exact unfolded values (trimming trailing SP/HTAB which Python strips on some headers).
			pv := strings.TrimRight(h.Value, " \t")
			ov := strings.TrimRight(string(ovBytes), " \t")
			if pv != ov {
				return fmt.Sprintf("%s header %q value mismatch: panto=%q python=%q", loc, h.Name, trunc(pv, 60), trunc(ov, 60))
			}
		}
		return ""
	}

	// Go oracle provides map[lower(name)][]value with net/textproto whitespace collapsing.
	if b.HeaderMap == nil {
		return ""
	}
	pMap := make(map[string][]string, len(pantoHdrs))
	for _, h := range pantoHdrs {
		lk := strings.ToLower(h.Name)
		pMap[lk] = append(pMap[lk], collapseLinearWS(h.Value))
	}
	if len(pMap) != len(b.HeaderMap) {
		return fmt.Sprintf("%s header key count panto=%d go=%d", loc, len(pMap), len(b.HeaderMap))
	}
	for k, pVals := range pMap {
		gVals, ok := b.HeaderMap[k]
		if !ok {
			return fmt.Sprintf("%s header %q missing in go", loc, k)
		}
		if len(pVals) != len(gVals) {
			return fmt.Sprintf("%s header %q count panto=%d go=%d", loc, k, len(pVals), len(gVals))
		}
		for i := range pVals {
			if pVals[i] != collapseLinearWS(gVals[i]) {
				return fmt.Sprintf("%s header %q[%d] value mismatch: panto=%q go=%q", loc, k, i, trunc(pVals[i], 60), trunc(collapseLinearWS(gVals[i]), 60))
			}
		}
	}
	return ""
}

func runEditLocalityCheck(doc *panto.Doc, origSnap panto.PartNode, valCode uint32, recursive bool, st *stats) string {
	childCount := doc.RootChildCount()
	targetChild := -1
	if origSnap.Kind == "multipart" && childCount >= 1 {
		targetChild = 0
	}

	// Capture untouched sibling bytes before editing child 0.
	var beforeSiblings [][]byte
	if targetChild == 0 && childCount >= 2 {
		beforeSiblings = make([][]byte, childCount-1)
		for i := 1; i < childCount; i++ {
			b, code, msg := doc.WriteRootChild(i)
			if code != panto.StatusOK {
				return fmt.Sprintf("edit-check: WriteRootChild(%d) before edit failed: %s (%s)", i, panto.StatusString(code), msg)
			}
			beforeSiblings[i-1] = b
		}
	}

	if code, msg := doc.AddHeader(targetChild, "X-Panto-Edit", "1"); code != panto.StatusOK {
		return fmt.Sprintf("edit-check: AddHeader failed: %s (%s)", panto.StatusString(code), msg)
	}

	targetOrig := origSnap
	if targetChild == 0 && len(origSnap.Children) > 0 {
		targetOrig = origSnap.Children[0]
	}
	var expectedBodySHA string
	if targetOrig.Kind == "leaf" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(targetOrig.ContentType)), "message/rfc822") {
		// Alternate between UTF-8 text (selectAuto -> quoted-printable) and binary with NUL (selectAuto -> base64).
		var payload []byte
		if st.files%2 == 0 {
			payload = []byte("edited caf\xc3\xa9 body\r\n")
		} else {
			payload = []byte("edited caf\xc3\xa9 \x00 binary body")
		}
		if code, msg := doc.SetBodyDecodedAuto(targetChild, payload); code != panto.StatusOK {
			return fmt.Sprintf("edit-check: SetBodyDecodedAuto failed: %s (%s)", panto.StatusString(code), msg)
		}
		sum := sha256.Sum256(payload)
		expectedBodySHA = hex.EncodeToString(sum[:])
	}

	edited, eCode, eMsg := doc.Write(false)
	if eCode != panto.StatusOK {
		if valCode == panto.StatusOK {
			return fmt.Sprintf("edit-check: validate=OK but write after edit failed: %s (%s)", panto.StatusString(eCode), eMsg)
		}
		return ""
	}

	// Verify untouched siblings in the mutated doc still serialize identically.
	for i := 1; i < len(beforeSiblings)+1; i++ {
		after, code, msg := doc.WriteRootChild(i)
		if code != panto.StatusOK {
			return fmt.Sprintf("edit-check: WriteRootChild(%d) after edit failed: %s (%s)", i, panto.StatusString(code), msg)
		}
		if !bytes.Equal(beforeSiblings[i-1], after) {
			return fmt.Sprintf("edit-check: sibling[%d] bytes changed after editing child 0 (before=%d after=%d)", i, len(beforeSiblings[i-1]), len(after))
		}
	}

	// Re-parse the edited output and verify the header is present and siblings still match.
	doc2, code2, msg2 := panto.Parse(edited, false, recursive)
	if code2 != panto.StatusOK {
		return fmt.Sprintf("edit-check: re-parse after edit failed: %s (%s)", panto.StatusString(code2), msg2)
	}
	defer func() {
		a2, f2 := doc2.Destroy()
		if a2 != f2 {
			st.leaks++
		}
	}()

	snap2 := doc2.Snapshot()
	if snap2.Kind != origSnap.Kind {
		return fmt.Sprintf("edit-check: re-parsed kind %s != %s", snap2.Kind, origSnap.Kind)
	}
	if len(snap2.Children) != len(origSnap.Children) {
		return fmt.Sprintf("edit-check: re-parsed child count %d != %d", len(snap2.Children), len(origSnap.Children))
	}
	editedNode := snap2
	if targetChild == 0 && len(snap2.Children) > 0 {
		editedNode = snap2.Children[0]
	}
	foundEditHdr := false
	for _, h := range editedNode.Headers {
		if strings.EqualFold(h.Name, "X-Panto-Edit") && h.Value == "1" {
			foundEditHdr = true
			break
		}
	}
	if !foundEditHdr {
		return "edit-check: added X-Panto-Edit header missing after re-parse"
	}
	if expectedBodySHA != "" {
		if editedNode.DecodeStatus != panto.StatusOK {
			return fmt.Sprintf("edit-check: decode of edited leaf failed: %s", panto.StatusString(editedNode.DecodeStatus))
		}
		if editedNode.DecodedSHA256 != expectedBodySHA {
			return fmt.Sprintf("edit-check: edited leaf decoded sha256 %s != expected %s", editedNode.DecodedSHA256[:12], expectedBodySHA[:12])
		}
	}
	for i := 1; i < len(beforeSiblings)+1; i++ {
		reparsed, code, msg := doc2.WriteRootChild(i)
		if code != panto.StatusOK {
			return fmt.Sprintf("edit-check: re-parsed WriteRootChild(%d) failed: %s (%s)", i, panto.StatusString(code), msg)
		}
		if !bytes.Equal(beforeSiblings[i-1], reparsed) {
			return fmt.Sprintf("edit-check: re-parsed sibling[%d] bytes differ from original (orig=%d reparsed=%d)", i, len(beforeSiblings[i-1]), len(reparsed))
		}
	}
	return ""
}

func trunc(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
