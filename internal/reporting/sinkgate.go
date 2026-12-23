package reporting

import (
	"path/filepath"
	"regexp"

	"github.com/rs/zerolog"

	"github.com/Neda-Zarei/deep-guard/internal/chunker"
	"github.com/Neda-Zarei/deep-guard/internal/report"
)

// sinkPatterns are the frozen grep baseline (scripts/realvuln_grep.py), one per
// type. They name Python calls, so the gate only applies to .py files.
var sinkPatterns = map[string]*regexp.Regexp{
	"sql_injection":            regexp.MustCompile(`\.execute(many|script)?\(|\.raw\(|\btext\(|\.query\(`),
	"xss":                      regexp.MustCompile(`render_template_string|Markup\(|mark_safe|\|\s*safe|make_response\(|return\s+f?['"].*<|\.write\(|HTMLResponse`),
	"command_injection":        regexp.MustCompile(`os\.system|os\.popen|subprocess\.|shell\s*=\s*True|\beval\(|\bexec\(`),
	"path_traversal":           regexp.MustCompile(`\bopen\(|send_file|send_from_directory|os\.path\.join|\.save\(`),
	"ssrf":                     regexp.MustCompile(`requests\.(get|post|put|request|head)\(|urlopen\(|httpx\.|urllib\.request`),
	"insecure_deserialization": regexp.MustCompile(`pickle\.loads?|yaml\.load\(|marshal\.loads|jsonpickle|shelve\.open|dill\.`),
	"xxe_injection":            regexp.MustCompile(`etree|minidom|lxml|XMLParser|parseString|xml\.sax|xml\.dom`),
	"auth_issue":               regexp.MustCompile(`@\w*\.?route\(|@app\.(get|post|put|delete)\(|jwt\.decode|session\[`),
	"crypto_issue":             regexp.MustCompile(`md5|sha1|\bDES\b|\brandom\.|SECRET_KEY|ECB|password\s*=\s*['"]`),
}

// SinkInChunk reports whether vulnType's prompt should run on the chunk: false only
// for a Python chunk where that type's sink pattern matches nowhere.
func SinkInChunk(vulnType string, c chunker.CodeChunk) bool {
	rx, ok := sinkPatterns[vulnType]
	return !ok || filepath.Ext(c.FilePath) != ".py" || rx.MatchString(c.Source)
}

// SinkWindow is how many lines from the finding the sink may be, chosen on the
// dev repos only.
const SinkWindow = 3

// GateOnSinks keeps a Python finding only if its type's sink pattern matches
// within SinkWindow lines of it. Other files, unreadable files and types without
// a pattern pass through.
func GateOnSinks(findings []report.Finding, logger zerolog.Logger) ([]report.Finding, report.SinkGateStats) {
	stats := report.SinkGateStats{Enabled: true, Window: SinkWindow, TotalFindings: len(findings)}
	cache := &fileCache{lines: map[string][]string{}, bad: map[string]bool{}}
	out := make([]report.Finding, 0, len(findings))
	for _, f := range findings {
		rx, ok := sinkPatterns[f.Type]
		if !ok || filepath.Ext(f.File) != ".py" {
			out = append(out, f)
			continue
		}
		lines, ok := cache.get(f.File)
		if !ok {
			stats.FileUnreadable++
			out = append(out, f)
			continue
		}
		stats.Checked++
		if sinkNear(lines, f.Line, rx) {
			out = append(out, f)
			continue
		}
		stats.Removed++
		logger.Debug().Str("file", f.File).Int("line", f.Line).Str("type", f.Type).Msg("dropping finding: no sink nearby")
	}
	stats.KeptFindings = len(out)
	return out, stats
}

func sinkNear(lines []string, line int, rx *regexp.Regexp) bool {
	for i := max(line-SinkWindow, 1); i <= min(line+SinkWindow, len(lines)); i++ {
		if rx.MatchString(lines[i-1]) {
			return true
		}
	}
	return false
}
