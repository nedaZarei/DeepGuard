package llm

import (
	"bytes"
	"embed"
	"fmt"
	"github.com/Neda-Zarei/deep-guard/internal/config"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/Neda-Zarei/deep-guard/internal/chunker"
	"github.com/Neda-Zarei/deep-guard/internal/kb"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

// TemplateParams holds all parameters needed for prompt template rendering
type TemplateParams struct {
	// Frameworks detected in the file
	Frameworks []string
	// KBEntries from BM25 retrieval (k=3)
	KBEntries []FormattedKBEntry
	// FilePath of the code chunk
	FilePath string
	// LineStart of the code chunk (1-indexed)
	LineStart int
	// LineEnd of the code chunk (1-indexed)
	LineEnd int
	// FunctionName of the code chunk
	FunctionName string
	// Source code of the chunk (unnumbered, kept for backwards compat)
	Source string
	// NumberedSource is the source code with each line prefixed by its
	// absolute file line number, e.g. " 42: const q = ...".
	// The LLM must report this number verbatim — no offset arithmetic needed.
	NumberedSource string
	// VulnType is the vulnerability type for this template
	VulnType string
	// FrameworkHints are framework-specific hints for this vulnerability type
	FrameworkHints []string
}

// FormattedKBEntry represents a formatted KB entry for template rendering
type FormattedKBEntry struct {
	Title       string
	Description string
}

// PromptRenderer handles template loading and rendering
type PromptRenderer struct {
	templates map[VulnerabilityType]*template.Template
	// Root makes prompt file paths relative to it, so directory names above the
	// project (e.g. a benchmark checkout called "vulnerable-app") never reach the model.
	Root string
}

// NewPromptRenderer creates a new prompt renderer with all templates loaded
func NewPromptRenderer() (*PromptRenderer, error) {
	renderer := &PromptRenderer{
		templates: make(map[VulnerabilityType]*template.Template),
	}

	// Define template functions
	funcMap := template.FuncMap{
		"add": func(a, b int) int {
			return a + b
		},
	}

	// Load all templates
	vulnTypes := []VulnerabilityType{
		VulnTypeSQLInjection,
		VulnTypeXSS,
		VulnTypePathTraversal,
		VulnTypeInsecureDeserialization,
		VulnTypeAuthIssue,
		VulnTypeCryptoIssue,
		VulnTypeCommandInjection,
		VulnTypeSSRF,
		VulnTypeXXEInjection,
		VulnTypeBufferOverflow,
		VulnTypeFormatString,
		VulnTypeUseAfterFree,
		VulnTypeIntegerOverflow,
		VulnTypeGeneral,
	}

	for _, vulnType := range vulnTypes {
		templateName := getTemplateName(vulnType)
		templatePath := fmt.Sprintf("templates/%s.tmpl", templateName)

		tmpl, err := template.New(templateName+".tmpl").Funcs(funcMap).ParseFS(templateFS, templatePath)
		if err != nil {
			return nil, fmt.Errorf("failed to parse template %s: %w", templatePath, err)
		}

		renderer.templates[vulnType] = tmpl
	}

	return renderer, nil
}

// RenderPrompt renders a prompt for a specific vulnerability type with the given parameters
func (r *PromptRenderer) RenderPrompt(
	vulnType VulnerabilityType,
	chunk chunker.CodeChunk,
	kbEntries []kb.KBEntry,
) (string, error) {
	// Check if template exists
	tmpl, ok := r.templates[vulnType]
	if !ok {
		return "", fmt.Errorf("no template found for vulnerability type: %s", vulnType)
	}

	// Format KB entries (limit to 200 chars per entry)
	formattedKB := make([]FormattedKBEntry, 0, len(kbEntries))
	for _, entry := range kbEntries {
		formatted := FormattedKBEntry{
			Title:       entry.Title,
			Description: truncateString(entry.Description, 200),
		}
		formattedKB = append(formattedKB, formatted)
	}

	// Get framework-specific hints
	frameworkHints := GetAllFrameworkHints(chunk.Frameworks, vulnType)
	if vulnType == VulnTypeGeneral {
		for _, t := range GeneralTypes {
			frameworkHints = append(frameworkHints, GetAllFrameworkHints(chunk.Frameworks, t)...)
		}
	}
	frameworks := chunk.Frameworks
	if config.Ablated("frameworks") {
		frameworkHints, frameworks = nil, nil
	}

	// Build template parameters
	params := TemplateParams{
		Frameworks:     frameworks,
		KBEntries:      formattedKB,
		FilePath:       r.displayPath(chunk.FilePath),
		LineStart:      chunk.StartLine,
		LineEnd:        chunk.EndLine,
		FunctionName:   chunk.FunctionName,
		Source:         chunk.Source,
		NumberedSource: buildNumberedSource(chunk.Source, chunk.StartLine),
		VulnType:       string(vulnType),
		FrameworkHints: frameworkHints,
	}

	// Render template
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, params); err != nil {
		return "", fmt.Errorf("failed to render template for %s: %w", vulnType, err)
	}

	return buf.String(), nil
}

// GeneralTypes are the web types the general prompt covers, in its order.
var GeneralTypes = []VulnerabilityType{
	VulnTypeSQLInjection, VulnTypeXSS, VulnTypeCommandInjection, VulnTypePathTraversal, VulnTypeSSRF,
	VulnTypeXXEInjection, VulnTypeInsecureDeserialization, VulnTypeAuthIssue, VulnTypeCryptoIssue,
}

// getTemplateName maps vulnerability type to template filename
func getTemplateName(vulnType VulnerabilityType) string {
	switch vulnType {
	case VulnTypeSQLInjection:
		return "sqli"
	case VulnTypeXSS:
		return "xss"
	case VulnTypePathTraversal:
		return "path_traversal"
	case VulnTypeInsecureDeserialization:
		return "insecure_deser"
	case VulnTypeAuthIssue:
		return "auth"
	case VulnTypeCryptoIssue:
		return "crypto"
	case VulnTypeCommandInjection:
		return "cmdi"
	case VulnTypeSSRF:
		return "ssrf"
	case VulnTypeXXEInjection:
		return "xxe"
	case VulnTypeBufferOverflow:
		return "buffer_overflow"
	case VulnTypeFormatString:
		return "format_string"
	case VulnTypeUseAfterFree:
		return "use_after_free"
	case VulnTypeIntegerOverflow:
		return "integer_overflow"
	case VulnTypeGeneral:
		return "general"
	default:
		return "unknown"
	}
}

// buildNumberedSource prefixes each source line with its absolute file line
// number so the LLM can report exact line numbers without guessing offsets.
// Example output:
//
//	50: app.get('/user', (req, res) => {
//	51:   const id = req.query.id;
//	52:   db.query("SELECT * FROM t WHERE id=" + id);
func buildNumberedSource(source string, startLine int) string {
	lines := strings.Split(source, "\n")
	endLine := startLine + len(lines) - 1
	width := len(fmt.Sprintf("%d", endLine))
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = fmt.Sprintf("%*d: %s", width, startLine+i, line)
	}
	return strings.Join(out, "\n")
}

// truncateString truncates a string to maxLen characters
func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// FormatFrameworks formats framework list for template display
func FormatFrameworks(frameworks []string) string {
	if len(frameworks) == 0 {
		return "No frameworks detected"
	}
	return strings.Join(frameworks, ", ")
}

func (r *PromptRenderer) displayPath(path string) string {
	if r.Root == "" {
		return path
	}
	rel, err := filepath.Rel(r.Root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return filepath.ToSlash(rel)
}
