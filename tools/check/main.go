// Command check formats Go sources and validates deterministic engine rules,
// repository-local Markdown links and whitespace in Git changes.
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var linkRE = regexp.MustCompile(`\[[^\]\n]*\]\(([^)\n]+)\)`)

// System clock and timer functions in the standard "time" package that break
// virtual-clock determinism if called directly inside engine packages.
var forbiddenTimeSelectors = map[string]bool{
	"Now":       true,
	"Since":     true,
	"Until":     true,
	"Sleep":     true,
	"After":     true,
	"AfterFunc": true,
	"NewTimer":  true,
	"NewTicker": true,
	"Tick":      true,
}

func main() {
	docsOnly := flag.Bool("docs-only", false, "check Markdown links and Git whitespace without processing Go sources")
	flag.Parse()
	if err := checkTree(".", *docsOnly); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := checkDiff("."); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func checkTree(root string, docsOnly bool) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" || path == filepath.Join(root, "_local") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".md") {
			return checkLinks(path)
		}
		if docsOnly || !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		formatted, err := format.Source(src)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if string(formatted) != string(src) {
			if err := os.WriteFile(path, formatted, 0); err != nil {
				return err
			}
			fmt.Println(path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		return checkImports(filepath.ToSlash(rel), src)
	})
}

func checkImports(path string, src []byte) error {
	parts := strings.Split(path, "/")
	engine := false
	if len(parts) >= 3 && parts[0] == "internal" {
		switch parts[1] {
		case "node", "buffer", "session", "wire", "roster", "keys", "acl", "ipcheck", "routing":
			engine = true
		}
	}
	isTest := strings.HasSuffix(path, "_test.go")
	mode := parser.ImportsOnly
	if engine && !isTest {
		mode = 0
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, mode)
	if err != nil {
		return err
	}
	timeAliases := map[string]bool{}
	for _, imp := range f.Imports {
		name, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return err
		}
		if engine && (name == "crypto/rand" || name == "math/rand" || strings.HasPrefix(name, "math/rand/")) {
			return fmt.Errorf("%s: forbidden engine import %q; inject randomness from Env.Rand", path, name)
		}
		if engine && !isTest {
			if forbiddenEngineIOImport(name) {
				return fmt.Errorf("%s: forbidden engine I/O import %q", path, name)
			}
			if name == "time" {
				if imp.Name == nil {
					timeAliases["time"] = true
				} else if imp.Name.Name == "." {
					return fmt.Errorf("%s: forbidden dot-import of \"time\" in deterministic engine", path)
				} else if imp.Name.Name != "_" {
					timeAliases[imp.Name.Name] = true
				}
			}
		}
		if name == "tam/internal/testnet" && !isTest && parts[0] != "tools" {
			return fmt.Errorf("%s: predictable testnet identities must not reach production code", path)
		}
	}
	if !engine || isTest {
		return nil
	}
	var astErr error
	ast.Inspect(f, func(n ast.Node) bool {
		if astErr != nil || n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.GoStmt:
			pos := fset.Position(node.Pos())
			astErr = fmt.Errorf("%s:%d: forbidden goroutine in deterministic engine", path, pos.Line)
			return false
		case *ast.SelectorExpr:
			if ident, ok := node.X.(*ast.Ident); ok && timeAliases[ident.Name] && forbiddenTimeSelectors[node.Sel.Name] {
				pos := fset.Position(node.Pos())
				astErr = fmt.Errorf("%s:%d: forbidden system clock reference %s.%s in deterministic engine", path, pos.Line, ident.Name, node.Sel.Name)
				return false
			}
		}
		return true
	})
	return astErr
}

func forbiddenEngineIOImport(name string) bool {
	switch {
	case name == "os" || strings.HasPrefix(name, "os/"):
		return true
	case name == "syscall" || name == "golang.org/x/sys/unix":
		return true
	case name == "net":
		return true
	case strings.HasPrefix(name, "net/"):
		// Pure value/URI parsers are deterministic; other net/* packages perform I/O.
		return name != "net/netip" && name != "net/url"
	default:
		return false
	}
}

func checkLinks(path string) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, line := range nonFencedLines(string(src)) {
		for _, match := range linkRE.FindAllStringSubmatch(stripInlineCode(line), -1) {
			target := strings.Trim(match[1], "<>")
			u, err := url.Parse(target)
			if err != nil {
				return fmt.Errorf("%s: invalid link %q: %w", path, target, err)
			}
			if u.IsAbs() || u.Host != "" {
				continue
			}
			dest := path
			if u.Path != "" {
				dest = filepath.Join(filepath.Dir(path), filepath.FromSlash(u.Path))
			}
			if _, err := os.Stat(dest); err != nil {
				return fmt.Errorf("%s: broken link %q: %w", path, target, err)
			}
			if u.Fragment == "" || !strings.HasSuffix(dest, ".md") {
				continue
			}
			body, err := os.ReadFile(dest)
			if err != nil {
				return err
			}
			if !headingIDs(string(body))[u.Fragment] {
				return fmt.Errorf("%s: missing heading in %q", path, target)
			}
		}
	}
	return nil
}

// stripInlineCode replaces Markdown inline code spans with a space so code
// examples like `[x](y)` are ignored while links with code labels like
// [`name`](target.md) still keep their link syntax intact.
func stripInlineCode(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		if line[i] != '`' {
			b.WriteByte(line[i])
			i++
			continue
		}
		n := 0
		for i+n < len(line) && line[i+n] == '`' {
			n++
		}
		closePos := -1
		for j := i + n; j < len(line); {
			if line[j] != '`' {
				j++
				continue
			}
			m := 0
			for j+m < len(line) && line[j+m] == '`' {
				m++
			}
			if m == n {
				closePos = j + m
				break
			}
			j += m
		}
		if closePos >= 0 {
			b.WriteByte(' ')
			i = closePos
		} else {
			b.WriteString(line[i : i+n])
			i += n
		}
	}
	return b.String()
}

// nonFencedLines returns Markdown lines outside ``` and ~~~ fenced code blocks.
func nonFencedLines(body string) []string {
	lines := strings.Split(body, "\n")
	out := make([]string, 0, len(lines))
	var fenceChar byte
	var fenceLen int
	for _, raw := range lines {
		trimmed := strings.TrimSuffix(raw, "\r")
		indent := 0
		for indent < len(trimmed) && indent < 3 && trimmed[indent] == ' ' {
			indent++
		}
		rest := trimmed[indent:]
		if fenceLen == 0 {
			if ch, n := openingFence(rest); n >= 3 {
				fenceChar, fenceLen = ch, n
				continue
			}
			out = append(out, trimmed)
			continue
		}
		if isClosingFence(rest, fenceChar, fenceLen) {
			fenceChar, fenceLen = 0, 0
		}
	}
	return out
}

func openingFence(line string) (byte, int) {
	if len(line) < 3 || (line[0] != '`' && line[0] != '~') {
		return 0, 0
	}
	ch := line[0]
	n := 0
	for n < len(line) && line[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0
	}
	// Backtick code fences cannot have backticks in the info string.
	if ch == '`' && strings.IndexByte(line[n:], '`') >= 0 {
		return 0, 0
	}
	return ch, n
}

func isClosingFence(line string, ch byte, minLen int) bool {
	n := 0
	for n < len(line) && line[n] == ch {
		n++
	}
	return n >= minLen && strings.Trim(line[n:], " \t") == ""
}

// headingIDs covers the ATX headings used by the repository (GFM fragments).
func headingIDs(body string) map[string]bool {
	ids := make(map[string]bool)
	counts := make(map[string]int)
	for _, line := range nonFencedLines(body) {
		if !strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimLeft(line, "#"))
		var b strings.Builder
		for _, r := range strings.ToLower(line) {
			if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '-' || r == '_' {
				b.WriteRune(r)
			} else if r == ' ' {
				b.WriteByte('-')
			}
		}
		base := b.String()
		id := base
		for ids[id] {
			counts[base]++
			id = fmt.Sprintf("%s-%d", base, counts[base])
		}
		ids[id] = true
	}
	return ids
}
