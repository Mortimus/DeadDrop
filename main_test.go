package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveTemplatePathAutoDetectsIndexTemplate(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "index.gohtml")
	if err := os.WriteFile(templatePath, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	resolved, err := resolveTemplatePath(dir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != templatePath {
		t.Fatalf("expected %s, got %s", templatePath, resolved)
	}
}

func TestCollectDirSkipsTemplateSource(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "index.gohtml")
	if err := os.WriteFile(templatePath, []byte("tmpl"), 0o644); err != nil {
		t.Fatal(err)
	}
	assetPath := filepath.Join(dir, "app.js")
	if err := os.WriteFile(assetPath, []byte("console.log('ok')"), 0o644); err != nil {
		t.Fatal(err)
	}

	files, err := collectDir(dir, templatePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "/app.js" {
		t.Fatalf("unexpected files: %#v", files)
	}
}

func TestAddRenderedIndexCreatesIndexHTML(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "index.gohtml")
	if err := os.WriteFile(templatePath, []byte(`<!doctype html><title>{{.AssetCount}}</title>{{range .Files}}{{.Path}} {{end}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	files := []fileEntry{{Path: "/app.js", Data: []byte("alert(1);")}}
	updated, err := addRenderedIndex(files, templatePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(updated) != 1 {
		t.Fatalf("expected 1 file, got %d", len(updated))
	}

	var index string
	for _, file := range updated {
		if file.Path == "/index.html" {
			index = string(file.Data)
		}
	}
	if index == "" {
		t.Fatal("expected rendered index.html")
	}
	if !strings.Contains(index, "/app.js") {
		t.Fatalf("rendered index missing asset path: %s", index)
	}
	if !strings.Contains(index, "1") {
		t.Fatalf("rendered index missing asset count: %s", index)
	}
}

func TestLoadTemplatePayloadReadsFile(t *testing.T) {
	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(payloadPath, []byte(`{"ok":true}`), 0o644); err != nil {
		t.Fatal(err)
	}

	payload, err := loadTemplatePayload(payloadPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if payload == nil {
		t.Fatal("expected payload")
	}
	if payload.Name != "payload.json" {
		t.Fatalf("unexpected payload name: %s", payload.Name)
	}
	if payload.Base64 == "" {
		t.Fatal("expected base64 payload data")
	}
	if payload.HumanSize == "" {
		t.Fatal("expected human-readable payload size")
	}
	if payload.SHA256Hex == "" {
		t.Fatal("expected payload checksum")
	}
	if payload.Encrypted {
		t.Fatal("expected plaintext payload")
	}
	if payload.Content == "" {
		t.Fatal("expected plaintext payload content")
	}
}

func TestLoadTemplatePayloadEncryptsWithPassphrase(t *testing.T) {
	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payload.txt")
	payloadData := []byte("secret payload")
	if err := os.WriteFile(payloadPath, payloadData, 0o644); err != nil {
		t.Fatal(err)
	}

	payload, err := loadTemplatePayload(payloadPath, "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if payload == nil {
		t.Fatal("expected payload")
	}
	if !payload.Encrypted {
		t.Fatal("expected encrypted payload")
	}
	if payload.SaltBase64 == "" || payload.NonceBase64 == "" {
		t.Fatal("expected encryption metadata")
	}
	if !payload.NameEncrypted {
		t.Fatal("expected encrypted filename metadata")
	}
	if payload.Name != "" {
		t.Fatal("expected plaintext filename to be omitted when encrypted")
	}
	if payload.NameBase64 == "" || payload.NameNonceBase64 == "" {
		t.Fatal("expected encrypted filename data")
	}
	if payload.HumanSize == "" {
		t.Fatal("expected human-readable payload size")
	}
	if payload.SHA256Hex == "" {
		t.Fatal("expected payload checksum")
	}
	if payload.Content != "" {
		t.Fatal("expected plaintext content to be omitted")
	}
	decrypted, err := decryptPayload(payload, "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if string(decrypted) != string(payloadData) {
		t.Fatalf("unexpected decrypted payload: %s", string(decrypted))
	}
	decryptedName, err := decryptPayloadName(payload, "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if decryptedName != "payload.txt" {
		t.Fatalf("unexpected decrypted payload name: %s", decryptedName)
	}
}

func TestHumanSizeFormatsBinaryUnits(t *testing.T) {
	if got := humanSize(999); got != "999 B" {
		t.Fatalf("unexpected bytes format: %s", got)
	}
	if got := humanSize(1536); got != "1.5 KiB" {
		t.Fatalf("unexpected kib format: %s", got)
	}
	if got := humanSize(5 * 1024 * 1024); got != "5.0 MiB" {
		t.Fatalf("unexpected mib format: %s", got)
	}
}

func TestGeneratePassphraseProduces128RandomCharacters(t *testing.T) {
	passphrase, err := generatePassphrase(128)
	if err != nil {
		t.Fatal(err)
	}
	if len(passphrase) != 128 {
		t.Fatalf("expected 128 characters, got %d", len(passphrase))
	}
	for _, ch := range passphrase {
		if !strings.ContainsRune(passphraseAlphabet, ch) {
			t.Fatalf("unexpected character %q in passphrase", ch)
		}
	}
}

func TestAddRenderedIndexEmbedsPayload(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "index.gohtml")
	if err := os.WriteFile(templatePath, []byte(`{{if .Payload}}{{.Payload.Name}}|{{.Payload.MIMEType}}|{{.Payload.Base64}}{{end}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	payload := &templatePayload{
		Name:     "payload.txt",
		MIMEType: "text/plain",
		Base64:   "aGVsbG8=",
	}
	updated, err := addRenderedIndex([]fileEntry{{Path: "/app.js", Data: []byte("alert(1);")}}, templatePath, payload)
	if err != nil {
		t.Fatal(err)
	}

	var index string
	for _, file := range updated {
		if file.Path == "/index.html" {
			index = string(file.Data)
		}
	}
	if !strings.Contains(index, "payload.txt|text/plain|aGVsbG8=") {
		t.Fatalf("rendered index missing payload: %s", index)
	}
}

func TestAddRenderedIndexRemovesRootIndexGoHTML(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "index.gohtml")
	if err := os.WriteFile(templatePath, []byte(`<!doctype html><h1>rendered</h1>`), 0o644); err != nil {
		t.Fatal(err)
	}

	files := []fileEntry{
		{Path: "/index.gohtml", Data: []byte("template source")},
		{Path: "/app.js", Data: []byte("console.log('ok')")},
	}

	updated, err := addRenderedIndex(files, templatePath, nil)
	if err != nil {
		t.Fatal(err)
	}

	var hasIndexHTML bool
	for _, file := range updated {
		if file.Path == "/index.gohtml" {
			t.Fatal("expected /index.gohtml to be removed")
		}
		if file.Path == "/index.html" {
			hasIndexHTML = true
		}
	}
	if !hasIndexHTML {
		t.Fatal("expected rendered /index.html")
	}
	if len(updated) != 1 {
		t.Fatalf("expected index-only output, got %d files", len(updated))
	}
}

func TestFindOversizedFileDetectsLimitViolation(t *testing.T) {
	files := []fileEntry{{Path: "/index.html", Data: make([]byte, maxFileBytes+1)}}
	path, size, oversized := findOversizedFile(files, maxFileBytes)
	if !oversized {
		t.Fatal("expected oversized file detection")
	}
	if path != "/index.html" {
		t.Fatalf("unexpected path: %s", path)
	}
	if size != maxFileBytes+1 {
		t.Fatalf("unexpected size: %d", size)
	}
}

func TestWriteDryRunIndexWritesGeneratedHTML(t *testing.T) {
	dir := t.TempDir()
	outputPath := filepath.Join(dir, "out", "index.html")
	outputPath, err := writeDryRunIndex(outputPath, []fileEntry{{Path: "/index.html", Data: []byte("<html>ok</html>")}})
	if err != nil {
		t.Fatal(err)
	}
	if outputPath != filepath.Join(dir, "out", "index.html") {
		t.Fatalf("unexpected output path: %s", outputPath)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "<html>ok</html>" {
		t.Fatalf("unexpected written HTML: %s", string(data))
	}
}

func TestDropDryRunRequiresTemplate(t *testing.T) {
	dir := t.TempDir()
	assetPath := filepath.Join(dir, "app.js")
	if err := os.WriteFile(assetPath, []byte("console.log('ok')"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := drop(dir, dropOptions{DryRunPath: filepath.Join(dir, "index.html")}, func(string) {})
	if err == nil {
		t.Fatal("expected dry-run to require a template")
	}
	if !strings.Contains(err.Error(), "requires both --template and --payload") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDropDryRunWithTemplateAndPayloadAndNoTarget(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "index.gohtml")
	payloadPath := filepath.Join(dir, "payload.txt")
	outputPath := filepath.Join(dir, "generated", "index.html")
	if err := os.WriteFile(templatePath, []byte(`<!doctype html><h1>{{.AssetCount}}</h1>`), 0o644); err != nil {
		t.Fatal(err)
	}
 	if err := os.WriteFile(payloadPath, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := drop("", dropOptions{TemplatePath: templatePath, PayloadPath: payloadPath, DryRunPath: outputPath}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if !result.DryRun {
		t.Fatal("expected dry-run result")
	}
	if result.OutputPath != outputPath {
		t.Fatalf("unexpected output path: %s", result.OutputPath)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "<h1>0</h1>") {
		t.Fatalf("unexpected rendered HTML: %s", string(data))
	}
}

func TestDropDryRunGeneratesPayloadPassphraseWhenMissing(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "index.gohtml")
	payloadPath := filepath.Join(dir, "payload.txt")
	outputPath := filepath.Join(dir, "generated", "index.html")
	if err := os.WriteFile(templatePath, []byte(`{{if .Payload}}{{.Payload.Encrypted}}|{{.Payload.Algorithm}}{{end}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payloadPath, []byte("secret payload"), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := drop("", dropOptions{TemplatePath: templatePath, PayloadPath: payloadPath, DryRunPath: outputPath}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if result.GeneratedPayloadPassphrase == "" {
		t.Fatal("expected generated payload passphrase")
	}
	if len(result.GeneratedPayloadPassphrase) != 128 {
		t.Fatalf("expected 128-character passphrase, got %d", len(result.GeneratedPayloadPassphrase))
	}
	for _, ch := range result.GeneratedPayloadPassphrase {
		if !strings.ContainsRune(passphraseAlphabet, ch) {
			t.Fatalf("unexpected character %q in generated passphrase", ch)
		}
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "true|AES-256-GCM") {
		t.Fatalf("expected encrypted payload metadata, got %s", string(data))
	}
}
