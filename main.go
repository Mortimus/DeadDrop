package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/tdewolff/minify/v2"
	mincss "github.com/tdewolff/minify/v2/css"
	minhtml "github.com/tdewolff/minify/v2/html"
	minjs "github.com/tdewolff/minify/v2/js"
)

const (
	apiBase           = "https://api.cloudflare.com/client/v4"
	maxTotalBytes     = 100 * 1024 * 1024
	maxFileBytes      = 5 * 1024 * 1024
	uploadConcurrency = 4
	pbkdf2Iterations  = 200000
	defaultUserAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:141.0) Gecko/20100101 Firefox/141.0"
	fallbackVersion   = "dev"
	helpText          = `deaddrop - build an encrypted deaddrop HTML page or deploy a static drop

Author:
	Mortimus

Usage:
	deaddrop --template path/to/index.gohtml --payload path/to/file [--payload-passphrase value] [--dry-run path/to/index.html] [--json]
	deaddrop --raw path/to/file-or-folder-or-zip [--json]

Options:
	--raw          upload a raw file/folder/zip target; cannot be combined with template flags
	--dry-run      render index.html locally to the supplied output path and skip the Cloudflare upload (template mode only)
	--json         machine-readable output (progress logs suppressed)
	--template     render index.html from a Go template file before upload (required in template mode)
	--payload      embed a file into the rendered index.html template data (required in template mode)
	--payload-passphrase  encrypt the embedded payload with AES-256-GCM using this passphrase; otherwise a random 128-character passphrase is generated
	-v, --version  print git commit version
	-h, --help     show this help

Notes:
	- no positional arguments are accepted
	- template mode requires both --template and --payload
	- --raw cannot be combined with --template, --payload, --payload-passphrase, or --dry-run
	- deployments are public and expire after 60 minutes unless claimed
	- dotfiles and node_modules are skipped when uploading a folder
	- limits: 100MB total, 5MB per file, static assets only, index.html expected at root`
)

var mimeTypes = map[string]string{
	"html":  "text/html",
	"htm":   "text/html",
	"css":   "text/css",
	"js":    "application/javascript",
	"mjs":   "application/javascript",
	"json":  "application/json",
	"xml":   "application/xml",
	"svg":   "image/svg+xml",
	"png":   "image/png",
	"jpg":   "image/jpeg",
	"jpeg":  "image/jpeg",
	"gif":   "image/gif",
	"webp":  "image/webp",
	"avif":  "image/avif",
	"ico":   "image/x-icon",
	"woff":  "font/woff",
	"woff2": "font/woff2",
	"ttf":   "font/ttf",
	"otf":   "font/otf",
	"eot":   "application/vnd.ms-fontobject",
	"txt":   "text/plain",
	"md":    "text/markdown",
	"pdf":   "application/pdf",
	"wasm":  "application/wasm",
	"mp4":   "video/mp4",
	"webm":  "video/webm",
	"mp3":   "audio/mpeg",
	"ogg":   "audio/ogg",
	"map":   "application/json",
}

const passphraseAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

type fileEntry struct {
	Path string
	Data []byte
}

type manifestEntry struct {
	Hash string `json:"hash"`
	Size int    `json:"size"`
}

type hashedFile struct {
	Base64 string
	Type   string
}

type deployResult struct {
	URL                        string `json:"url"`
	ClaimURL                   string `json:"claimUrl"`
	ExpiresAt                  string `json:"expiresAt"`
	Files                      int    `json:"files"`
	TotalBytes                 int64  `json:"totalBytes"`
	DryRun                     bool   `json:"dryRun,omitempty"`
	OutputPath                 string `json:"outputPath,omitempty"`
	GeneratedPayloadPassphrase string `json:"generatedPayloadPassphrase,omitempty"`
}

type dropOptions struct {
	TemplatePath      string
	PayloadPath       string
	PayloadPassphrase string
	DryRunPath        string
	RawMode           bool
}

type templateData struct {
	Title       string
	Description string
	GeneratedAt string
	BuildToken  string
	AssetCount  int
	TotalBytes  int64
	TotalSize   string
	Files       []templateFile
	Payload     *templatePayload
}

type templateFile struct {
	Path      string
	Size      int
	HumanSize string
}

type templatePayload struct {
	Name             string
	Size             int
	HumanSize        string
	SHA256Hex        string
	MIMEType         string
	Content          string
	Base64           string
	Encrypted        bool
	NameEncrypted    bool
	NameBase64       string
	NameNonceBase64  string
	Algorithm        string
	SaltBase64       string
	NonceBase64      string
	PBKDF2Iterations int
}

type challengeResponse struct {
	Result powChallenge `json:"result"`
}

type powChallenge struct {
	Seed           string `json:"seed"`
	K              int    `json:"k"`
	G              int    `json:"g"`
	ChallengeToken string `json:"challengeToken"`
}

type provisionResponse struct {
	Result provisionResult `json:"result"`
}

type provisionResult struct {
	Account provisionAccount `json:"account"`
	Claim   provisionClaim   `json:"claim"`
}

type provisionAccount struct {
	ID        string `json:"id"`
	APIToken  string `json:"apiToken"`
	ExpiresAt string `json:"expiresAt"`
}

type provisionClaim struct {
	Token string `json:"token"`
	URL   string `json:"url"`
}

type uploadSessionResponse struct {
	Result uploadSession `json:"result"`
}

type uploadSession struct {
	JWT     string     `json:"jwt"`
	Buckets [][]string `json:"buckets"`
}

type uploadBucketResponse struct {
	Result uploadBucketResult `json:"result"`
}

type uploadBucketResult struct {
	JWT string `json:"jwt"`
}

type workerSubdomainResponse struct {
	Result workerSubdomainResult `json:"result"`
}

type workerSubdomainResult struct {
	Subdomain string `json:"subdomain"`
}

func main() {
	fs := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dryRunPath := fs.String("dry-run", "", "")
	rawPath := fs.String("raw", "", "")
	jsonOutput := fs.Bool("json", false, "")
	templatePath := fs.String("template", "", "")
	payloadPath := fs.String("payload", "", "")
	payloadPassphrase := fs.String("payload-passphrase", "", "")
	helpLong := fs.Bool("help", false, "")
	helpShort := fs.Bool("h", false, "")
	versionLong := fs.Bool("version", false, "")
	versionShort := fs.Bool("v", false, "")

	if err := fs.Parse(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, helpText)
		os.Exit(1)
	}

	if *helpLong || *helpShort {
		fmt.Println(helpText)
		return
	}
	if *versionLong || *versionShort {
		fmt.Println(currentVersion())
		return
	}
	if fs.NFlag() == 0 && len(fs.Args()) == 0 {
		fmt.Println(helpText)
		return
	}

	args := fs.Args()
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "error: positional arguments are not supported; use --template/--payload or --raw")
		os.Exit(1)
	}
	target := ""
	rawMode := false
	if *rawPath != "" {
		target = *rawPath
		rawMode = true
		if *templatePath != "" || *payloadPath != "" || *payloadPassphrase != "" || *dryRunPath != "" {
			fmt.Fprintln(os.Stderr, "error: --raw cannot be combined with --template, --payload, --payload-passphrase, or --dry-run")
			os.Exit(1)
		}
	} else {
		if *templatePath == "" || *payloadPath == "" {
			fmt.Fprintln(os.Stderr, "error: template mode requires both --template and --payload")
			os.Exit(1)
		}
	}

	onLog := func(string) {}
	if !*jsonOutput {
		onLog = func(msg string) {
			fmt.Fprintf(os.Stderr, "- %s\n", msg)
		}
	}

	result, err := drop(target, dropOptions{TemplatePath: *templatePath, PayloadPath: *payloadPath, PayloadPassphrase: *payloadPassphrase, DryRunPath: *dryRunPath, RawMode: rawMode}, onLog)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if *jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if result.DryRun {
		fmt.Printf("generated %s (%d files, %.1f KiB)\n", result.OutputPath, result.Files, float64(result.TotalBytes)/1024)
		if result.GeneratedPayloadPassphrase != "" {
			fmt.Printf("payload passphrase: %s\n", result.GeneratedPayloadPassphrase)
		}
		return
	}

	fmt.Printf("\ndeployed (%d files, %.1f KiB)\n", result.Files, float64(result.TotalBytes)/1024)
	fmt.Printf("  site:    %s\n", result.URL)
	fmt.Printf("  claim:   %s\n", result.ClaimURL)
	fmt.Printf("  expires: %s (claim within 60 min to keep it)\n", result.ExpiresAt)
	if result.GeneratedPayloadPassphrase != "" {
		fmt.Printf("  payload passphrase: %s\n", result.GeneratedPayloadPassphrase)
	}
}

func drop(target string, options dropOptions, onLog func(string)) (*deployResult, error) {
	if options.RawMode && (options.TemplatePath != "" || options.PayloadPath != "" || options.PayloadPassphrase != "" || options.DryRunPath != "") {
		return nil, errors.New("--raw cannot be combined with --template, --payload, --payload-passphrase, or --dry-run")
	}
	if !options.RawMode && (options.TemplatePath == "" || options.PayloadPath == "") {
		return nil, errors.New("template mode requires both --template and --payload")
	}

	var (
		info  os.FileInfo
		isDir bool
		err   error
	)
	if target != "" {
		info, err = os.Stat(target)
		if err != nil {
			return nil, err
		}
		isDir = info.IsDir()
	}
	if options.DryRunPath != "" && options.TemplatePath == "" && isDir {
		onLog("dry-run enabled; checking for auto-detected index.gohtml template")
	}

	var files []fileEntry
	templatePath, err := resolveTemplatePath(target, isDir, options.TemplatePath)
	if err != nil {
		return nil, err
	}
	if isDir {
		files, err = collectDir(target, templatePath)
	} else if target != "" {
		files, err = parseZipFile(target)
		if err == nil {
			files = stripCommonRoot(files)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(files) == 0 && templatePath == "" {
		return nil, errors.New("no files to upload")
	}
	if !options.RawMode && templatePath == "" {
		return nil, errors.New("template mode is enabled by default; provide --template or add index.gohtml")
	}
	generatedPayloadPassphrase := ""
	if templatePath != "" {
		effectivePassphrase := options.PayloadPassphrase
		if options.PayloadPath != "" && effectivePassphrase == "" {
			effectivePassphrase, err = generatePassphrase(128)
			if err != nil {
				return nil, err
			}
			generatedPayloadPassphrase = effectivePassphrase
		}
		payload, payloadErr := loadTemplatePayload(options.PayloadPath, effectivePassphrase)
		if payloadErr != nil {
			return nil, payloadErr
		}
		onLog(fmt.Sprintf("rendering index.html from template %s...", templatePath))
		files, err = addRenderedIndex(files, templatePath, payload)
		if err != nil {
			return nil, err
		}
	}

	var total int64
	for _, file := range files {
		total += int64(len(file.Data))
	}
	if total > maxTotalBytes {
		return nil, fmt.Errorf("total size %.1fMB exceeds the 100MB limit", float64(total)/1048576)
	}
	if !hasRootIndex(files) {
		onLog("warning: no index.html at the root - the site may 404")
	}
	if options.DryRunPath != "" {
		if templatePath == "" {
			return nil, errors.New("--dry-run requires a template via --template or target/index.gohtml")
		}
		outputPath, writeErr := writeDryRunIndex(options.DryRunPath, files)
		if writeErr != nil {
			return nil, writeErr
		}
		return &deployResult{
			Files:                      len(files),
			TotalBytes:                 total,
			DryRun:                     true,
			OutputPath:                 outputPath,
			GeneratedPayloadPassphrase: generatedPayloadPassphrase,
		}, nil
	}
	if oversizedPath, oversizedBytes, oversized := findOversizedFile(files, maxFileBytes); oversized {
		return nil, fmt.Errorf("file %s (%.1f MiB) exceeds the Cloudflare 5 MiB per-file limit", oversizedPath, float64(oversizedBytes)/1024/1024)
	}

	result, err := deploy(files, onLog)
	if err != nil {
		return nil, err
	}
	result.GeneratedPayloadPassphrase = generatedPayloadPassphrase
	return result, nil
}

func writeDryRunIndex(outputPath string, files []fileEntry) (string, error) {
	indexData, ok := findFile(files, "/index.html")
	if !ok {
		return "", errors.New("dry-run could not find generated /index.html")
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(outputPath, indexData, 0o644); err != nil {
		return "", err
	}
	return outputPath, nil
}

func findFile(files []fileEntry, targetPath string) ([]byte, bool) {
	for _, file := range files {
		if file.Path == targetPath {
			return file.Data, true
		}
	}
	return nil, false
}

func collectDir(root, templatePath string) ([]fileEntry, error) {
	entries := make([]fileEntry, 0)
	ignoredTemplatePath := ""
	if templatePath != "" {
		if absolute, err := filepath.Abs(templatePath); err == nil {
			ignoredTemplatePath = absolute
		}
	}
	err := filepath.WalkDir(root, func(current string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if current == root {
			return nil
		}

		name := d.Name()
		if strings.HasPrefix(name, ".") || name == "node_modules" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if ignoredTemplatePath != "" {
			absoluteCurrent, absErr := filepath.Abs(current)
			if absErr != nil {
				return absErr
			}
			if absoluteCurrent == ignoredTemplatePath {
				return nil
			}
		}
		if d.IsDir() {
			return nil
		}

		data, readErr := os.ReadFile(current)
		if readErr != nil {
			return readErr
		}
		rel, relErr := filepath.Rel(root, current)
		if relErr != nil {
			return relErr
		}
		entries = append(entries, fileEntry{Path: "/" + filepath.ToSlash(rel), Data: data})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func resolveTemplatePath(target string, isDir bool, provided string) (string, error) {
	if provided != "" {
		info, err := os.Stat(provided)
		if err != nil {
			return "", err
		}
		if info.IsDir() {
			return "", fmt.Errorf("template path %s must be a file", provided)
		}
		return provided, nil
	}
	if !isDir {
		return "", nil
	}
	autoPath := filepath.Join(target, "index.gohtml")
	info, err := os.Stat(autoPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("template path %s must be a file", autoPath)
	}
	return autoPath, nil
}

func addRenderedIndex(files []fileEntry, templatePath string, payload *templatePayload) ([]fileEntry, error) {
	rendered, err := renderIndexTemplate(templatePath, files, payload)
	if err != nil {
		return nil, err
	}
	return []fileEntry{{Path: "/index.html", Data: rendered}}, nil
}

func findOversizedFile(files []fileEntry, limit int) (string, int, bool) {
	for _, file := range files {
		if len(file.Data) > limit {
			return file.Path, len(file.Data), true
		}
	}
	return "", 0, false
}

func loadTemplatePayload(payloadPath, passphrase string) (*templatePayload, error) {
	if payloadPath == "" {
		return nil, nil
	}
	info, err := os.Stat(payloadPath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("payload path %s must be a file", payloadPath)
	}
	data, err := os.ReadFile(payloadPath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	payload := &templatePayload{
		Name:      filepath.Base(payloadPath),
		Size:      len(data),
		HumanSize: humanSize(int64(len(data))),
		SHA256Hex: hex.EncodeToString(sum[:]),
		MIMEType:  mimeType(payloadPath),
		Content:   string(data),
		Base64:    base64.StdEncoding.EncodeToString(data),
	}
	if passphrase == "" {
		return payload, nil
	}
	encrypted, err := encryptPayload(data, payload.Name, passphrase)
	if err != nil {
		return nil, err
	}
	payload.Name = ""
	payload.Content = ""
	payload.Base64 = encrypted.ciphertextBase64
	payload.Encrypted = true
	payload.NameEncrypted = true
	payload.NameBase64 = encrypted.nameBase64
	payload.NameNonceBase64 = encrypted.nameNonceBase64
	payload.Algorithm = "AES-256-GCM"
	payload.SaltBase64 = encrypted.saltBase64
	payload.NonceBase64 = encrypted.nonceBase64
	payload.PBKDF2Iterations = pbkdf2Iterations
	return payload, nil
}

func generatePassphrase(length int) (string, error) {
	if length <= 0 {
		return "", errors.New("passphrase length must be positive")
	}
	chars := make([]byte, length)
	for i := 0; i < length; i++ {
		index, err := randomIndex(len(passphraseAlphabet))
		if err != nil {
			return "", err
		}
		chars[i] = passphraseAlphabet[index]
	}
	return string(chars), nil
}

func randomIndex(limit int) (int, error) {
	if limit <= 0 {
		return 0, errors.New("limit must be positive")
	}
	var raw [4]byte
	max := ^uint32(0) - (^uint32(0) % uint32(limit))
	for {
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		value := binary.BigEndian.Uint32(raw[:])
		if value < max {
			return int(value % uint32(limit)), nil
		}
	}
}

type encryptedPayloadData struct {
	ciphertextBase64 string
	saltBase64       string
	nonceBase64      string
	nameBase64       string
	nameNonceBase64  string
}

func encryptPayload(data []byte, name string, passphrase string) (*encryptedPayloadData, error) {
	if passphrase == "" {
		return nil, errors.New("payload passphrase cannot be empty")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	nameNonce := make([]byte, 12)
	if _, err := rand.Read(nameNonce); err != nil {
		return nil, err
	}
	key := pbkdf2SHA256([]byte(passphrase), salt, pbkdf2Iterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, data, nil)
	nameCiphertext := gcm.Seal(nil, nameNonce, []byte(name), nil)
	return &encryptedPayloadData{
		ciphertextBase64: base64.StdEncoding.EncodeToString(ciphertext),
		saltBase64:       base64.StdEncoding.EncodeToString(salt),
		nonceBase64:      base64.StdEncoding.EncodeToString(nonce),
		nameBase64:       base64.StdEncoding.EncodeToString(nameCiphertext),
		nameNonceBase64:  base64.StdEncoding.EncodeToString(nameNonce),
	}, nil
}

func decryptPayloadName(payload *templatePayload, passphrase string) (string, error) {
	if payload == nil {
		return "", errors.New("payload is required")
	}
	if !payload.NameEncrypted {
		return payload.Name, nil
	}
	salt, err := base64.StdEncoding.DecodeString(payload.SaltBase64)
	if err != nil {
		return "", err
	}
	nameNonce, err := base64.StdEncoding.DecodeString(payload.NameNonceBase64)
	if err != nil {
		return "", err
	}
	nameCiphertext, err := base64.StdEncoding.DecodeString(payload.NameBase64)
	if err != nil {
		return "", err
	}
	key := pbkdf2SHA256([]byte(passphrase), salt, payload.PBKDF2Iterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	decrypted, err := gcm.Open(nil, nameNonce, nameCiphertext, nil)
	if err != nil {
		return "", err
	}
	return string(decrypted), nil
}

func decryptPayload(payload *templatePayload, passphrase string) ([]byte, error) {
	if payload == nil {
		return nil, errors.New("payload is required")
	}
	if !payload.Encrypted {
		return base64.StdEncoding.DecodeString(payload.Base64)
	}
	salt, err := base64.StdEncoding.DecodeString(payload.SaltBase64)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(payload.NonceBase64)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(payload.Base64)
	if err != nil {
		return nil, err
	}
	key := pbkdf2SHA256([]byte(passphrase), salt, payload.PBKDF2Iterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	hLen := 32
	numBlocks := (keyLen + hLen - 1) / hLen
	derived := make([]byte, 0, numBlocks*hLen)
	for blockNum := 1; blockNum <= numBlocks; blockNum++ {
		block := pbkdf2Block(password, salt, iterations, blockNum)
		derived = append(derived, block...)
	}
	return derived[:keyLen]
}

func pbkdf2Block(password, salt []byte, iterations, blockNum int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	var blockIndex [4]byte
	binary.BigEndian.PutUint32(blockIndex[:], uint32(blockNum))
	mac.Write(blockIndex[:])
	result := mac.Sum(nil)
	output := append([]byte(nil), result...)
	for i := 1; i < iterations; i++ {
		mac = hmac.New(sha256.New, password)
		mac.Write(result)
		result = mac.Sum(nil)
		for j := range output {
			output[j] ^= result[j]
		}
	}
	return output
}

func renderIndexTemplate(templatePath string, files []fileEntry, payload *templatePayload) ([]byte, error) {
	parsed, err := template.ParseFiles(templatePath)
	if err != nil {
		return nil, err
	}
	templateFiles := make([]templateFile, 0, len(files))
	var totalBytes int64
	for _, file := range files {
		if file.Path == "/index.html" {
			continue
		}
		templateFiles = append(templateFiles, templateFile{Path: file.Path, Size: len(file.Data), HumanSize: humanSize(int64(len(file.Data)))})
		totalBytes += int64(len(file.Data))
	}
	data := templateData{
		Title:       os.Getenv("DEAD_DROP_TITLE"),
		Description: os.Getenv("DEAD_DROP_DESCRIPTION"),
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		BuildToken:  randomID(12),
		AssetCount:  len(templateFiles),
		TotalBytes:  totalBytes,
		TotalSize:   humanSize(totalBytes),
		Files:       templateFiles,
		Payload:     payload,
	}
	buf := &bytes.Buffer{}
	if err := parsed.Execute(buf, data); err != nil {
		return nil, err
	}
	return minifyHTMLDocument(buf.Bytes())
}

func minifyHTMLDocument(input []byte) ([]byte, error) {
	m := minify.New()
	m.AddFunc("text/css", mincss.Minify)
	m.AddFunc("application/javascript", minjs.Minify)
	m.AddFunc("text/javascript", minjs.Minify)
	m.AddFunc("text/html", minhtml.Minify)
	return m.Bytes("text/html", input)
}

func currentVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return gitVersionOrFallback()
	}
	settings := make(map[string]string, len(info.Settings))
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	revision := settings["vcs.revision"]
	if revision == "" {
		return gitVersionOrFallback()
	}
	if len(revision) > 12 {
		revision = revision[:12]
	}
	if settings["vcs.modified"] == "true" {
		return revision + "-dirty"
	}
	return revision
}

func gitVersionOrFallback() string {
	out, err := exec.Command("git", "rev-parse", "--short=12", "HEAD").Output()
	if err != nil {
		return fallbackVersion
	}
	revision := strings.TrimSpace(string(out))
	if revision == "" {
		return fallbackVersion
	}
	if exec.Command("git", "diff", "--quiet").Run() != nil {
		return revision + "-dirty"
	}
	return revision
}

func humanSize(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit && exp < 5; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(size)/float64(div), "KMGTPE"[exp])
}

func parseZipFile(target string) ([]fileEntry, error) {
	r, err := zip.OpenReader(target)
	if err != nil {
		return nil, fmt.Errorf("not a valid zip file: %w", err)
	}
	defer r.Close()

	entries := make([]fileEntry, 0, len(r.File))
	for _, file := range r.File {
		if file.FileInfo().IsDir() {
			continue
		}
		if strings.HasPrefix(file.Name, "__MACOSX/") || path.Base(file.Name) == ".DS_Store" {
			continue
		}

		rc, openErr := file.Open()
		if openErr != nil {
			return nil, openErr
		}
		data, readErr := io.ReadAll(rc)
		closeErr := rc.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		entries = append(entries, fileEntry{Path: "/" + strings.TrimPrefix(file.Name, "/"), Data: data})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func stripCommonRoot(files []fileEntry) []fileEntry {
	for _, file := range files {
		if file.Path == "/index.html" {
			return files
		}
	}

	roots := make(map[string]struct{})
	for _, file := range files {
		parts := strings.Split(file.Path, "/")
		if len(parts) <= 2 {
			return files
		}
		roots[parts[1]] = struct{}{}
	}
	if len(roots) != 1 {
		return files
	}

	var root string
	for entry := range roots {
		root = entry
	}

	stripped := make([]fileEntry, len(files))
	for i, file := range files {
		stripped[i] = fileEntry{Path: strings.TrimPrefix(file.Path, "/"+root), Data: file.Data}
	}
	return stripped
}

func hasRootIndex(files []fileEntry) bool {
	for _, file := range files {
		if file.Path == "/index.html" {
			return true
		}
	}
	return false
}

func deploy(files []fileEntry, onLog func(string)) (*deployResult, error) {
	manifest := make(map[string]manifestEntry, len(files))
	hashedFiles := make(map[string]hashedFile)
	var totalBytes int64

	for _, file := range files {
		encoded := base64.StdEncoding.EncodeToString(file.Data)
		hashBytes := sha256.Sum256([]byte(encoded + ext(path.Base(file.Path))))
		hash := hex.EncodeToString(hashBytes[:])[:32]
		manifest[file.Path] = manifestEntry{Hash: hash, Size: len(file.Data)}
		if _, exists := hashedFiles[hash]; !exists {
			hashedFiles[hash] = hashedFile{Base64: encoded, Type: mimeType(file.Path)}
		}
		totalBytes += int64(len(file.Data))
	}

	onLog("requesting deployment credentials (includes proof-of-work)...")
	challengePayload, err := requestJSON(http.MethodPost, apiBase+"/provisioning/previews/challenge", nil, []byte("{}"), 30*time.Second)
	if err != nil {
		return nil, err
	}
	var challenge challengeResponse
	if err := json.Unmarshal(challengePayload, &challenge); err != nil {
		return nil, err
	}

	solution, err := solvePoW(challenge.Result)
	if err != nil {
		return nil, err
	}
	provisionBody, err := json.Marshal(map[string]any{
		"client":               "web",
		"source":               "drop",
		"termsOfService":       "https://www.cloudflare.com/terms/",
		"privacyPolicy":        "https://www.cloudflare.com/privacypolicy/",
		"acceptTermsOfService": "yes",
		"challengeToken":       challenge.Result.ChallengeToken,
		"solution":             solution,
	})
	if err != nil {
		return nil, err
	}
	provisionPayload, err := requestJSON(http.MethodPost, apiBase+"/provisioning/previews", map[string]string{"Content-Type": "application/json"}, provisionBody, 30*time.Second)
	if err != nil {
		return nil, err
	}
	var provision provisionResponse
	if err := json.Unmarshal(provisionPayload, &provision); err != nil {
		return nil, err
	}

	accountID := provision.Result.Account.ID
	apiToken := provision.Result.Account.APIToken
	claim := provision.Result.Claim
	scriptName := "drop-" + randomID(12)

	onLog(fmt.Sprintf("uploading %d files...", len(files)))
	sessionBody, err := json.Marshal(map[string]any{"manifest": manifest})
	if err != nil {
		return nil, err
	}
	sessionPayload, err := authedJSON(http.MethodPost, fmt.Sprintf("/accounts/%s/workers/scripts/%s/assets-upload-session", accountID, scriptName), apiToken, map[string]string{"Content-Type": "application/json"}, sessionBody, 30*time.Second)
	if err != nil {
		return nil, err
	}
	var sessionResp uploadSessionResponse
	if err := json.Unmarshal(sessionPayload, &sessionResp); err != nil {
		return nil, err
	}

	completionJWT := sessionResp.Result.JWT
	if len(sessionResp.Result.Buckets) > 0 {
		completionJWT = ""
		type bucketResult struct {
			jwt string
			err error
		}

		bucketCh := make(chan []string)
		resultCh := make(chan bucketResult, len(sessionResp.Result.Buckets))
		workers := min(uploadConcurrency, len(sessionResp.Result.Buckets))
		for i := 0; i < workers; i++ {
			go func() {
				for bucket := range bucketCh {
					payload, contentType, buildErr := buildUploadForm(bucket, hashedFiles, true)
					if buildErr != nil {
						resultCh <- bucketResult{err: buildErr}
						continue
					}
					respBody, uploadErr := authedJSON(http.MethodPost, fmt.Sprintf("/accounts/%s/workers/assets/upload?base64=true", accountID), sessionResp.Result.JWT, map[string]string{"Content-Type": contentType}, payload, 120*time.Second)
					if uploadErr != nil {
						resultCh <- bucketResult{err: uploadErr}
						continue
					}
					var uploadResp uploadBucketResponse
					if err := json.Unmarshal(respBody, &uploadResp); err != nil {
						resultCh <- bucketResult{err: err}
						continue
					}
					resultCh <- bucketResult{jwt: uploadResp.Result.JWT}
				}
			}()
		}

		for _, bucket := range sessionResp.Result.Buckets {
			bucketCh <- bucket
		}
		close(bucketCh)

		for range sessionResp.Result.Buckets {
			result := <-resultCh
			if result.err != nil {
				return nil, result.err
			}
			if result.jwt != "" {
				completionJWT = result.jwt
			}
		}
		if completionJWT == "" {
			return nil, errors.New("asset upload finished without a completion token")
		}
	}

	onLog("deploying worker...")
	metadata, err := json.Marshal(map[string]any{
		"compatibility_date": "2025-05-19",
		"assets": map[string]any{
			"jwt": completionJWT,
			"config": map[string]string{
				"not_found_handling": "single-page-application",
			},
		},
		"bindings": []map[string]string{{"name": "ASSETS", "type": "assets"}},
	})
	if err != nil {
		return nil, err
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}

	assetPayload, assetContentType, err := buildFinalAssetForm(metadata, manifestJSON, hashedFiles)
	if err != nil {
		return nil, err
	}
	if _, err := requestJSON(http.MethodPost, fmt.Sprintf("%s/provisioning/previews/accounts/%s/scripts/%s/assets?base64=true", apiBase, accountID, scriptName), map[string]string{"Content-Type": assetContentType, "X-Claim-Token": claim.Token}, assetPayload, 120*time.Second); err != nil {
		return nil, err
	}

	scriptPayload, scriptContentType, err := buildMetadataForm(metadata)
	if err != nil {
		return nil, err
	}
	if _, err := authedJSON(http.MethodPut, fmt.Sprintf("/accounts/%s/workers/scripts/%s", accountID, scriptName), apiToken, map[string]string{"Content-Type": scriptContentType}, scriptPayload, 120*time.Second); err != nil {
		return nil, err
	}
	if _, err := authedJSON(http.MethodPost, fmt.Sprintf("/accounts/%s/workers/scripts/%s/subdomain", accountID, scriptName), apiToken, map[string]string{"Content-Type": "application/json"}, []byte(`{"enabled":true}`), 30*time.Second); err != nil {
		return nil, err
	}
	subdomainPayload, err := authedJSON(http.MethodGet, fmt.Sprintf("/accounts/%s/workers/subdomain", accountID), apiToken, nil, nil, 30*time.Second)
	if err != nil {
		return nil, err
	}
	var subdomainResp workerSubdomainResponse
	if err := json.Unmarshal(subdomainPayload, &subdomainResp); err != nil {
		return nil, err
	}

	expiresAt, err := time.Parse(time.RFC3339, provision.Result.Account.ExpiresAt)
	if err != nil {
		expiresAt, err = time.Parse(time.RFC3339Nano, provision.Result.Account.ExpiresAt)
		if err != nil {
			return nil, err
		}
	}

	return &deployResult{
		URL:        fmt.Sprintf("https://%s.%s.workers.dev", scriptName, subdomainResp.Result.Subdomain),
		ClaimURL:   claim.URL,
		ExpiresAt:  expiresAt.UTC().Format(time.RFC3339),
		Files:      len(files),
		TotalBytes: totalBytes,
	}, nil
}

func solvePoW(challenge powChallenge) (map[string]string, error) {
	seed, err := decodeBase64URL(challenge.Seed)
	if err != nil {
		return nil, err
	}
	if len(seed) != 32 {
		return nil, fmt.Errorf("PoW seed must be 32 bytes, got %d", len(seed))
	}

	hash := sha256.Sum256(seed)
	checkpointBytes := make([]byte, 0, 32*(challenge.K+1))
	checkpointBytes = append(checkpointBytes, hash[:]...)
	current := hash[:]
	for i := 0; i < challenge.K; i++ {
		for j := 0; j < challenge.G; j++ {
			next := sha256.Sum256(current)
			current = next[:]
		}
		checkpointBytes = append(checkpointBytes, current...)
	}

	return map[string]string{
		"checkpoints": base64.StdEncoding.EncodeToString(checkpointBytes),
	}, nil
}

func decodeBase64URL(value string) ([]byte, error) {
	if decoded, err := base64.RawURLEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.URLEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	padding := (4 - len(value)%4) % 4
	return base64.URLEncoding.DecodeString(value + strings.Repeat("=", padding))
}

func requestJSON(method, url string, headers map[string]string, body []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", defaultUserAgent)
	for key, value := range headers {
		req.Header.Set(key, value)
	}

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	payload, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		message := string(payload)
		if len(message) > 500 {
			message = message[:500]
		}
		return nil, fmt.Errorf("%s %s failed (%d): %s", method, url, res.StatusCode, message)
	}
	return payload, nil
}

func authedJSON(method, requestPath, token string, headers map[string]string, body []byte, timeout time.Duration) ([]byte, error) {
	merged := map[string]string{"Authorization": "Bearer " + token}
	for key, value := range headers {
		merged[key] = value
	}
	return requestJSON(method, apiBase+requestPath, merged, body, timeout)
}

func buildUploadForm(bucket []string, hashedFiles map[string]hashedFile, base64Mode bool) ([]byte, string, error) {
	buf := &bytes.Buffer{}
	writer := multipart.NewWriter(buf)
	for _, hash := range bucket {
		file, ok := hashedFiles[hash]
		if !ok {
			continue
		}
		if err := writeFilePart(writer, hash, hash, file.Type, []byte(file.Base64)); err != nil {
			return nil, "", err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), writer.FormDataContentType(), nil
}

func buildFinalAssetForm(metadata, manifest []byte, hashedFiles map[string]hashedFile) ([]byte, string, error) {
	buf := &bytes.Buffer{}
	writer := multipart.NewWriter(buf)
	if err := writer.WriteField("metadata", string(metadata)); err != nil {
		return nil, "", err
	}
	if err := writer.WriteField("manifest", string(manifest)); err != nil {
		return nil, "", err
	}
	keys := make([]string, 0, len(hashedFiles))
	for hash := range hashedFiles {
		keys = append(keys, hash)
	}
	sort.Strings(keys)
	for _, hash := range keys {
		file := hashedFiles[hash]
		if err := writeFilePart(writer, hash, hash, file.Type, []byte(file.Base64)); err != nil {
			return nil, "", err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), writer.FormDataContentType(), nil
}

func buildMetadataForm(metadata []byte) ([]byte, string, error) {
	buf := &bytes.Buffer{}
	writer := multipart.NewWriter(buf)
	if err := writer.WriteField("metadata", string(metadata)); err != nil {
		return nil, "", err
	}
	if err := writer.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), writer.FormDataContentType(), nil
}

func writeFilePart(writer *multipart.Writer, fieldName, fileName, contentType string, content []byte) error {
	headers := textproto.MIMEHeader{}
	headers.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, fieldName, fileName))
	headers.Set("Content-Type", contentType)
	part, err := writer.CreatePart(headers)
	if err != nil {
		return err
	}
	_, err = part.Write(content)
	return err
}

func mimeType(name string) string {
	extension := ext(name)
	if contentType, ok := mimeTypes[extension]; ok {
		return contentType
	}
	return "application/octet-stream"
}

func ext(name string) string {
	i := strings.LastIndexByte(name, '.')
	if i == -1 {
		return ""
	}
	return strings.ToLower(name[i+1:])
}

func randomID(length int) string {
	const alphabet = "0123456789abcdef"
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	for i, value := range raw {
		raw[i] = alphabet[int(value)%len(alphabet)]
	}
	return string(raw)
}
