# Dead Drop

![Dead Drop Logo](LOGO.jpg)

Dead Drop is a Go CLI that builds and deploys encrypted, self-contained file delivery pages to Cloudflare Drop.

## Features

- Explicit template mode (`--template` + `--payload`)
- Optional raw upload mode with `--raw`
- Optional payload embedding into generated `index.html`
- AES-256-GCM payload encryption
- Encrypted filename support (filename is only revealed after a valid key)
- Client-side SHA-256 verification before download
- Auto-generated 128-character passphrase (when not supplied)
- Minified generated HTML/CSS/JS for faster loading
- `--dry-run` support to generate local output without deployment

## Requirements

- Go 1.22+
- Internet access (for Cloudflare API calls)

## Build

```bash
go build ./...
```

## Test

```bash
go test ./...
```

## Usage

```bash
deaddrop --template path/to/index.gohtml --payload path/to/file [--payload-passphrase value] [--dry-run path/to/index.html] [--json]
deaddrop --raw path/to/file-or-folder-or-zip [--json]
```

## Common Examples

Render locally only (no upload):

```bash
deaddrop --template ./index.gohtml --payload ./Test/example.bin --dry-run ./out/index.html
```

Deploy template-generated page:

```bash
deaddrop --template ./index.gohtml --payload ./Test/example.bin
```

Deploy raw assets (no template mode):

```bash
deaddrop --raw ./public
```

Use a custom passphrase:

```bash
deaddrop --template ./index.gohtml --payload ./Test/example.bin --payload-passphrase "your-passphrase"
```

## Limits and Behavior

- Cloudflare per-file limit: 5 MiB
- Total upload limit: 100 MiB
- In template mode, output upload is index-only (`/index.html`)
- Template mode requires both `--template` and `--payload`
- In raw mode, `--template`, `--payload`, `--payload-passphrase`, and `--dry-run` are not allowed

## Environment Variables

- `DEAD_DROP_TITLE` - Custom page title
- `DEAD_DROP_DESCRIPTION` - Custom page description

## Security Notes

- Payload decryption occurs in-browser with Web Crypto API.
- Download is blocked until passphrase validation succeeds.
- A SHA-256 integrity check is performed before download starts.

## License

MIT. See [LICENSE](LICENSE).
