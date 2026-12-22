package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func zipArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func serveBytes(t *testing.T, data *[]byte) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(*data) }))
	t.Cleanup(server.Close)
	return server.URL
}

// Installing a UI replaces its whole directory, so a directory that holds the
// configuration is refused instead of being emptied.
func TestUIUpdateRefusesTheHomeDirectory(t *testing.T) {
	home := useTestHome(t)
	for _, name := range []string{"config.yaml", "cache.db"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	archive := zipArchive(t, map[string]string{"index.html": "<html>ui</html>"})
	url := serveBytes(t, &archive)

	for _, dir := range []string{".", home, filepath.Dir(home)} {
		if err := NewUiUpdater(dir, url, "").DownloadUI(); err == nil {
			t.Fatalf("external-ui %q was accepted", dir)
		}
	}
	for _, name := range []string{"config.yaml", "cache.db"} {
		if _, err := os.Stat(filepath.Join(home, name)); err != nil {
			t.Fatalf("%s is gone: %v", name, err)
		}
	}
}

// A new UI replaces the old one as a whole; an archive that cannot be extracted leaves the
// UI in use untouched.
func TestUIUpdateReplacesTheDirectory(t *testing.T) {
	home := useTestHome(t)
	archive := zipArchive(t, map[string]string{"dist/index.html": "v1", "dist/old.js": "old"})
	url := serveBytes(t, &archive)
	updater := NewUiUpdater("ui", url, "")
	if err := updater.DownloadUI(); err != nil {
		t.Fatal(err)
	}
	ui := filepath.Join(home, "ui")
	if data, err := os.ReadFile(filepath.Join(ui, "index.html")); err != nil || string(data) != "v1" {
		t.Fatalf("index.html = %q, %v", data, err)
	}

	archive = zipArchive(t, map[string]string{"index.html": "v2"})
	if err := updater.DownloadUI(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(ui, "index.html")); err != nil || string(data) != "v2" {
		t.Fatalf("index.html = %q, %v after the update", data, err)
	}
	if _, err := os.Stat(filepath.Join(ui, "old.js")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file of the old UI survived the update")
	}

	archive = []byte("not an archive")
	if err := updater.DownloadUI(); err == nil {
		t.Fatal("an invalid archive was installed")
	}
	if data, err := os.ReadFile(filepath.Join(ui, "index.html")); err != nil || string(data) != "v2" {
		t.Fatalf("a failed update changed the UI: %q, %v", data, err)
	}
	entries, _ := os.ReadDir(home)
	if len(entries) != 1 {
		t.Fatalf("leftovers next to the UI: %v", entries)
	}
}

// A symlinked UI path keeps the link and replaces the target directory, so a UI kept on
// external storage stays there across updates.
func TestUIUpdateFollowsSymlink(t *testing.T) {
	home := useTestHome(t)
	outside := t.TempDir()
	target := filepath.Join(outside, "ui")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "ui")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	archive := zipArchive(t, map[string]string{"dist/index.html": "v1", "dist/old.js": "old"})
	url := serveBytes(t, &archive)
	updater := NewUiUpdater("ui", url, "")
	if err := updater.DownloadUI(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(target, "index.html")); err != nil || string(data) != "v1" {
		t.Fatalf("index.html = %q, %v", data, err)
	}

	archive = zipArchive(t, map[string]string{"index.html": "v2"})
	if err := updater.DownloadUI(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s is no longer a symlink", link)
	}
	if data, err := os.ReadFile(filepath.Join(target, "index.html")); err != nil || string(data) != "v2" {
		t.Fatalf("index.html = %q, %v after the update", data, err)
	}
	if _, err := os.Stat(filepath.Join(target, "old.js")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file of the old UI survived the update")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Fatalf("leftovers next to the target: %v", entries)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 1 {
		t.Fatalf("leftovers next to the link: %v", entries)
	}
}

// A symlinked UI path must still obey the home-directory check, and a dangling link must
// fail without being overwritten.
func TestUIUpdateRefusesUnsafeSymlink(t *testing.T) {
	home := useTestHome(t)
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("config"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := zipArchive(t, map[string]string{"index.html": "<html>ui</html>"})
	url := serveBytes(t, &archive)

	homeLink := filepath.Join(home, "ui-home")
	if err := os.Symlink(home, homeLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := NewUiUpdater("ui-home", url, "").DownloadUI(); err == nil {
		t.Fatal("symlink to home directory was accepted")
	}
	if _, err := os.Stat(filepath.Join(home, "config.yaml")); err != nil {
		t.Fatalf("config.yaml is gone: %v", err)
	}

	parentLink := filepath.Join(home, "ui-parent")
	if err := os.Symlink(filepath.Dir(home), parentLink); err != nil {
		t.Fatal(err)
	}
	if err := NewUiUpdater("ui-parent", url, "").DownloadUI(); err == nil {
		t.Fatal("symlink to parent of home directory was accepted")
	}
	if _, err := os.Stat(filepath.Join(home, "config.yaml")); err != nil {
		t.Fatalf("config.yaml is gone: %v", err)
	}

	danglingLink := filepath.Join(home, "ui-dangling")
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), danglingLink); err != nil {
		t.Fatal(err)
	}
	if err := NewUiUpdater("ui-dangling", url, "").DownloadUI(); err == nil {
		t.Fatal("dangling symlink was accepted")
	}
	info, err := os.Lstat(danglingLink)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s is no longer a symlink", danglingLink)
	}
}

// The unpacked size alone lets a small download create hundreds of thousands of files.
func TestUIArchiveEntryLimit(t *testing.T) {
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	tw := tar.NewWriter(gz)
	for i := range maxArchiveEntries + 1 {
		_ = tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("d/%06d", i), Mode: 0o644, Typeflag: tar.TypeReg})
	}
	_ = tw.WriteHeader(&tar.Header{Name: "d/index.html", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	_ = gz.Close()
	if err := validateArchive(buf.Bytes(), true); !errors.Is(err, errTooManyEntries) {
		t.Fatalf("validateArchive = %v, want errTooManyEntries", err)
	}
}
