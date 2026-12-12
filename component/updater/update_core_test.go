package updater

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCoreBaseName(t *testing.T) {
	fmt.Println("Core base name =", DefaultCoreUpdater.CoreBaseName())
}

// nonOKHandler serves an error-page body with a non-200 status. Such a body must
// never be treated as valid content (version string, update package, ...).
func nonOKHandler(status int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("<html><body>error page from gateway</body></html>"))
	})
}

func okHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
}

// TestGetLatestVersion_NonOKStatus ensures a non-200 response from the version
// endpoint is surfaced as an error instead of being returned as the "version".
func TestGetLatestVersion_NonOKStatus(t *testing.T) {
	srv := httptest.NewServer(nonOKHandler(http.StatusBadGateway))
	defer srv.Close()

	if _, err := DefaultCoreUpdater.getLatestVersion(srv.URL); err == nil {
		t.Fatalf("getLatestVersion: expected error for non-200 status, got nil")
	}
}

func TestGetLatestVersion_OK(t *testing.T) {
	srv := httptest.NewServer(okHandler("v1.2.3"))
	defer srv.Close()

	got, err := DefaultCoreUpdater.getLatestVersion(srv.URL)
	if err != nil {
		t.Fatalf("getLatestVersion: unexpected error: %v", err)
	}
	if got != "v1.2.3" {
		t.Fatalf("getLatestVersion: got %q, want %q", got, "v1.2.3")
	}
}

// TestDownload_NonOKStatus ensures a non-200 response from the package endpoint
// is surfaced as an error and does not create the package file on disk.
func TestDownload_NonOKStatus(t *testing.T) {
	srv := httptest.NewServer(nonOKHandler(http.StatusNotFound))
	defer srv.Close()

	updateDir := filepath.Join(t.TempDir(), "meta-update")
	pkgPath := filepath.Join(updateDir, "pkg.gz")

	if err := DefaultCoreUpdater.download(updateDir, pkgPath, srv.URL); err == nil {
		t.Fatalf("download: expected error for non-200 status, got nil")
	}
	if _, statErr := os.Stat(pkgPath); statErr == nil {
		t.Fatalf("download: package file must not be created on non-200 status")
	}
}

// TestDownloadForBytes_NonOKStatus ensures a non-200 response is surfaced as an
// error instead of returning the error-page body as if it were valid content.
func TestDownloadForBytes_NonOKStatus(t *testing.T) {
	srv := httptest.NewServer(nonOKHandler(http.StatusBadGateway))
	defer srv.Close()

	if data, err := downloadForBytes(srv.URL); err == nil {
		t.Fatalf("downloadForBytes: expected error for non-200 status, got %q", string(data))
	}
}

func TestDownloadForBytes_OK(t *testing.T) {
	srv := httptest.NewServer(okHandler("hello"))
	defer srv.Close()

	got, err := downloadForBytes(srv.URL)
	if err != nil {
		t.Fatalf("downloadForBytes: unexpected error: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("downloadForBytes: got %q, want %q", string(got), "hello")
	}
}

// A failure while copying the new binary leaves the installed one untouched: it is the
// binary the service starts next time.
func TestInstallBinaryKeepsTargetOnFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "mihomo")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	var u CoreUpdater

	if err := u.installBinary(dir, target); err == nil { // reading a directory fails mid-copy
		t.Fatal("installing an unreadable source succeeded")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "old binary" {
		t.Fatalf("the installed binary became %q, %v", data, err)
	}

	source := filepath.Join(dir, "new")
	if err := os.WriteFile(source, []byte("new binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := u.installBinary(source, target); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	data, _ := os.ReadFile(target)
	executable := runtime.GOOS == "windows" || info != nil && info.Mode().Perm()&0o100 != 0 // Windows has no mode bit
	if err != nil || string(data) != "new binary" || !executable {
		t.Fatalf("installed %q with mode %v, %v", data, info.Mode(), err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("leftovers: %v", entries)
	}
}

func TestVerifyBinaryRejectsWhatCannotRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mihomo")
	if err := os.WriteFile(path, []byte("not a program"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyBinary(path); err == nil {
		t.Fatal("a file that cannot run was accepted")
	}
}

// The update is the build variant that is running: a router build must not come back as
// the full build, a soft-float 386 build not as one that needs SSE2.
func TestCoreBaseNameKeepsTheBuildVariant(t *testing.T) {
	for _, c := range []struct {
		goos, goarch string
		variant      buildVariant
		want         string
	}{
		{"linux", "arm", buildVariant{arm: "7", lowMemory: true}, "mihomo-linux-armv7-router"},
		{"linux", "arm", buildVariant{arm: "7"}, "mihomo-linux-armv7"},
		{"linux", "arm64", buildVariant{lowMemory: true}, "mihomo-linux-arm64-router"},
		{"linux", "arm64", buildVariant{}, "mihomo-linux-arm64"},
		{"android", "arm64", buildVariant{lowMemory: true}, "mihomo-android-arm64-v8"},
		{"linux", "386", buildVariant{x86: "softfloat"}, "mihomo-linux-386-softfloat"},
		{"linux", "386", buildVariant{x86: "sse2"}, "mihomo-linux-386"},
		{"linux", "loong64", buildVariant{}, "mihomo-linux-loong64-abi2"},
		{"linux", "mipsle", buildVariant{mips: "softfloat"}, "mihomo-linux-mipsle-softfloat"},
		{"linux", "amd64", buildVariant{amd64: "v3"}, "mihomo-linux-amd64-v3"},
		{"darwin", "arm64", buildVariant{}, "mihomo-darwin-arm64"},
	} {
		if got := coreBaseName(c.goos, c.goarch, c.variant); got != c.want {
			t.Errorf("%s/%s %+v: %s, want %s", c.goos, c.goarch, c.variant, got, c.want)
		}
	}
}
