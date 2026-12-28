package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sync"
	"syscall"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type UIUpdater struct {
	externalUIURL  string
	externalUIPath string
	autoDownloadUI bool
}

// uiMu serializes UI installs: a reload replaces DefaultUiUpdater, so a lock of the
// instance would not keep an API update and a reload's download apart.
var uiMu sync.Mutex

type compressionType int

const (
	typeUnknown compressionType = iota
	typeZip
	typeTarGzip
)

func (t compressionType) String() string {
	switch t {
	case typeZip:
		return "zip"
	case typeTarGzip:
		return "tar.gz"
	default:
		return "unknown"
	}
}

var DefaultUiUpdater = &UIUpdater{}

func NewUiUpdater(externalUI, externalUIURL, externalUIName string) *UIUpdater {
	updater := &UIUpdater{}
	// checkout externalUI exist
	if externalUI != "" {
		updater.autoDownloadUI = true
		updater.externalUIPath = C.Path.Resolve(externalUI)
	} else {
		// default externalUI path
		updater.externalUIPath = path.Join(C.Path.HomeDir(), "ui")
	}

	// checkout UIpath/name exist
	if externalUIName != "" {
		updater.autoDownloadUI = true
		updater.externalUIPath = path.Join(updater.externalUIPath, externalUIName)
	}

	if externalUIURL != "" {
		updater.externalUIURL = externalUIURL
	}
	return updater
}

func (u *UIUpdater) AutoDownloadUI() {
	uiMu.Lock()
	defer uiMu.Unlock()
	if u.autoDownloadUI {
		dirEntries, _ := os.ReadDir(u.externalUIPath)
		if len(dirEntries) > 0 {
			log.Infoln("UI already exists, skip downloading")
		} else {
			log.Infoln("External UI downloading ...")
			err := u.downloadUI()
			if err != nil {
				log.Errorln("Error downloading UI: %s", err)
			}
		}
	}
}

func (u *UIUpdater) DownloadUI() error {
	uiMu.Lock()
	defer uiMu.Unlock()
	return u.downloadUI()
}

func detectFileType(data []byte) compressionType {
	if len(data) < 4 {
		return typeUnknown
	}

	// Zip: 0x50 0x4B 0x03 0x04
	if data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04 {
		return typeZip
	}

	// GZip: 0x1F 0x8B
	if data[0] == 0x1F && data[1] == 0x8B {
		return typeTarGzip
	}

	return typeUnknown
}

func (u *UIUpdater) downloadUI() error {
	target := filepath.Clean(u.externalUIPath)
	if err := checkUITarget(target); err != nil {
		return err
	}
	resolved, err := resolveUITarget(target)
	if err != nil {
		return fmt.Errorf("prepare UI path failed: %w", err)
	}
	if resolved != target {
		if err := checkUITarget(resolved); err != nil {
			return err
		}
		target = resolved
	}
	data, err := downloadForBytes(u.externalUIURL, func(data []byte) error { return validateArchive(data, true) })
	if err != nil {
		return fmt.Errorf("can't download file: %w", err)
	}

	// Extract next to the target so that installing it is a rename on one file system;
	// the UI in use stays complete until the new one is.
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, os.ModePerm); err != nil {
		return fmt.Errorf("prepare UI path failed: %w", err)
	}
	staging, err := os.MkdirTemp(parent, "."+filepath.Base(target)+".new-")
	if err != nil {
		return fmt.Errorf("prepare UI path failed: %w", err)
	}
	defer os.RemoveAll(staging)
	log.Debugln("extractedFolder: %s", staging)
	if err = extract(data, staging); err != nil {
		return fmt.Errorf("can't extract compressed file: %w", err)
	}
	root, err := singleRoot(staging)
	if err != nil {
		return fmt.Errorf("can't extract compressed file: %w", err)
	}
	if err = replaceDir(root, target); err != nil {
		return fmt.Errorf("move UI folder failed: %w", err)
	}
	return nil
}

// resolveUITarget follows a symlinked UI path so updates replace the linked directory
// and leave the link intact.
func resolveUITarget(target string) (string, error) {
	info, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return target, nil
		}
		return "", err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return target, nil
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	info, err = os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("external UI symlink target %s is not a directory", resolved)
	}
	return resolved, nil
}

// checkUITarget refuses a UI directory that holds the configuration: installing a UI
// replaces the whole directory.
func checkUITarget(target string) error {
	targets := []string{target}
	if resolved, err := filepath.EvalSymlinks(target); err == nil && resolved != target {
		targets = append(targets, resolved)
	}
	for _, protected := range C.Path.SafePaths() {
		if protected == "" {
			continue
		}
		protected = filepath.Clean(protected)
		protectedPaths := []string{protected}
		if resolved, err := filepath.EvalSymlinks(protected); err == nil && resolved != protected {
			protectedPaths = append(protectedPaths, resolved)
		}
		for _, t := range targets {
			for _, p := range protectedPaths {
				if rel, err := filepath.Rel(t, p); err == nil && (rel == "." || filepath.IsLocal(rel)) {
					return fmt.Errorf("external UI path %s contains %s, use a directory of its own", target, protected)
				}
			}
		}
	}
	return nil
}

// singleRoot returns the only directory of an archive that wraps its files in one.
func singleRoot(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if len(entries) == 1 && entries[0].IsDir() {
		return filepath.Join(dir, entries[0].Name()), nil
	}
	return dir, nil
}

// replaceDir puts src at dst and drops what dst held. Where dst cannot be renamed (a
// mount point) its content is replaced in place instead.
func replaceDir(src, dst string) error {
	old := ""
	if _, err := os.Lstat(dst); err == nil {
		old = fmt.Sprintf("%s.old-%d", dst, os.Getpid())
		_ = os.RemoveAll(old)
		if err := os.Rename(dst, old); err != nil {
			if err := cleanup(dst); err != nil {
				return err
			}
			return moveDir(src, dst)
		}
	}
	if err := os.Rename(src, dst); err != nil {
		if old != "" {
			_ = os.Rename(old, dst)
		}
		return err
	}
	if old != "" {
		_ = os.RemoveAll(old)
	}
	return nil
}

func unzip(data []byte, dest string) error {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}

	// check whether or not only exists singleRoot dir

	for _, f := range r.File {
		fpath := filepath.Join(dest, f.Name)

		if !inDest(fpath, dest) {
			return fmt.Errorf("invalid file path: %s", fpath)
		}
		info := f.FileInfo()
		if info.IsDir() {
			os.MkdirAll(fpath, os.ModePerm)
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue // disallow symlink
		}
		if err = os.MkdirAll(filepath.Dir(fpath), os.ModePerm); err != nil {
			return err
		}
		outFile, err := os.OpenFile(fpath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode().Perm())
		if err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		_, err = io.Copy(outFile, rc)
		outFile.Close()
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func untgz(data []byte, dest string) error {
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		fpath := filepath.Join(dest, header.Name)

		if !inDest(fpath, dest) {
			return fmt.Errorf("invalid file path: %s", fpath)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err = os.MkdirAll(fpath, os.FileMode(header.Mode)); err != nil {
				return err
			}
		case tar.TypeReg:
			if err = os.MkdirAll(filepath.Dir(fpath), os.ModePerm); err != nil {
				return err
			}
			outFile, err := os.OpenFile(fpath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, os.FileMode(header.Mode).Perm())
			if err != nil {
				return err
			}
			if _, err := io.Copy(outFile, tr); err != nil {
				outFile.Close()
				return err
			}
			outFile.Close()
		}
	}
	return nil
}

func extract(data []byte, dest string) error {
	fileType := detectFileType(data)
	log.Debugln("compression Type: %s", fileType)
	switch fileType {
	case typeZip:
		return unzip(data, dest)
	case typeTarGzip:
		return untgz(data, dest)
	default:
		return fmt.Errorf("unknown or unsupported file type")
	}
}

func cleanup(root string) error {
	dirEntryList, err := os.ReadDir(root)
	if err != nil {
		return err
	}

	for _, dirEntry := range dirEntryList {
		err = os.RemoveAll(filepath.Join(root, dirEntry.Name()))
		if err != nil {
			return err
		}
	}
	return nil
}

func moveDir(src string, dst string) error {
	dirEntryList, err := os.ReadDir(src)
	if err != nil {
		return err
	}

	for _, dirEntry := range dirEntryList {
		srcPath := filepath.Join(src, dirEntry.Name())
		dstPath := filepath.Join(dst, dirEntry.Name())
		err = os.Rename(srcPath, dstPath)
		if err != nil {
			// Fallback for invalid cross-device link (errno:18).
			if errors.Is(err, syscall.Errno(18)) {
				err = copyAll(srcPath, dstPath)
				_ = os.RemoveAll(srcPath)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// copyAll copy the src path and any children it contains to dst
// modify from [os.CopyFS]
func copyAll(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		fpath, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		newPath := filepath.Join(dst, fpath)

		switch info.Mode().Type() {
		case os.ModeDir:
			return os.MkdirAll(newPath, info.Mode().Perm())
		case os.ModeSymlink:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(target, newPath)
		case 0:
			r, err := os.Open(path)
			if err != nil {
				return err
			}
			defer r.Close()
			w, err := os.OpenFile(newPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
			if err != nil {
				return err
			}

			if _, err := io.Copy(w, r); err != nil {
				w.Close()
				return &os.PathError{Op: "Copy", Path: newPath, Err: err}
			}
			return w.Close()
		default:
			return &os.PathError{Op: "CopyFS", Path: path, Err: os.ErrInvalid}
		}
	})
}

func inDest(fpath, dest string) bool {
	if rel, err := filepath.Rel(dest, fpath); err == nil {
		if filepath.IsLocal(rel) {
			return true
		}
	}
	return false
}
