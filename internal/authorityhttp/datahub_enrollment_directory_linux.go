//go:build linux

package authorityhttp

import (
	"io/fs"
	"os"
	"syscall"
)

// dataHubEnrollmentDirectory pins an operator-provisioned directory descriptor
// and producer UID/shared reader GID. The parent path and mount must be trusted;
// rotate the directory only with reader restart. This checks local filesystem
// provenance, not business permission, producer authentication at a remote API,
// or rollback of a still-valid projection by the trusted owner.
// Deployment must use distinct unprivileged producer and reader accounts, with
// the reader in the shared group and no additional filesystem capabilities.
type dataHubEnrollmentDirectory struct {
	dir                    *os.File
	producerUID, readerGID uint32
}

func (d *dataHubEnrollmentDirectory) validDirectory(fd int) bool {
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return false
	}
	mode := st.Mode & 07777
	return st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Uid == d.producerUID && st.Gid == d.readerGID && (mode == 0750 || mode == 02750)
}

func openDataHubEnrollmentDirectory(path string, producerUID, readerGID uint32) (*dataHubEnrollmentDirectory, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := &dataHubEnrollmentDirectory{dir: os.NewFile(uintptr(fd), path), producerUID: producerUID, readerGID: readerGID}
	if !d.validDirectory(fd) {
		_ = d.Close()
		return nil, fs.ErrPermission
	}
	return d, nil
}

func (d *dataHubEnrollmentDirectory) Close() error { return d.dir.Close() }

// Open accepts only the exact digest-derived projection filename. openat on
// the held descriptor and O_NOFOLLOW prevent final-component symlink escape;
// O_NONBLOCK prevents a malicious FIFO from blocking the authority reader.
// Check permissions and link count on the actual opened inode, not its path.
func (d *dataHubEnrollmentDirectory) Open(name string) (fs.File, error) {
	if d == nil || d.dir == nil || len(name) != 69 || name[64:] != ".json" || !dataHubBindingPattern.MatchString(name[:64]) {
		return nil, fs.ErrInvalid
	}
	raw, err := d.dir.SyscallConn()
	if err != nil {
		return nil, err
	}
	fd := -1
	var openErr error
	if err := raw.Control(func(dirfd uintptr) {
		if !d.validDirectory(int(dirfd)) {
			openErr = fs.ErrPermission
			return
		}
		fd, openErr = syscall.Openat(int(dirfd), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	}); err != nil {
		return nil, err
	}
	if openErr != nil {
		return nil, openErr
	}
	f := os.NewFile(uintptr(fd), name)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&07777 != 0640 || st.Uid != d.producerUID || st.Gid != d.readerGID || st.Nlink != 1 || st.Size < 2 || st.Size > dataHubProjectionMaxBytes {
		_ = f.Close()
		return nil, fs.ErrPermission
	}
	return f, nil
}

var _ fs.FS = (*dataHubEnrollmentDirectory)(nil)
