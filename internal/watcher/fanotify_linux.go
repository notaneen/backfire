//go:build linux

// Package watcher monitors bait files on Linux using fanotify.
// When supported by the kernel, it uses FAN_OPEN_PERM to hold the opening
// process inside open() until the classifier returns a verdict. Otherwise
// it falls back to asynchronous FAN_OPEN notifications.
package watcher

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	fanClassNotif   = 0x00000000
	fanClassContent = 0x00000004
	fanCloexec      = 0x00000001
	fanNonblock     = 0x00000002

	fanMarkAdd = 0x00000001

	fanModify     = 0x00000002
	fanCloseWrite = 0x00000008
	fanOpen       = 0x00000020
	fanOpenPerm   = 0x00010000

	fanAllow = 0x01
	fanDeny  = 0x02

	atFDCWD = -100
)

type fanotifyEventMetadata struct {
	EventLen    uint32
	Vers        uint8
	Reserved    uint8
	MetadataLen uint16
	Mask        uint64
	Fd          int32
	Pid         int32
}

type fanotifyResponse struct {
	Fd       int32
	Response uint32
}

// Event represents a single access to a watched bait file.
type Event struct {
	PID     uint32
	Path    string
	BaitID  string
	Held    bool
	IsWrite bool
	At      time.Time
}

// Decision tells the watcher whether to allow or deny a held open().
type Decision int

const (
	Allow Decision = iota
	Deny
)

// FileID uniquely identifies an inode across renames and hard links.
type FileID struct {
	Dev uint64
	Ino uint64
}

// Watcher wraps a Linux fanotify file descriptor and dispatches bait events.
type Watcher struct {
	fd       int
	permMode bool
	mu       sync.RWMutex
	targets  map[FileID]struct {
		ID   string
		Path string
	}
}

// New initializes a fanotify watcher, preferring FAN_CLASS_CONTENT (for
// synchronous FAN_OPEN_PERM holds) and falling back to FAN_CLASS_NOTIF.
func New() (*Watcher, error) {
	fd, err := fanotifyInit(fanClassContent|fanCloexec, syscall.O_RDONLY|syscall.O_LARGEFILE)
	perm := true
	if err != nil {
		// Fall back to notification-only mode if FAN_CLASS_CONTENT is unavailable.
		fd, err = fanotifyInit(fanClassNotif|fanCloexec, syscall.O_RDONLY|syscall.O_LARGEFILE)
		perm = false
		if err != nil {
			return nil, fmt.Errorf("fanotify_init: %w", err)
		}
	}
	return &Watcher{
		fd:       fd,
		permMode: perm,
		targets: make(map[FileID]struct {
			ID   string
			Path string
		}),
	}, nil
}

// PermMode reports whether synchronous FAN_OPEN_PERM holding is active.
func (w *Watcher) PermMode() bool {
	return w.permMode
}

// Add registers a bait file path with fanotify by its underlying inode.
func (w *Watcher) Add(baitID, path string) error {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return fmt.Errorf("lstat %s: %w", path, err)
	}
	mask := uint64(fanOpen | fanModify | fanCloseWrite)
	if w.permMode {
		mask = uint64(fanOpenPerm | fanModify | fanCloseWrite)
	}
	if err := fanotifyMark(w.fd, fanMarkAdd, mask, atFDCWD, path); err != nil {
		return fmt.Errorf("fanotify_mark %s: %w", path, err)
	}
	w.mu.Lock()
	w.targets[FileID{Dev: st.Dev, Ino: st.Ino}] = struct {
		ID   string
		Path string
	}{ID: baitID, Path: path}
	w.mu.Unlock()
	return nil
}

// Run reads fanotify events until ctx is cancelled, invoking handler for each
// matched bait access.
func (w *Watcher) Run(ctx context.Context, handler func(Event) Decision) error {
	buf := make([]byte, 8192)
	selfPID := uint32(os.Getpid())

	go func() {
		<-ctx.Done()
		_ = syscall.Close(w.fd)
	}()

	for {
		n, err := syscall.Read(w.fd, buf)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("fanotify read: %w", err)
		}
		offset := 0
		for offset+int(unsafe.Sizeof(fanotifyEventMetadata{})) <= n {
			meta := (*fanotifyEventMetadata)(unsafe.Pointer(&buf[offset]))
			if meta.EventLen == 0 {
				break
			}
			w.handleMeta(meta, selfPID, handler)
			offset += int(meta.EventLen)
		}
	}
}

func (w *Watcher) handleMeta(meta *fanotifyEventMetadata, selfPID uint32, handler func(Event) Decision) {
	if meta.Fd < 0 {
		return
	}
	defer syscall.Close(int(meta.Fd))

	isPerm := (meta.Mask & fanOpenPerm) != 0
	respond := func(d Decision) {
		if !isPerm {
			return
		}
		resp := fanotifyResponse{Fd: meta.Fd, Response: fanAllow}
		if d == Deny {
			resp.Response = fanDeny
		}
		var b [8]byte
		binary.LittleEndian.PutUint32(b[0:4], uint32(resp.Fd))
		binary.LittleEndian.PutUint32(b[4:8], resp.Response)
		_, _ = syscall.Write(w.fd, b[:])
	}

	if uint32(meta.Pid) == selfPID {
		respond(Allow)
		return
	}

	var st syscall.Stat_t
	if err := syscall.Fstat(int(meta.Fd), &st); err != nil {
		respond(Allow)
		return
	}

	w.mu.RLock()
	target, ok := w.targets[FileID{Dev: st.Dev, Ino: st.Ino}]
	w.mu.RUnlock()
	if !ok {
		respond(Allow)
		return
	}

	ev := Event{
		PID:     uint32(meta.Pid),
		Path:    target.Path,
		BaitID:  target.ID,
		Held:    isPerm,
		IsWrite: (meta.Mask & (fanModify | fanCloseWrite)) != 0,
		At:      time.Now().UTC(),
	}
	dec := handler(ev)
	respond(dec)
}

func fanotifyInit(flags, eventFlags uint) (int, error) {
	r1, _, errno := syscall.Syscall(sysFanotifyInit, uintptr(flags), uintptr(eventFlags), 0)
	if errno != 0 {
		return -1, errno
	}
	return int(r1), nil
}

func fanotifyMark(fd int, flags uint, mask uint64, dirfd int, path string) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(
		sysFanotifyMark,
		uintptr(fd),
		uintptr(flags),
		uintptr(mask),
		uintptr(dirfd),
		uintptr(unsafe.Pointer(p)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
