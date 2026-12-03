package sink

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// File writes records to local files, in goreplay's --output-file layout:
//
//	file:///abs/path.gor[?append=1&size-limit=32MB&queue-limit=0&flush-interval=1s]
//
// Naming. Without append, records go to numbered chunks next to the named path, never
// to the path itself, named as goreplay's FileOutput.filename() names them: the index
// goes before filepath.Ext of the path. cap.gor is written as cap_0.gor, then
// cap_1.gor, ...; cap.gor.gz (whose Ext is .gz) as cap.gor_0.gz, cap.gor_1.gz, ...
// Numbering continues after the highest chunk already present, so a restarted
// capture never truncates an earlier run's chunks. With append=1 the one file at the
// exact path is written, truncated first and never rotated (gor's
// --output-file-append). A name ending in .gz is gzip-compressed, chunk by chunk.
//
// Rotation. A new chunk starts before a record would take the current one past
// size-limit (default 32MB, counted in bytes before compression), or once it holds
// queue-limit records (default 0, off; gor's default is 256). A chunk always takes at
// least one record, so a record larger than size-limit gets a chunk of its own.
//
// Writing. Records are buffered and written to the file every flush-interval
// (default 1s) and on rotation; Close flushes, fsyncs and closes the current file.
//
// Files. The first file is created when the output is opened, before any record
// arrives, so a bad path fails before capture starts (and a run that captures nothing
// leaves an empty first chunk). Files are created with mode 0660; directories are not
// created.
//
// Only regular files. The file sink must not become a way round the stdout sink's
// --allow-stdout-output guard, so a path under /dev, /proc or /sys is refused by
// name (after cleaning), and at open any target that is not a regular file (a FIFO, a
// device) or that is the process's own stdout or stderr is refused. The name check
// cannot see through symlinks; the open-time check does, since it looks at the file
// the path resolves to.
type File struct{}

func init() { RegisterDriver(File{}) }

const (
	fileScheme           = "file"
	defaultSizeLimit     = 32 << 20
	defaultFlushInterval = time.Second
	fileBufferSize       = 64 << 10
)

// Scheme implements Driver.
func (File) Scheme() string { return fileScheme }

// Usage implements Usager.
func (File) Usage() string { return "file:///abs/path.gor[?param=value&...]" }

// Params implements Driver.
func (File) Params() []ParamSpec {
	return []ParamSpec{
		{Name: "append", Validate: validateBool,
			Help: "1: write the one file at the exact path, truncated first, never rotated (default 0: numbered chunks <stem>_0<ext>, <stem>_1<ext>, ...)"},
		{Name: "size-limit", Validate: validateSize,
			Help: "start a new chunk before one would exceed this size, in bytes before compression; KB, MB or GB suffix; 0 = no limit (default 32MB)"},
		{Name: "queue-limit", Validate: validateNonNegative,
			Help: "start a new chunk after this many records; 0 = no limit (default 0; gor's is 256)"},
		{Name: "flush-interval", Validate: validatePositiveDuration,
			Help: "how often buffered records are written to the file (default 1s)"},
	}
}

// errSpecialPath refuses paths that would reach the process's stdout or a device,
// bypassing the stdout sink's --allow-stdout-output guard (file:///dev/stdout).
var errSpecialPath = errors.New("sink file: path under /dev, /proc or /sys is not allowed; use the stdout sink with --allow-stdout-output")

// CheckURL implements URLChecker: the path must be an absolute file path, with no
// host (file://name parses "name" as a host, not a path), and, once cleaned, not
// under /dev, /proc or /sys.
func (File) CheckURL(u OutputURL, _ Options) error {
	switch {
	case len(u.Hosts) > 0 || u.Path == "":
		return errors.New("sink file: path must be file:///abs/path")
	case !filepath.IsAbs(u.Path):
		return errors.New("sink file: path must be absolute")
	case strings.HasSuffix(u.Path, "/"):
		return errors.New("sink file: path must name a file, not a directory")
	}
	clean := filepath.Clean(u.Path)
	if !filepath.IsAbs(clean) {
		return errors.New("sink file: path must be absolute")
	}
	for _, dir := range []string{"/dev", "/proc", "/sys"} {
		if clean == dir || strings.HasPrefix(clean, dir+"/") {
			return errSpecialPath
		}
	}
	return nil
}

// Open implements Driver. It opens the first file, so a missing directory or a
// permission problem fails here, before any capture starts.
func (d File) Open(_ context.Context, u OutputURL, enc Encoder, opts Options) (Sink, error) {
	if err := d.CheckURL(u, opts); err != nil {
		return nil, err
	}
	s := &fileSink{
		enc:       enc,
		path:      filepath.Clean(u.Path),
		sizeLimit: defaultSizeLimit,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
	interval := defaultFlushInterval
	var err error
	if v, ok := u.Params["append"]; ok {
		if s.append, err = strconv.ParseBool(v); err != nil {
			return nil, errors.New("sink file: append: must be a boolean (1, 0, true, false)")
		}
	}
	if v, ok := u.Params["size-limit"]; ok {
		if s.sizeLimit, err = parseSize(v); err != nil {
			return nil, fmt.Errorf("sink file: size-limit: %w", err)
		}
	}
	if v, ok := u.Params["queue-limit"]; ok {
		if s.queueLimit, err = parseNonNegative(v); err != nil {
			return nil, fmt.Errorf("sink file: queue-limit: %w", err)
		}
	}
	if v, ok := u.Params["flush-interval"]; ok {
		if interval, err = parsePositiveDuration(v); err != nil {
			return nil, fmt.Errorf("sink file: flush-interval: %w", err)
		}
	}
	s.gzip = strings.HasSuffix(s.path, ".gz")
	s.stem, s.ext = chunkStemExt(s.path)
	if !s.append {
		s.next = nextChunkIndex(s.stem, s.ext)
	}
	if err := s.openChunkLocked(); err != nil {
		return nil, err
	}
	go s.flushLoop(interval)
	return s, nil
}

// fileSink is the File driver's Sink. Write and the periodic flush share mu.
type fileSink struct {
	enc        Encoder
	path       string // as given (cleaned): the file itself with append, else the chunk name template
	append     bool
	gzip       bool
	stem, ext  string // chunk name parts: <stem>_<N><ext>
	sizeLimit  int64  // 0 = none
	queueLimit int    // 0 = none

	mu     sync.Mutex
	next   int           // index of the next chunk to open
	f      *os.File      // current file; nil after a failed rotation or Close
	bw     *bufio.Writer // buffers writes to f
	zw     *gzip.Writer  // compresses into bw, when gzip
	size   int64         // bytes (before compression) written to the current file
	count  int           // records written to the current file
	dirty  bool          // written since the last flush
	closed bool

	stopOnce sync.Once
	stop     chan struct{} // closed by Close, ends flushLoop
	done     chan struct{} // closed when flushLoop returns
}

// Write implements Sink. It keeps only the encoded bytes, never r.
func (s *fileSink) Write(_ context.Context, r record.Record) error {
	b, err := s.enc.Encode(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("sink file: write after close")
	}
	if s.f != nil && s.needsRotation(len(b)) {
		if err := s.closeChunkLocked(); err != nil {
			return err
		}
	}
	if s.f == nil {
		if err := s.openChunkLocked(); err != nil {
			return err
		}
	}
	var w io.Writer = s.bw
	if s.zw != nil {
		w = s.zw
	}
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("sink file: write: %w", err)
	}
	s.size += int64(len(b))
	s.count++
	s.dirty = true
	return nil
}

// needsRotation reports whether a record of n bytes must start a new chunk. The
// current chunk always takes at least one record, so a record larger than size-limit
// gets a chunk of its own.
func (s *fileSink) needsRotation(n int) bool {
	if s.append || s.count == 0 {
		return false
	}
	return s.queueLimit > 0 && s.count >= s.queueLimit ||
		s.sizeLimit > 0 && s.size+int64(n) > s.sizeLimit
}

// Close implements Sink: it flushes, fsyncs and closes the current file.
func (s *fileSink) Close(context.Context) error {
	s.stopOnce.Do(func() { close(s.stop) })
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.f == nil {
		return nil
	}
	return s.closeChunkLocked()
}

// openChunkLocked opens the next file: the path itself with append, else the next
// numbered chunk.
func (s *fileSink) openChunkLocked() error {
	name := s.path
	if !s.append {
		name = s.stem + "_" + strconv.Itoa(s.next) + s.ext
	}
	f, err := openRegular(name)
	if err != nil {
		return err
	}
	if !s.append {
		s.next++
	}
	s.f = f
	s.bw = bufio.NewWriterSize(f, fileBufferSize)
	s.zw = nil
	if s.gzip {
		s.zw = gzip.NewWriter(s.bw)
	}
	s.size, s.count, s.dirty = 0, 0, false
	return nil
}

// openRegular creates or truncates name for writing, refusing anything that is not a
// regular file: a FIFO, a device, or a symlink to one (CheckURL's /dev, /proc, /sys
// refusal sees only the name). An existing target is checked before opening, so a
// FIFO is never opened (that would block until a reader appeared) or truncated; the
// opened file is checked again, non-blocking, in case the target changed in between.
// A regular file that is this process's stdout or stderr (stdout redirected to a
// file, reached through a symlink) is refused too.
func openRegular(name string) (*os.File, error) {
	if fi, err := os.Stat(name); err == nil {
		if err := checkRegular(name, fi); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NONBLOCK, 0o660)
	if err != nil {
		return nil, fmt.Errorf("sink file: %w", err)
	}
	fi, err := f.Stat()
	if err == nil {
		err = checkRegular(name, fi)
	} else {
		err = fmt.Errorf("sink file: %w", err)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func checkRegular(name string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("sink file: %s is not a regular file", name)
	}
	for _, std := range []*os.File{os.Stdout, os.Stderr} {
		if sfi, err := std.Stat(); err == nil && os.SameFile(fi, sfi) {
			return fmt.Errorf("sink file: %s is the process's stdout or stderr; use the stdout sink with --allow-stdout-output", name)
		}
	}
	return nil
}

// closeChunkLocked finishes the current file: ends the gzip stream, flushes, fsyncs
// and closes it. The file is released even on error.
func (s *fileSink) closeChunkLocked() error {
	var errs []error
	if s.zw != nil {
		errs = append(errs, s.zw.Close())
	}
	errs = append(errs, s.bw.Flush(), s.f.Sync(), s.f.Close())
	s.f, s.bw, s.zw = nil, nil, nil
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("sink file: %w", err)
	}
	return nil
}

// flushLoop writes buffered records to the current file every interval until Close.
func (s *fileSink) flushLoop(every time.Duration) {
	defer close(s.done)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.mu.Lock()
			if s.f != nil && s.dirty {
				// An error sticks in the writer and is returned by the next Write or Close.
				if s.zw != nil {
					_ = s.zw.Flush()
				}
				_ = s.bw.Flush()
				s.dirty = false
			}
			s.mu.Unlock()
		}
	}
}

// chunkStemExt splits path into the parts chunk names are built from, as goreplay's
// setFileIndex does: "cap.gor" → ("cap", ".gor"), "cap.gor.gz" → ("cap.gor", ".gz"),
// "cap" → ("cap", "").
func chunkStemExt(path string) (stem, ext string) {
	ext = filepath.Ext(path)
	return strings.TrimSuffix(path, ext), ext
}

// nextChunkIndex returns one more than the highest N of the <stem>_<N><ext> files
// already present, or 0 if there are none.
func nextChunkIndex(stem, ext string) int {
	entries, err := os.ReadDir(filepath.Dir(stem))
	if err != nil {
		return 0 // opening the chunk reports the problem
	}
	prefix := filepath.Base(stem) + "_"
	next := 0
	for _, e := range entries {
		num, ok := strings.CutPrefix(e.Name(), prefix)
		if !ok {
			continue
		}
		if num, ok = strings.CutSuffix(num, ext); !ok || num == "" || strings.Trim(num, "0123456789") != "" {
			continue
		}
		if n, err := strconv.Atoi(num); err == nil && n >= next {
			next = n + 1
		}
	}
	return next
}

var (
	errBool     = errors.New("must be a boolean (1, 0, true, false)")
	errSize     = errors.New("must be a byte count with an optional KB, MB or GB suffix")
	errNonNeg   = errors.New("must be a non-negative integer")
	errDuration = errors.New("must be a positive duration such as 1s")
)

func validateBool(v string) error {
	if _, err := strconv.ParseBool(v); err != nil {
		return errBool
	}
	return nil
}

func validateSize(v string) error { _, err := parseSize(v); return err }

func validateNonNegative(v string) error { _, err := parseNonNegative(v); return err }

func validatePositiveDuration(v string) error { _, err := parsePositiveDuration(v); return err }

// parseSize parses a byte count with an optional, case-insensitive KB, MB or GB
// suffix (powers of 1024, as gor's size flags).
func parseSize(v string) (int64, error) {
	mult := int64(1)
	upper := strings.ToUpper(v)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}} {
		if n, ok := strings.CutSuffix(upper, u.suffix); ok {
			upper, mult = n, u.mult
			break
		}
	}
	if upper == "" || strings.Trim(upper, "0123456789") != "" {
		return 0, errSize
	}
	n, err := strconv.ParseInt(upper, 10, 64)
	if err != nil || n > (1<<62)/mult {
		return 0, errSize
	}
	return n * mult, nil
}

func parseNonNegative(v string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, errNonNeg
	}
	return n, nil
}

func parsePositiveDuration(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, errDuration
	}
	return d, nil
}
