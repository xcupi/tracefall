package ingest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

type streamFrame struct {
	CompressedBatch []byte               `json:"compressed_batch,omitempty"`
	Batch           *parsers.ParseResult `json:"batch,omitempty"`
	Coverage        *model.ParseCoverage `json:"coverage,omitempty"`
	Error           *workerError         `json:"error,omitempty"`
	Done            bool                 `json:"done,omitempty"`
}

// RunStream preserves synchronous sink backpressure across the worker pipe.
// Unlike Run, it never collects the complete result. Existing process memory,
// deadline, total-output and sandbox bounds apply unchanged.
func (s Subprocess) RunStream(parent context.Context, p parsers.ArtifactParser, root, abs string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	if _, ok := p.(parsers.StreamingParser); !ok {
		return nil, fmt.Errorf("parser %s does not support streaming", p.Name())
	}
	var err error
	abs, err = filepath.Abs(abs)
	if err != nil {
		return nil, err
	}
	if root != "" {
		root, err = filepath.Abs(root)
		if err != nil {
			return nil, err
		}
	}
	if s.Limit != nil {
		release, err := s.Limit.Acquire(parent)
		if err != nil {
			return nil, err
		}
		defer release()
	}
	// Whole-source mode: one absolute deadline and one cumulative output cap.
	// Segmented mode (WithSegmentedStream): the consumer persists every batch
	// durably, so only lack of progress is a failure -- the deadline restarts
	// after each consumed frame and the output cap bounds a single frame run,
	// not the whole source. Cancellation, memory limit, sandbox and the
	// 16 MiB frame bound are unchanged.
	segmented := segmentedStream(parent)
	var ctx context.Context
	var cancel context.CancelFunc
	var stall, ceiling *time.Timer
	var stalled, exceeded atomic.Bool
	if segmented {
		ctx, cancel = context.WithCancel(parent)
		stall = time.AfterFunc(s.timeout(), func() { stalled.Store(true); cancel() })
		ceiling = time.AfterFunc(s.segmentedCeiling(), func() { exceeded.Store(true); cancel() })
		defer stall.Stop()
		defer ceiling.Stop()
	} else {
		ctx, cancel = context.WithTimeout(parent, s.timeout())
	}
	defer cancel()
	req, err := json.Marshal(workerRequest{Parser: p.Name(), Path: abs, Context: pc, Stream: true})
	if err != nil {
		return nil, err
	}
	name, args := s.Exe, []string{"parse-worker"}
	sandboxed := s.Sandbox != "" && root != ""
	if sandboxed {
		name, args = s.Sandbox, sandboxArgs(s.Exe, root)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = workerEnv(s.memoryMB(), sandboxed)
	cmd.Stdin = bytes.NewReader(req)
	var stderr limitedBuffer
	stderr.max = 8 << 10
	cmd.Stderr = &stderr
	configureChild(cmd, s.NoNetwork && !sandboxed)
	cmd.WaitDelay = 3 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, &ProcessFailure{Reason: "could not start worker: " + err.Error()}
	}
	max := s.maxOutput()
	lr := &io.LimitedReader{R: stdout, N: max + 1}
	scan := bufio.NewScanner(lr)
	scan.Buffer(make([]byte, 64<<10), 16<<20)
	var cov *model.ParseCoverage
	done := false
	received, undated := 0, 0
	var readErr error
	var consumerErr error
	for scan.Scan() {
		if done {
			readErr = fmt.Errorf("worker returned data after terminal frame")
			break
		}
		var frame streamFrame
		if err = json.Unmarshal(scan.Bytes(), &frame); err != nil {
			readErr = err
			break
		}
		if frame.CompressedBatch != nil {
			if frame.Batch != nil || frame.Done || frame.Error != nil || frame.Coverage != nil {
				readErr = fmt.Errorf("invalid compressed stream frame")
				break
			}
			z, e := gzip.NewReader(bytes.NewReader(frame.CompressedBatch))
			if e != nil {
				readErr = e
				break
			}
			data, e := io.ReadAll(io.LimitReader(z, (16<<20)+1))
			closeErr := z.Close()
			if e != nil {
				readErr = e
				break
			}
			if closeErr != nil {
				readErr = closeErr
				break
			}
			if len(data) > 16<<20 {
				readErr = fmt.Errorf("decoded stream frame exceeds 16 MiB")
				break
			}
			frame.Batch = &parsers.ParseResult{}
			if e = json.Unmarshal(data, frame.Batch); e != nil {
				readErr = e
				break
			}
		}
		if frame.Batch != nil && !frame.Done && frame.Error == nil && frame.Coverage == nil {
			if len(frame.Batch.Events) != len(frame.Batch.Raw) {
				readErr = fmt.Errorf("stream event/raw count mismatch")
				break
			}
			for i, e := range frame.Batch.Events {
				if e.SourceReference == "" || e.SourceReference != frame.Batch.Raw[i].SourceReference {
					readErr = fmt.Errorf("stream event/raw source reference mismatch")
					break
				}
			}
			if readErr != nil {
				break
			}
			if segmented {
				// The consumer is committing durable work: allow it a longer
				// budget than the worker's silence limit. A wedged commit is
				// still stopped, and the analyst can always cancel.
				stall.Reset(3 * s.timeout())
			}
			if err = sink(*frame.Batch); err != nil {
				consumerErr = err
				readErr = err
				break
			}
			received += len(frame.Batch.Events)
			for _, e := range frame.Batch.Events {
				if e.Timestamp.IsZero() {
					undated++
				}
			}
			if segmented {
				// Durable progress: restart the stall clock and the per-run cap.
				stall.Reset(s.timeout())
				lr.N = max + 1
			}
		} else if frame.Done && frame.Batch == nil {
			done = true
			cov = frame.Coverage
			if frame.Error != nil {
				readErr = &ClassifiedError{Category: frame.Error.Category, Message: frame.Error.Message, Detail: frame.Error.Detail}
			}
		} else {
			readErr = fmt.Errorf("invalid stream frame")
			break
		}
	}
	if readErr == nil {
		readErr = scan.Err()
	}
	overflow := lr.N <= 0
	if readErr != nil || overflow || !done {
		cancel()
	}
	waitErr := cmd.Wait()
	if overflow {
		return cov, &ProcessFailure{Reason: fmt.Sprintf("the result is larger than %d bytes", max), ResultBound: true}
	}
	if ctx.Err() != nil && parent.Err() != nil {
		return cov, parent.Err()
	}
	if stalled.Load() {
		return cov, &ProcessFailure{Reason: fmt.Sprintf("it made no durable progress for %s and was stopped", s.timeout())}
	}
	if exceeded.Load() {
		return cov, &ProcessFailure{Reason: fmt.Sprintf("it ran past the %s safety ceiling for a segmented import and was stopped", s.segmentedCeiling())}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return cov, &ProcessFailure{Reason: fmt.Sprintf("it ran past the %s time limit and was stopped", s.timeout())}
	}
	if readErr != nil {
		var classified *ClassifiedError
		if consumerErr != nil || errors.As(readErr, &classified) {
			return cov, readErr
		}
		return cov, &ProcessFailure{Reason: describeExit(waitErr, stderr.String(), readErr)}
	}
	if waitErr != nil || !done {
		return cov, &ProcessFailure{Reason: describeExit(waitErr, stderr.String(), nil)}
	}
	if cov == nil {
		return nil, &ProcessFailure{Reason: "missing stream coverage"}
	}
	emitted := cov.Mapped
	if cov.EmittedEvents != nil {
		emitted = *cov.EmittedEvents
	}
	// Reconcile physical records separately from emitted events (MFT may
	// emit several events per mapped record). Subtract only after checking
	// nonnegative bounds, so hostile counters cannot wrap an addition.
	if emitted != received || (emitted > 0 && cov.Mapped == 0) || emitted < cov.Mapped || cov.RecordsRead < 0 || cov.Mapped < 0 || cov.Unmapped < 0 || cov.Mapped > cov.RecordsRead || cov.Unmapped != cov.RecordsRead-cov.Mapped || cov.Undated != undated {
		return cov, &ProcessFailure{Reason: "stream coverage does not match received records"}
	}
	if n := cov.Ntfs; n != nil && n.Source != model.NtfsSourceLogFile {
		// The reason classes must account for exactly the unmapped records, and a
		// worker cannot report a failed source as a clean end of stream.
		classes := []int{n.UnmappedNonBase, n.UnmappedNoName, n.UnmappedNoTime, n.UnmappedUndated, n.UnmappedUnsupported}
		sum := 0
		for _, k := range classes {
			if k < 0 || k > cov.Unmapped {
				return cov, &ProcessFailure{Reason: "stream coverage does not match received records"}
			}
			sum += k
		}
		if sum != cov.Unmapped || n.ZeroSlots < 0 || n.FreeMapped < 0 || n.FreeMapped > cov.Mapped || n.AttributeListRecords < 0 || n.NonRecordBytes < 0 {
			return cov, &ProcessFailure{Reason: "stream coverage does not match received records"}
		}
	}
	if cov.Ntfs != nil && cov.Ntfs.Failed {
		return cov, &ProcessFailure{Reason: "worker reported a failed source without an error"}
	}
	if cov.LimitReached || cov.RecordsFailed != 0 || cov.ChunksFailed != 0 {
		d := decideTruncatedTail(cov, abs)
		switch {
		case d.admit:
			// The parser declared that its only loss is the file's final
			// record. Keep the records it did read: the coverage carries the
			// claim, so the source reads as partial everywhere it is shown,
			// and nothing about it reads as a complete read.
			return cov, nil
		case d.claimed:
			// No parser error to preserve: the message is the explanation,
			// so it is also what logs and Error() carry.
			return cov, &ClassifiedError{Category: d.category, Message: d.message}
		}
		return cov, &ProcessFailure{Reason: "worker reported incomplete stream coverage without an error"}
	}
	return cov, nil
}

// categoryCorruptOrTruncated is the analyst-facing category the parse worker
// assigns to damaged evidence. A consistent tail claim that leaves nothing to
// import is exactly that: a truncated source, not a Tracefall fault.
const categoryCorruptOrTruncated = "corrupt_or_truncated"

// tailDecision is what the pipeline decided about an incomplete coverage that
// carries, or does not carry, a parser's truncated-tail claim.
type tailDecision struct {
	claimed  bool   // the parser made a claim at all
	admit    bool   // the claim is consistent and leaves something to keep
	category string // set when the claim is refused
	message  string
}

// decideTruncatedTail decides whether an incomplete stream coverage may still
// be stored as a partial import. The permission is narrow and entirely the
// parser's: only an explicit TruncatedTail admits coverage that reports a
// failed record, and the claim must agree with the counters, with the events
// that arrived and with the file on disk. Every other incomplete coverage is
// refused exactly as before, because a parser that says nothing about a tail
// has not earned the benefit of the doubt.
func decideTruncatedTail(cov *model.ParseCoverage, abs string) tailDecision {
	t := cov.TruncatedTail
	if t == nil {
		return tailDecision{}
	}
	refuse := func(category, message string) tailDecision {
		return tailDecision{claimed: true, category: category, message: message}
	}
	// The claim is only about the file's final record: any other loss means
	// the tail is not the whole story.
	if cov.LimitReached || cov.ChunksFailed != 0 || cov.RecordsFailed != 1 {
		return refuse("internal_error", fmt.Sprintf("the parser reported a truncated tail together with other losses (limit_reached=%t chunks_failed=%d records_failed=%d), so the tail is not the only failure", cov.LimitReached, cov.ChunksFailed, cov.RecordsFailed))
	}
	// The claim's record count must be the count the parser actually read,
	// which the reconciliation above already tied to the received events.
	if t.Records != cov.RecordsRead || t.Records < 0 {
		return refuse("internal_error", fmt.Sprintf("the parser reported a truncated tail after %d records claimed, %d read", t.Records, cov.RecordsRead))
	}
	if t.StartOffset <= 0 || t.BytesUnread <= 0 {
		return refuse("internal_error", fmt.Sprintf("the parser reported a truncated tail at offset %d with %d unread bytes, which does not describe a tail", t.StartOffset, t.BytesUnread))
	}
	st, err := os.Stat(abs)
	if err != nil {
		return refuse("internal_error", "the parser reported a truncated tail, but the file could not be measured to check it: "+err.Error())
	}
	// Subtraction, not addition: a hostile claim must not be able to wrap.
	if t.StartOffset >= st.Size() || t.BytesUnread > st.Size()-t.StartOffset {
		return refuse("internal_error", fmt.Sprintf("the parser reported a truncated tail at offset %d with %d unread bytes, but the file is %d bytes", t.StartOffset, t.BytesUnread, st.Size()))
	}
	// A file cut inside its first record has nothing to import. Storing it as
	// an imported source with zero events would read as evidence of no
	// activity, so it stays a failure -- but a specific one.
	if t.Records == 0 {
		return refuse(categoryCorruptOrTruncated, fmt.Sprintf("The source ends inside its first record, so no complete record could be imported: %d bytes at offset %d could not be read. This is a truncated source, not an empty one.", t.BytesUnread, t.StartOffset))
	}
	return tailDecision{claimed: true, admit: true}
}
