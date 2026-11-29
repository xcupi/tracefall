package mssqlxe

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
)

// DumpNativeXEL writes a native read of path as reader-protocol v1 JSONL
// (header, events, final) to w. On a failed read no final row is written, so
// a consumer can never mistake partial output for a complete reading.
func DumpNativeXEL(ctx context.Context, path string, w io.Writer) error {
	path, err := cleanPath(path, false)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	defer bw.Flush()
	head, _ := json.Marshal(map[string]any{"kind": "header", "schema": 1, "reader": xelNativeReader, "checksum": true, "source_sha256": fmt.Sprintf("%x", h.Sum(nil)), "source_size": strconv.FormatInt(st.Size(), 10)})
	bw.Write(append(head, '\n'))
	stats, err := readNativeXEL(ctx, f, st.Size(), func(r *xelRow) error {
		_, err := bw.Write(append(r.protocolJSON(), '\n'))
		return err
	})
	if err != nil {
		return err
	}
	fin, _ := json.Marshal(map[string]any{"kind": "final", "status": "complete", "records": stats.Events, "buffers": stats.Buffers, "metadata_buffers": stats.MetadataBuffers, "event_buffers": stats.EventBuffers, "checksum_verified_buffers": stats.ChecksumVerified, "checksum_scope": "last <=1024 bytes of each buffer", "unmapped_values": stats.UnmappedValues, "file_guid": stats.FileGUID, "session_guid": stats.Session})
	_, err = bw.Write(append(fin, '\n'))
	if err != nil {
		return err
	}
	return bw.Flush()
}
