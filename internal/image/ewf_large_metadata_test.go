package image

import (
	"encoding/json"
	"os"
	"testing"
)

// Opt-in validation of large E01 acquisitions. openEWF reads descriptors and
// metadata, not sectors payloads; chunkLocation is arithmetic only. Never call
// ReadAt/chunkData here: this is deliberately not ingestion or an independent
// verification of the acquired media hashes.
//
// The geometry and the stored hashes describe one specific acquisition and
// live outside this repository, in the JSON file named by
// TRACEFALL_EWF_METADATA_MANIFEST:
//
//	[{"label":"HOST-A","path":"/evidence/HOST-A/Disk Image/disk.E01",
//	  "md5":"…","sha1":"…","file_size":0,"sectors":0,"chunks":0,"tables":0}]
//
// MD5 and SHA-1 are the values the acquisition tool recorded in the E01
// metadata; they are compared, not recomputed from the payload.
type ewfCase struct {
	Label    string `json:"label"`
	Path     string `json:"path"`
	MD5      string `json:"md5"`
	SHA1     string `json:"sha1"`
	FileSize int64  `json:"file_size"`
	Sectors  int64  `json:"sectors"`
	Chunks   int64  `json:"chunks"`
	Tables   int    `json:"tables"`
}

func TestEWF_LargeRealImagesMetadataOnly(t *testing.T) {
	manifest := os.Getenv("TRACEFALL_EWF_METADATA_MANIFEST")
	if manifest == "" {
		t.Skip("set TRACEFALL_EWF_METADATA_MANIFEST to a JSON manifest of large E01 acquisitions")
	}
	b, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	var cases []ewfCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatalf("manifest %s: %v", manifest, err)
	}
	if len(cases) == 0 {
		t.Fatalf("manifest %s names no acquisitions", manifest)
	}
	for i, tc := range cases {
		if tc.Label == "" || tc.Path == "" || tc.MD5 == "" || tc.SHA1 == "" ||
			tc.FileSize <= 0 || tc.Sectors <= 0 || tc.Chunks <= 0 || tc.Tables <= 0 {
			t.Fatalf("manifest entry %d is incomplete: %+v", i, tc)
		}
	}
	for _, tc := range cases {
		t.Run(tc.Label, func(t *testing.T) {
			img, err := openEWF([]string{tc.Path})
			if err != nil {
				t.Fatal(err)
			}
			defer img.Close()
			e := img.(*ewfImage)
			info := img.Info()
			if e.fileSizes[0] != tc.FileSize || img.Size() != tc.Sectors*512 || e.nChunks != tc.Chunks || len(e.tables) != tc.Tables || e.chunkSize != 32768 {
				t.Fatalf("unexpected geometry: file=%d info=%+v chunks=%d tables=%d chunkSize=%d", e.fileSizes[0], info, e.nChunks, len(e.tables), e.chunkSize)
			}
			if info.StoredMD5 != tc.MD5 || info.StoredSHA1 != tc.SHA1 || info.SectorSize != 512 || info.Segments != 1 {
				t.Fatalf("metadata does not match acquisition report: %+v", info)
			}
			var largeBases, largeLocations int64
			var previousEnd int64
			for ti, table := range e.tables {
				if table.base > 1<<31 {
					largeBases++
				}
				for j, v := range table.entries {
					idx := e.starts[ti] + int64(j)
					seg, off, length, compressed, err := e.chunkLocation(idx)
					if err != nil {
						t.Fatalf("chunk %d: %v", idx, err)
					}
					want := table.base + uint64(v&0x7fffffff)
					if seg != 0 || uint64(off) != want || length <= 0 || length > maxEWFChunkBytes+4 || off < previousEnd || off+length > tc.FileSize || compressed != (v&0x80000000 != 0) {
						t.Fatalf("chunk %d: invalid location seg=%d off=%d length=%d compressed=%v", idx, seg, off, length, compressed)
					}
					previousEnd = off + length
					if off > 1<<31 {
						largeLocations++
					}
				}
			}
			if largeBases == 0 || largeLocations == 0 {
				t.Fatal("did not exercise offsets above 2 GiB")
			}
			t.Logf("file=%d logical=%d chunks=%d tables=%d tables_with_base_above_2GiB=%d chunks_above_2GiB=%d; payloads not read; stored hashes match report (not recomputed)", tc.FileSize, img.Size(), e.nChunks, len(e.tables), largeBases, largeLocations)
		})
	}
}
