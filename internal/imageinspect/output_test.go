package imageinspect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOutputFreshSafeNoOverwrite(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "new")
	out, err := NewOutput(target)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, name := range []string{"../escape", "/absolute", "a/b", `a\b`, ".", "..", ""} {
		if f, e := out.Create(name); e == nil {
			f.Close()
			t.Fatalf("accepted %q", name)
		}
	}
	f, err := out.Create("file.bin")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if f, e := out.Create("file.bin"); e == nil {
		f.Close()
		t.Fatal("overwrite")
	}
	if x, e := NewOutput(target); e == nil {
		x.Close()
		t.Fatal("existing target accepted")
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if x, e := NewOutput(filepath.Join(base, "link", "bad")); e == nil {
		x.Close()
		t.Fatal("symlink parent accepted")
	}
	if err := os.Symlink(filepath.Join(outside, "victim"), filepath.Join(target, "link.bin")); err != nil {
		t.Fatal(err)
	}
	if f, e := out.Create("link.bin"); e == nil {
		f.Close()
		t.Fatal("symlink file accepted")
	}
}
