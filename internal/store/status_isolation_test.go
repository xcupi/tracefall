//go:build linux

package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestStatusIsolationCommittedReadDuringSourceWrite(t *testing.T) {
	s, err := OpenStatusIsolated(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	seedCase(t, s, "case")
	now := time.Now().UTC()
	if err := s.CreatePipelineJob(newJob("job", "case", now)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.ClaimNextPipelineJob(now); err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	stage := model.StageImport
	if err := s.UpdatePipelineJob("job", JobUpdate{Stage: &stage}, now); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		finished <- s.WithSourceTransaction(context.Background(), func(v *Store) error {
			if _, err := v.sourceTx.Exec("UPDATE pipeline_jobs SET status='succeeded' WHERE id='job'"); err != nil {
				return err
			}
			close(entered)
			<-release
			return errors.New("synthetic rollback")
		})
	}()
	<-entered
	defer func() {
		close(release)
		if err := <-finished; err == nil {
			t.Error("rollback unexpectedly committed")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	reader := s.StatusReadView(ctx)
	started := time.Now()
	type result struct {
		job model.PipelineJob
		err error
	}
	got := make(chan result, 1)
	go func() { j, e := reader.GetPipelineJob("job"); got <- result{j, e} }()
	var j model.PipelineJob
	select {
	case r := <-got:
		j, err = r.job, r.err
	case <-ctx.Done():
		t.Fatal("status read blocked behind source transaction")
	}
	if err != nil || j.Status != model.JobRunning || j.Stage != model.StageImport {
		t.Fatalf("committed status %+v %v", j, err)
	}
	if _, err := reader.GetCase("case"); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ListPipelineJobs("case"); err != nil {
		t.Fatal(err)
	}
	t.Logf("committed read during write: %s writer pool=%+v", time.Since(started), s.db.Stats())
	if s.db.Stats().MaxOpenConnections != 1 {
		t.Fatal("writer pool widened")
	}
	if _, err := reader.db.Exec("UPDATE pipeline_jobs SET status='succeeded'"); err == nil {
		t.Fatal("reader permits writes")
	}
}
