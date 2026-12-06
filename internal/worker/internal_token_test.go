package worker

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Mininglamp-OSS/octo-smart-summary/internal/config"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/model"
)

func TestInternalCallersAttachInternalToken(t *testing.T) {
	const wantToken = "test-worker-internal-token"

	var (
		mu       sync.Mutex
		gotToken string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		mu.Lock()
		gotToken = r.Header.Get("X-Internal-Token")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	readGot := func() string {
		mu.Lock()
		defer mu.Unlock()
		tok := gotToken
		gotToken = ""
		return tok
	}

	t.Run("Processor.sendCallback sends X-Internal-Token", func(t *testing.T) {
		p := &Processor{
			cfg: &config.Config{
				WorkerCallbackURL: srv.URL + "/internal/task-event",
				InternalToken:     wantToken,
			},
		}
		p.sendCallback(model.TaskEvent{TaskID: 1, Status: model.StatusCompleted})
		if got := readGot(); got != wantToken {
			t.Fatalf("sendCallback X-Internal-Token = %q, want %q", got, wantToken)
		}
	})

	t.Run("schedulerTriggerWorker sends explicit X-Internal-Token", func(t *testing.T) {
		schedulerTriggerWorker(srv.URL+"/internal/worker-trigger", model.WorkerTriggerRequest{
			Type:   "personal_summary",
			TaskID: 2,
		}, wantToken)
		if got := readGot(); got != wantToken {
			t.Fatalf("schedulerTriggerWorker X-Internal-Token = %q, want %q", got, wantToken)
		}
	})

	t.Run("summaryStreamSender sends EffectiveInternalToken", func(t *testing.T) {
		cfg := &config.Config{
			WorkerCallbackURL: srv.URL + "/internal/task-event",
			InternalToken:     wantToken,
		}
		sender := newSummaryStreamSender(context.Background(), cfg, 3, "u1", "personal", "run-1")
		sender.Close()
		if got := readGot(); got != wantToken {
			t.Fatalf("summaryStreamSender X-Internal-Token = %q, want %q", got, wantToken)
		}
	})
}
