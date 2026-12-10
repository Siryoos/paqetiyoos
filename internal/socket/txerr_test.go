package socket

import (
	"errors"
	"testing"
)

func TestTxQueueFullIsLossNotFatal(t *testing.T) {
	full := errors.New("send: No buffer space available")
	calls := 0
	// transient: succeeds on 3rd attempt
	if err := writeBackpressure(func() error {
		calls++
		if calls < 3 {
			return full
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// persistent: dropped, no error surfaced
	d0 := TxDropped.Load()
	if err := writeBackpressure(func() error { return full }); err != nil {
		t.Fatalf("persistent full queue must be a drop, got %v", err)
	}
	if TxDropped.Load() != d0+1 {
		t.Fatal("drop not counted")
	}
	// real errors still propagate
	bad := errors.New("send: Network is down")
	if err := writeBackpressure(func() error { return bad }); !errors.Is(err, bad) {
		t.Fatalf("real error swallowed: %v", err)
	}
	if isTxQueueFull(nil) || isTxQueueFull(bad) {
		t.Fatal("misclassified")
	}
}
