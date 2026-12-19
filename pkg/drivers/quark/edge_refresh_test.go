package quark

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/yinzhenyu/qrypt/pkg/drive"
)

// TestDriverReadRefreshesURLAfterUnreachableEdge covers the case that freezes a
// player: the signed CDN host is unreachable from this network. Replaying the
// same URL keeps dialing the dead edge, so the read must re-sign once and land
// on a fresh URL instead of burning the retry budget.
func TestDriverReadRefreshesURLAfterUnreachableEdge(t *testing.T) {
	const payloadSize = 64 << 10
	payload := bytes.Repeat([]byte("x"), payloadSize)
	var urlCalls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		url := "https://fresh.quark.cn/file.bin"
		if urlCalls.Add(1) == 1 {
			url = "https://stale.quark.cn/file.bin"
		}
		writeJSON(t, w, map[string]any{
			"status": 200,
			"code":   0,
			"data":   []map[string]any{{"download_url": url}},
		})
	}))
	defer api.Close()

	driver := New("k=v", Options{BaseURL: api.URL, V2URL: api.URL})
	driver.cl.downloadClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "stale.quark.cn" {
			return nil, errors.New("connection refused")
		}
		if req.URL.Host != "fresh.quark.cn" {
			t.Fatal("unexpected endpoint")
		}
		return &http.Response{StatusCode: http.StatusPartialContent, Header: http.Header{"Content-Range": {"bytes 0-65535/65536"}}, Request: req, Body: io.NopCloser(bytes.NewReader(payload))}, nil
	})
	rc, err := driver.Read(context.Background(), drive.Entry{ID: "fid-refresh", Name: "file.bin", Size: payloadSize}, 0, payloadSize)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !bytes.Equal(data, payload) {
		t.Fatalf("body = %d bytes, want %d", len(data), payloadSize)
	}
	if got := urlCalls.Load(); got != 2 {
		t.Fatalf("download URL calls = %d, want a refresh after the unreachable edge", got)
	}
}
