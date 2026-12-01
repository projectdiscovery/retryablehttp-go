package retryablehttp

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestSetBodyStreamShorterThanSize(t *testing.T) {
	req, err := NewRequest("POST", "http://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	err = req.SetBodyStream(strings.NewReader("abc"), 10)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want %v", err, io.ErrUnexpectedEOF)
	}
}

func TestSetBodyStreamLongerThanSize(t *testing.T) {
	req, err := NewRequest("POST", "http://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.SetBodyStream(strings.NewReader("abcdef"), 3); err != nil {
		t.Fatal(err)
	}
	if req.ContentLength != 3 {
		t.Errorf("ContentLength = %d, want 3", req.ContentLength)
	}
	body, err := req.BodyBytes()
	if err != nil || string(body) != "abc" {
		t.Errorf("body = %q, %v, want abc", body, err)
	}
}
