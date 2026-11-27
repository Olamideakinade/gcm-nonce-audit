package main

import (
	"bufio"
	"strings"
	"testing"
)

func TestRunAuditNoCollisions(t *testing.T) {
	input := `
	key1,000000000000000000000001,aabbcc
	key1,000000000000000000000002,ddeeff
	`
	reader := bufio.NewReader(strings.NewReader(input))
	collisions, err := RunAudit(reader)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(collisions) != 0 {
		t.Errorf("expected 0 collisions, got %d", len(collisions))
	}
}

func TestRunAuditWithCollisions(t *testing.T) {
	input := `
	key1,000000000000000000000001,aabbcc
	key1,000000000000000000000001,ddeeff
	`
	reader := bufio.NewReader(strings.NewReader(input))
	collisions, err := RunAudit(reader)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(collisions) != 1 {
		t.Errorf("expected 1 collision group, got %d", len(collisions))
	}
}

func TestParseLineInvalidHex(t *testing.T) {
	line := "key1,not-hex-nonce,ciphertext"
	_, err := parseLine(line, 1)
	if err == nil {
		t.Errorf("expected error for invalid hex nonce, got nil")
	}
}
