package main

import (
	"bufio"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
)

type AuditRecord struct {
	LineNumber int
	KeyID      string
	Nonce      string
	Ciphertext string
}

func parseLine(line string, lineNum int) (*AuditRecord, error) {
	parts := strings.Split(strings.TrimSpace(line), ",")
	if len(parts) < 3 {
		return nil, fmt.Errorf("insufficient fields")
	}

	keyID := strings.TrimSpace(parts[0])
	nonce := strings.TrimSpace(parts[1])
	ciphertext := strings.TrimSpace(parts[2])

	if _, err := hex.DecodeString(nonce); err != nil {
		return nil, fmt.Errorf("invalid hex nonce: %w", err)
	}

	return &AuditRecord{
		LineNumber: lineNum,
		KeyID:      keyID,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}, nil
}

func RunAudit(r *bufio.Reader) (map[string][]AuditRecord, error) {
	seen := make(map[string]map[string][]AuditRecord)
	scanner := bufio.NewScanner(r)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		text := scanner.Text()
		if strings.HasPrefix(strings.TrimSpace(text), "#") || strings.TrimSpace(text) == "" {
			continue
		}

		rec, err := parseLine(text, lineNum)
		if err != nil {
			continue // skip malformed lines in loose audit mode
		}

		if _, exists := seen[rec.KeyID]; !exists {
			seen[rec.KeyID] = make(map[string][]AuditRecord)
		}

		seen[rec.KeyID][rec.Nonce] = append(seen[rec.KeyID][rec.Nonce], *rec)
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	collisions := make(map[string][]AuditRecord)
	for keyID, nonces := range seen {
		for nonce, records := range nonces {
			if len(records) > 1 {
				collisions[keyID+":"+nonce] = records
			}
		}
	}

	return collisions, nil
}

func main() {
	filePath := flag.String("file", "", "Path to CSV audit log (key_id,nonce_hex,ciphertext_hex)")
	flag.Parse()

	if *filePath == "" {
		fmt.Fprintln(os.Stderr, "Error: -file flag is required")
		fmt.Fprintln(os.Stderr, "Usage: gcm-nonce-audit -file <path>")
		os.Exit(1)
	}

	file, err := os.Open(*filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening file: %v\n", err)
		os.Exit(1)
	}
	defer file.Close()

	reader := bufio.NewReader(file)
	collisions, err := RunAudit(reader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error running audit: %v\n", err)
		os.Exit(1)
	}

	if len(collisions) > 0 {
		fmt.Printf("[!] CRITICAL: AES-GCM Nonce reuse detected across %d distinct vectors!\n", len(collisions))
		for id, recs := range collisions {
			parts := strings.Split(id, ":")
			fmt.Printf("  - Key ID: %s | Nonce: %s\n", parts[0], parts[1])
			for _, rec := range recs {
				fmt.Printf("    -> Line %d (Ciphertext snippet: %.16s...)\n", rec.LineNumber, rec.Ciphertext)
			}
		}
		os.Exit(2)
	}

	fmt.Println("[+] Audit passed: No nonce reuse detected.")
	os.Exit(0)
}
