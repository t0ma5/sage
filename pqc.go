package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"slices"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// The deprecations in age v1.4.0 (ParseX25519Recipient, agessh.ParseRecipient,
// tag.ParseRecipient, GenerateX25519Identity) are about classic keys. sage still
// accepts them, as the age CLI does, with the warnings below; it only stops
// making them by default.

// Post-quantum checks, following age v1.4.0: age now warns whenever a file is
// encrypted to recipients that aren't post-quantum, and whenever it decrypts a
// file that was (see https://age-encryption.org/pq-warning).

// classicStanzas and postquantumStanzas are age's own lists of recipient stanza
// types (filippo.io/age v1.4.0, internal/inspect), which sage can't import.
// Update them together with the age module.
var classicStanzas = map[string]bool{
	"X25519": true, "ssh-ed25519": true, "p256tagv2": true, "p256tag": true,
	"piv-p256": true, "tpm-ecc": true, "tlock": true, "ledger-k256": true,
	"ssh-rsa": true, "gpg-v1": true, "resign-pkesk-v1": true,
}

var postquantumStanzas = map[string]bool{
	"mlkem768x25519": true, "scrypt": true, "mlkem768p256tagv2": true, "mlkem768p256tag": true,
	"age-encryption.org/fido2prf": true, "fido": true, "sntrup761x25519": true,
}

// postquantum reports "no" if any stanza type is known not to be post-quantum,
// otherwise "unknown" if any is not recognised, otherwise "yes". Types ending in
// "-grease" are random stanzas that rage adds; they are ignored (as age does).
func postquantum(stanzaTypes []string) string {
	pq := "yes"
	for _, t := range stanzaTypes {
		switch {
		case classicStanzas[t]:
			return "no"
		case strings.HasSuffix(t, "-grease"):
		case !postquantumStanzas[t]:
			pq = "unknown"
		}
	}
	return pq
}

// stanzaTypes reads an age file's header and returns its recipient stanza types,
// and whether the file is ASCII-armored.
func stanzaTypes(path string) (types []string, armored bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b := bufio.NewReader(f)
	var r io.Reader = b
	if p, _ := b.Peek(len(armor.Header) + 1024); bytes.HasPrefix(bytes.TrimSpace(p), []byte(armor.Header)) {
		r, armored = armor.NewReader(b), true
	}
	header, err := age.ExtractHeader(r)
	if err != nil {
		return nil, armored, err
	}
	for _, line := range strings.Split(string(header), "\n") {
		if !strings.HasPrefix(line, "-> ") {
			continue
		}
		if t := strings.Fields(line[3:]); len(t) > 0 {
			types = append(types, t[0])
		}
	}
	return types, armored, nil
}

// notPostQuantum returns the recipients that are not post-quantum, by asking each
// one, as age does: a post-quantum recipient labels its stanzas "postquantum".
// Wrapping a throwaway file key costs one key encapsulation per recipient.
func notPostQuantum(recipients []age.Recipient) []age.Recipient {
	fileKey := make([]byte, 16)
	var classic []age.Recipient
	for _, r := range recipients {
		rl, ok := r.(age.RecipientWithLabels)
		if !ok {
			classic = append(classic, r)
			continue
		}
		if _, labels, err := rl.WrapWithLabels(fileKey); err != nil || !slices.Contains(labels, "postquantum") {
			classic = append(classic, r)
		}
	}
	return classic
}

// pqWarning is the hint shown when encrypting to recipients that aren't post-quantum.
const pqWarning = "Not post-quantum: a future quantum computer could decrypt these files (use age1pq1... keys)."
