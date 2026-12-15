package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

// The classification follows age v1.4.0's internal/inspect.
func TestPostquantumClassification(t *testing.T) {
	cases := []struct {
		types []string
		want  string
	}{
		{[]string{"scrypt"}, "yes"},
		{[]string{"mlkem768x25519"}, "yes"},
		{[]string{"mlkem768p256tagv2"}, "yes"}, // new in age v1.4.0
		{[]string{"mlkem768x25519", "abc-grease"}, "yes"},
		{[]string{"X25519"}, "no"},
		{[]string{"p256tagv2"}, "no"}, // new in age v1.4.0
		{[]string{"mlkem768x25519", "ssh-ed25519"}, "no"},
		{[]string{"something-new"}, "unknown"},
	}
	for _, c := range cases {
		if got := postquantum(c.types); got != c.want {
			t.Errorf("%v: got %s, want %s", c.types, got, c.want)
		}
	}
}

func TestNotPostQuantumAsksTheRecipient(t *testing.T) {
	x, _ := age.GenerateX25519Identity()
	pq, _ := age.GenerateHybridIdentity()
	scrypt, _ := age.NewScryptRecipient("p")
	if got := notPostQuantum([]age.Recipient{pq.Recipient(), scrypt}); len(got) != 0 {
		t.Errorf("hybrid and scrypt are post-quantum, got %d classic", len(got))
	}
	if got := notPostQuantum([]age.Recipient{x.Recipient()}); len(got) != 1 {
		t.Errorf("X25519 is classic, got %d", len(got))
	}
}

func TestStatusWarnsOnClassicKeys(t *testing.T) {
	s := &SageService{}
	plain := filepath.Join(t.TempDir(), "x.txt")
	write(t, plain, "x")
	x, _ := age.GenerateX25519Identity()
	pq, _ := age.GenerateHybridIdentity()

	st := s.Status(Request{Files: []string{plain}, Tab: "recipient", Recipients: x.Recipient().String()})
	if !st.Enabled || !st.Warn || !strings.Contains(st.Hint, "Not post-quantum") {
		t.Fatalf("classic: %+v", st)
	}
	st = s.Status(Request{Files: []string{plain}, Tab: "recipient", Recipients: pq.Recipient().String()})
	if !st.Enabled || st.Warn || strings.Contains(st.Hint, "Not post-quantum") {
		t.Fatalf("post-quantum: %+v", st)
	}
}

// Decrypting a file encrypted to a classic key suggests re-encrypting it, as age v1.4.0 warns.
func TestDecryptNamesClassicFiles(t *testing.T) {
	dir := t.TempDir()
	x, _ := age.GenerateX25519Identity()
	pq, _ := age.GenerateHybridIdentity()
	src := filepath.Join(dir, "old.txt")
	write(t, src, "old")
	classic, err := processFile(context.Background(), src, true, []age.Recipient{x.Recipient()}, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	src2 := filepath.Join(dir, "new.txt")
	write(t, src2, "new")
	modern, err := processFile(context.Background(), src2, true, []age.Recipient{pq.Recipient()}, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{src, src2} {
		os.Remove(p)
	}
	done := (&SageService{}).run(context.Background(), []string{classic, modern}, false, nil,
		[]age.Identity{x, pq}, false)
	if !strings.Contains(done.Summary, "Finished: 2 OK") || !strings.Contains(done.Summary, "old.txt.age was encrypted to classic keys") ||
		strings.Contains(done.Summary, "new.txt.age") {
		t.Fatalf("summary: %q", done.Summary)
	}
	if out := inspectFile(classic); !strings.Contains(out, "NOT use post-quantum") {
		t.Errorf("inspect classic: %s", out)
	}
	if out := inspectFile(modern); !strings.Contains(out, "Uses post-quantum") {
		t.Errorf("inspect post-quantum: %s", out)
	}
}

// The old "postQuantum" setting (off by default) is ignored: everyone starts on post-quantum keys.
func TestOldPostQuantumSettingIsIgnored(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, settingsFile), `{"activeTab":"recipient","postQuantum":false}`)
	st := (&SageService{baseDir: dir}).LoadSettings()
	if st.ClassicKeys || st.ActiveTab != "recipient" {
		t.Fatalf("%+v", st)
	}
	write(t, filepath.Join(dir, settingsFile), `{"classicKeys":true}`)
	if st := (&SageService{baseDir: dir}).LoadSettings(); !st.ClassicKeys {
		t.Fatalf("classicKeys not kept: %+v", st)
	}
}
